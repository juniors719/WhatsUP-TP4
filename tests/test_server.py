import asyncio
import secrets
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import server
from config import Config
from protocol.admin import ADMIN_LEAVE, parse_admin_frame
from protocol.auth_frames import (
    decode_auth_result,
    encode_auth,
    encode_authenticated_message,
    encode_token_refresh,
)
from protocol.constants import (
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_EXPIRED_TOKEN,
    AUTH_FAIL_INVALID_TOKEN,
    AUTH_FAIL_MALFORMED,
    AUTH_FAIL_SESSION_LIMIT,
    MIN_E2E_FRAME_SIZE,
)
from protocol.keys import generate_key_pair, serialize_public_key
from tests.test_jwt_validation import FakeJWKS
from tools.generate_certificate import generate_server_credentials

TEST_AUD = "server-test-client.apps.googleusercontent.com"


class CaptureWriter:
    def __init__(self):
        self.frames = []
        self.closed = False

    def write(self, data):
        self.frames.append(data)

    async def drain(self):
        pass

    def get_extra_info(self, name, default=None):
        if name == "peername":
            return ("127.0.0.1", 55000)
        return default

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def _make_cfg(**overrides) -> Config:
    base = {
        "domain": "localhost",
        "port": 8443,
        "bind": "127.0.0.1",
        "google_client_id": TEST_AUD,
        "google_client_secret": "test-secret",
        "allowed_email_domains": (),
        "blocked_google_subs": (),
        "max_sessions_per_user": 2,
        "cert_dir": "certs/tls",
        "server_cert_path": "certs/server.crt",
    }
    base.update(overrides)
    return Config(**base)


class TestServerRegistration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.server_private_key, cls.server_cert_bytes = generate_server_credentials(
            Path(cls.temp_dir.name)
        )
        cls.oidc_priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.oidc_jwks = FakeJWKS({"srv-k1": cls.oidc_priv_key.public_key()})

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def _mint_token(
        self,
        nonce: str,
        *,
        sub: str = "sub-alice",
        email: str = "alice@example.com",
        exp_offset: int = 3600,
        iat_offset: int = -5,
    ):
        now = int(time.time())
        return jwt.encode(
            {
                "iss": "https://accounts.google.com",
                "aud": TEST_AUD,
                "sub": sub,
                "email": email,
                "email_verified": True,
                "name": "Alice",
                "nonce": nonce,
                "iat": now + iat_offset,
                "exp": now + exp_offset,
            },
            self.oidc_priv_key,
            algorithm="RS256",
            headers={"kid": "srv-k1"},
        )

    def test_duplicate_active_client_id_is_rejected_without_replacing_session(self):
        client_id = uuid.uuid4().bytes
        _, public_key = generate_key_pair()
        registration_frame = client_id + serialize_public_key(public_key)
        writer = CaptureWriter()
        existing_session = {"writer": object()}
        client_id_str = str(uuid.UUID(bytes=client_id))

        async def register_duplicate():
            reader = asyncio.StreamReader()
            reader.feed_data(
                len(registration_frame).to_bytes(4, "big") + registration_frame
            )
            with (
                patch.object(server, "sessions", {client_id_str: existing_session}),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                with self.assertRaisesRegex(ValueError, "client_id já conectado"):
                    await server.registration(reader, writer)

                self.assertIs(server.sessions[client_id_str], existing_session)
                self.assertEqual(writer.frames, [])

        asyncio.run(register_duplicate())

    def test_admin_sequence_is_independent_for_each_client_session(self):
        clients = [
            (uuid.uuid4().bytes, generate_key_pair())
            for _ in range(3)
        ]
        writers = [CaptureWriter() for _ in clients]
        sessions = {}

        async def register_all():
            with (
                patch.object(server, "sessions", sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                for idx, ((client_id, (_, public_key)), writer) in enumerate(zip(clients, writers)):
                    registration_frame = client_id + serialize_public_key(public_key)
                    reader = asyncio.StreamReader()
                    reader.feed_data(
                        len(registration_frame).to_bytes(4, "big")
                        + registration_frame
                    )
                    await server.registration(
                        reader,
                        writer,
                        google_sub=f"sub-{idx}",
                        email=f"user{idx}@example.com",
                    )

        asyncio.run(register_all())

        first_client_frame = parse_admin_frame(writers[0].frames[-2][4:])
        second_client_frame = parse_admin_frame(writers[1].frames[2][4:])
        third_client_frames = [
            parse_admin_frame(frame[4:])
            for frame in writers[2].frames[2:]
        ]

        self.assertEqual(first_client_frame.seq_admin, 0)
        self.assertEqual(first_client_frame.email, "user1@example.com")
        self.assertEqual(second_client_frame.seq_admin, 0)
        self.assertEqual(second_client_frame.email, "user0@example.com")
        self.assertEqual(
            [announcement.seq_admin for announcement in third_client_frames],
            [0, 1],
        )
        self.assertEqual(
            [session["seq_send"] for session in sessions.values()],
            [2, 2, 2],
        )
        self.assertEqual(
            [session["email"] for session in sessions.values()],
            ["user0@example.com", "user1@example.com", "user2@example.com"],
        )

    def test_handle_client_rejects_registration_without_auth_frame(self):
        client_id = uuid.uuid4().bytes
        _, pk = generate_key_pair()
        reg_frame = client_id + serialize_public_key(pk)
        writer = CaptureWriter()
        sessions = {}

        async def run_no_auth():
            reader = asyncio.StreamReader()
            reader.feed_data(len(reg_frame).to_bytes(4, "big") + reg_frame)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader, writer, runtime_cfg=_make_cfg(), jwks=self.oidc_jwks
                )

        asyncio.run(run_no_auth())
        self.assertEqual(sessions, {})
        self.assertTrue(writer.closed)
        self.assertEqual(len(writer.frames), 1)
        ok, reason = decode_auth_result(writer.frames[0][4:])
        self.assertFalse(ok)
        self.assertEqual(reason, AUTH_FAIL_MALFORMED)

    def test_handle_client_rejects_tampered_token_and_closes(self):
        nonce = secrets.token_urlsafe(32)
        token = self._mint_token(nonce)
        tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
        auth_payload = encode_auth(tampered, nonce)
        writer = CaptureWriter()
        sessions = {}

        async def run_tampered():
            reader = asyncio.StreamReader()
            reader.feed_data(len(auth_payload).to_bytes(4, "big") + auth_payload)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader, writer, runtime_cfg=_make_cfg(), jwks=self.oidc_jwks
                )

        asyncio.run(run_tampered())
        self.assertEqual(sessions, {})
        self.assertTrue(writer.closed)
        ok, reason = decode_auth_result(writer.frames[0][4:])
        self.assertFalse(ok)
        self.assertEqual(reason, AUTH_FAIL_BAD_SIGNATURE)

    def test_handle_client_enforces_session_limit_and_broadcasts_email_on_leave(self):
        existing_writer = CaptureWriter()
        existing_id = uuid.uuid4().bytes
        existing_id_str = str(uuid.UUID(bytes=existing_id))
        _, existing_pk = generate_key_pair()

        # 1) Limite atingido (2 sessões ativas para sub-alice) -> 3ª recebe session_limit
        nonce = secrets.token_urlsafe(32)
        auth_payload = encode_auth(self._mint_token(nonce, sub="sub-alice", email="alice@example.com"), nonce)
        third_writer = CaptureWriter()
        full_sessions = {
            "s1": {"google_sub": "sub-alice"},
            "s2": {"google_sub": "sub-alice"},
        }

        async def run_limit():
            reader = asyncio.StreamReader()
            reader.feed_data(len(auth_payload).to_bytes(4, "big") + auth_payload)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", full_sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader, third_writer, runtime_cfg=_make_cfg(max_sessions_per_user=2), jwks=self.oidc_jwks
                )

        asyncio.run(run_limit())
        ok, reason = decode_auth_result(third_writer.frames[0][4:])
        self.assertFalse(ok)
        self.assertEqual(reason, AUTH_FAIL_SESSION_LIMIT)

        # 2) Sessão autenticada entra e desconecta -> peer restante recebe ADMIN_LEAVE com email
        bob_id = uuid.uuid4().bytes
        _, bob_pk = generate_key_pair()
        bob_nonce = secrets.token_urlsafe(32)
        bob_auth = encode_auth(self._mint_token(bob_nonce, sub="sub-bob", email="bob@example.com"), bob_nonce)
        bob_reg = bob_id + serialize_public_key(bob_pk)
        bob_writer = CaptureWriter()

        active_sessions = {
            existing_id_str: {
                "writer": existing_writer,
                "public_key": existing_pk,
                "client_id_bytes": existing_id,
                "pk_bytes": serialize_public_key(existing_pk),
                "google_sub": "sub-alice",
                "email": "alice@example.com",
                "seq_send": 0,
                "seq_recv": -1,
                "salt": b"A" * 16,
            }
        }

        async def run_join_then_leave():
            reader = asyncio.StreamReader()
            reader.feed_data(len(bob_auth).to_bytes(4, "big") + bob_auth)
            reader.feed_data(len(bob_reg).to_bytes(4, "big") + bob_reg)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", active_sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader, bob_writer, runtime_cfg=_make_cfg(), jwks=self.oidc_jwks
                )

        asyncio.run(run_join_then_leave())
        # Bob recebeu AUTH_OK("bob@example.com")
        ok, email_out = decode_auth_result(bob_writer.frames[0][4:])
        self.assertTrue(ok)
        self.assertEqual(email_out, "bob@example.com")
        # Alice recebeu JOIN (frame 0) e LEAVE (frame 1) com email de Bob
        self.assertEqual(len(existing_writer.frames), 2)
        leave_ann = parse_admin_frame(existing_writer.frames[1][4:])
        self.assertEqual(leave_ann.announcement_type, ADMIN_LEAVE)
        self.assertEqual(leave_ann.email, "bob@example.com")
        self.assertNotIn(str(uuid.UUID(bytes=bob_id)), active_sessions)

    def test_handle_client_verifies_oidc_token_on_each_relayed_message(self):
        recipient_writer = CaptureWriter()
        recipient_id = uuid.uuid4().bytes
        recipient_id_str = str(uuid.UUID(bytes=recipient_id))
        _, recipient_pk = generate_key_pair()

        sender_id = uuid.uuid4().bytes
        _, sender_pk = generate_key_pair()
        sender_nonce = secrets.token_urlsafe(32)
        sender_token = self._mint_token(sender_nonce, sub="sub-bob", email="bob@example.com")
        sender_auth = encode_auth(sender_token, sender_nonce)
        sender_reg = sender_id + serialize_public_key(sender_pk)

        # Frame E2E simulado (>= 68B) endereçado ao recipient_id
        e2e_frame = (
            b"\x01" * 12
            + sender_id
            + recipient_id
            + (0).to_bytes(8, "big")
            + b"\xEE" * 24
        )
        self.assertGreaterEqual(len(e2e_frame), MIN_E2E_FRAME_SIZE)
        msg_envelope = encode_authenticated_message(sender_token, e2e_frame)

        sender_writer = CaptureWriter()
        active_sessions = {
            recipient_id_str: {
                "writer": recipient_writer,
                "public_key": recipient_pk,
                "client_id_bytes": recipient_id,
                "pk_bytes": serialize_public_key(recipient_pk),
                "google_sub": "sub-alice",
                "email": "alice@example.com",
                "nonce": "n-alice",
                "seq_send": 0,
                "seq_recv": -1,
                "salt": b"A" * 16,
            }
        }

        async def run_valid_relay():
            reader = asyncio.StreamReader()
            reader.feed_data(len(sender_auth).to_bytes(4, "big") + sender_auth)
            reader.feed_data(len(sender_reg).to_bytes(4, "big") + sender_reg)
            reader.feed_data(len(msg_envelope).to_bytes(4, "big") + msg_envelope)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", active_sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader, sender_writer, runtime_cfg=_make_cfg(), jwks=self.oidc_jwks
                )

        asyncio.run(run_valid_relay())
        # Alice recebeu JOIN, o frame E2E puro (sem o id_token!) e LEAVE
        self.assertEqual(len(recipient_writer.frames), 3)
        self.assertEqual(recipient_writer.frames[1][4:], e2e_frame)

    def test_handle_client_rejects_message_without_token_or_with_invalid_token(self):
        scenarios = [
            ("raw_without_token", None, AUTH_FAIL_MALFORMED),
            ("expired_token", "expired", AUTH_FAIL_EXPIRED_TOKEN),
            ("tampered_token", "tampered", AUTH_FAIL_BAD_SIGNATURE),
            ("other_user_sub", "other_sub", AUTH_FAIL_INVALID_TOKEN),
        ]

        for label, mode, expected_reason in scenarios:
            with self.subTest(scenario=label):
                recipient_writer = CaptureWriter()
                recipient_id = uuid.uuid4().bytes
                recipient_id_str = str(uuid.UUID(bytes=recipient_id))
                _, recipient_pk = generate_key_pair()

                sender_id = uuid.uuid4().bytes
                _, sender_pk = generate_key_pair()
                sender_nonce = secrets.token_urlsafe(32)
                login_token = self._mint_token(sender_nonce, sub="sub-bob", email="bob@example.com")
                sender_auth = encode_auth(login_token, sender_nonce)
                sender_reg = sender_id + serialize_public_key(sender_pk)

                e2e_frame = (
                    b"\x01" * 12
                    + sender_id
                    + recipient_id
                    + (0).to_bytes(8, "big")
                    + b"\xEE" * 24
                )

                if mode is None:
                    outgoing = e2e_frame
                elif mode == "expired":
                    bad_tok = self._mint_token(
                        sender_nonce, sub="sub-bob", email="bob@example.com",
                        iat_offset=-7200, exp_offset=-120,
                    )
                    outgoing = encode_authenticated_message(bad_tok, e2e_frame)
                elif mode == "tampered":
                    h, p, s = login_token.split(".")
                    flipped = ("A" if s[0] != "A" else "B") + s[1:]
                    outgoing = encode_authenticated_message(f"{h}.{p}.{flipped}", e2e_frame)
                else:
                    other_tok = self._mint_token(
                        sender_nonce, sub="sub-invasor", email="bob@example.com"
                    )
                    outgoing = encode_authenticated_message(other_tok, e2e_frame)

                sender_writer = CaptureWriter()
                active_sessions = {
                    recipient_id_str: {
                        "writer": recipient_writer,
                        "public_key": recipient_pk,
                        "client_id_bytes": recipient_id,
                        "pk_bytes": serialize_public_key(recipient_pk),
                        "google_sub": "sub-alice",
                        "email": "alice@example.com",
                        "nonce": "n-alice",
                        "seq_send": 0,
                        "seq_recv": -1,
                        "salt": b"A" * 16,
                    }
                }

                async def run_rejected():
                    reader = asyncio.StreamReader()
                    reader.feed_data(len(sender_auth).to_bytes(4, "big") + sender_auth)
                    reader.feed_data(len(sender_reg).to_bytes(4, "big") + sender_reg)
                    reader.feed_data(len(outgoing).to_bytes(4, "big") + outgoing)
                    reader.feed_eof()
                    with (
                        patch.object(server, "sessions", active_sessions),
                        patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                        patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
                    ):
                        await server.handle_client(
                            reader, sender_writer, runtime_cfg=_make_cfg(), jwks=self.oidc_jwks
                        )

                asyncio.run(run_rejected())
                # O destinatário recebeu apenas JOIN e LEAVE — nenhuma mensagem foi encaminhada!
                self.assertEqual(len(recipient_writer.frames), 2)
                # O remetente recebeu AUTH_FAIL com o motivo esperado e teve conexão encerrada
                ok, reason = decode_auth_result(sender_writer.frames[-1][4:])
                self.assertFalse(ok)
                self.assertEqual(reason, expected_reason)
                self.assertTrue(sender_writer.closed)

    def test_handle_client_verifies_access_token_via_userinfo_when_provided(self):
        nonce = secrets.token_urlsafe(32)
        token = self._mint_token(nonce, sub="sub-alice", email="alice@example.com")
        auth_with_access = encode_auth(token, nonce, access_token="ya29.bad-access")
        writer = CaptureWriter()
        sessions = {}

        async def run_bad_access():
            reader = asyncio.StreamReader()
            reader.feed_data(len(auth_with_access).to_bytes(4, "big") + auth_with_access)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader,
                    writer,
                    runtime_cfg=_make_cfg(),
                    jwks=self.oidc_jwks,
                    userinfo_fn=lambda _tok: {"sub": "outro-sub", "email_verified": True},
                )

        asyncio.run(run_bad_access())
        ok, reason = decode_auth_result(writer.frames[0][4:])
        self.assertFalse(ok)
        self.assertEqual(reason, AUTH_FAIL_INVALID_TOKEN)
        self.assertTrue(writer.closed)

    def test_handle_client_accepts_token_refresh_and_relays_subsequent_message(self):
        recipient_writer = CaptureWriter()
        recipient_id = uuid.uuid4().bytes
        recipient_id_str = str(uuid.UUID(bytes=recipient_id))
        _, recipient_pk = generate_key_pair()

        sender_id = uuid.uuid4().bytes
        _, sender_pk = generate_key_pair()
        sender_nonce = secrets.token_urlsafe(32)
        initial_token = self._mint_token(sender_nonce, sub="sub-bob", email="bob@example.com")
        sender_auth = encode_auth(initial_token, sender_nonce, access_token="ya29.inicial")
        sender_reg = sender_id + serialize_public_key(sender_pk)

        # Novo id_token emitido via refresh_token (sem nonce, como ocorre no Google OAuth2)
        now = int(time.time())
        refreshed_id_token = jwt.encode(
            {
                "iss": "https://accounts.google.com",
                "aud": TEST_AUD,
                "sub": "sub-bob",
                "email": "bob@example.com",
                "email_verified": True,
                "iat": now,
                "exp": now + 3600,
            },
            self.oidc_priv_key,
            algorithm="RS256",
            headers={"kid": "srv-k1"},
        )
        refresh_frame = encode_token_refresh("ya29.renovado", refreshed_id_token)
        e2e_frame = (
            b"\x01" * 12
            + sender_id
            + recipient_id
            + (0).to_bytes(8, "big")
            + b"\xEE" * 24
        )
        msg_after_refresh = encode_authenticated_message(refreshed_id_token, e2e_frame)

        seen_access_tokens = []

        def fake_userinfo(acc_tok: str):
            seen_access_tokens.append(acc_tok)
            return {"sub": "sub-bob", "email": "bob@example.com", "email_verified": True}

        sender_writer = CaptureWriter()
        active_sessions = {
            recipient_id_str: {
                "writer": recipient_writer,
                "public_key": recipient_pk,
                "client_id_bytes": recipient_id,
                "pk_bytes": serialize_public_key(recipient_pk),
                "google_sub": "sub-alice",
                "email": "alice@example.com",
                "nonce": "n-alice",
                "seq_send": 0,
                "seq_recv": -1,
                "salt": b"A" * 16,
            }
        }

        async def run_refresh_and_send():
            reader = asyncio.StreamReader()
            reader.feed_data(len(sender_auth).to_bytes(4, "big") + sender_auth)
            reader.feed_data(len(sender_reg).to_bytes(4, "big") + sender_reg)
            reader.feed_data(len(refresh_frame).to_bytes(4, "big") + refresh_frame)
            reader.feed_data(len(msg_after_refresh).to_bytes(4, "big") + msg_after_refresh)
            reader.feed_eof()
            with (
                patch.object(server, "sessions", active_sessions),
                patch.object(server, "SERVER_PRIV_KEY", self.server_private_key),
                patch.object(server, "SERVER_CERT_BYTES", self.server_cert_bytes),
            ):
                await server.handle_client(
                    reader,
                    sender_writer,
                    runtime_cfg=_make_cfg(),
                    jwks=self.oidc_jwks,
                    userinfo_fn=fake_userinfo,
                )

        asyncio.run(run_refresh_and_send())
        self.assertEqual(seen_access_tokens, ["ya29.inicial", "ya29.renovado"])
        # Último frame enviado para Bob foi o AUTH_OK confirmando a renovação
        ok_refresh, email_refresh = decode_auth_result(sender_writer.frames[-1][4:])
        self.assertTrue(ok_refresh)
        self.assertEqual(email_refresh, "bob@example.com")
        # Alice recebeu JOIN, o frame E2E após refresh e LEAVE
        self.assertEqual(len(recipient_writer.frames), 3)
        self.assertEqual(recipient_writer.frames[1][4:], e2e_frame)


if __name__ == "__main__":
    unittest.main()
