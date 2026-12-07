"""Teste integrado ponta a ponta (offline): OAuth/PKCE simulado + TLS 1.3 + AUTH (sessão e mensagem) + E2E."""

from __future__ import annotations

import asyncio
import secrets
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import client
import server
from config import Config
from protocol.admin import verify_admin_frame
from protocol.auth import run_login
from protocol.auth_frames import (
    decode_auth_result,
    encode_auth,
    encode_authenticated_message,
    recv_auth_frame,
    send_auth_frame,
    send_authenticated_message_frame,
)
from protocol.constants import (
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_DOMAIN_NOT_ALLOWED,
    AUTH_FAIL_EXPIRED_TOKEN,
    AUTH_FAIL_MALFORMED,
    AUTH_FAIL_SESSION_LIMIT,
)
from protocol.crypto import derive_e2e_keys, encrypt_e2e_message, validate_and_decrypt_frame
from protocol.framing import recv_frame, send_frame
from protocol.handshake import verify_server_handshake_response
from protocol.keys import generate_key_pair, serialize_public_key
from protocol.tls import load_server_identity, server_context
from tests.test_auth_client import MockTokenServer
from tests.test_jwt_validation import FakeJWKS
from tests.test_tls import generate_test_tls_pki

FLOW_AUD = "flow-test-app.apps.googleusercontent.com"


class TestFullAuthAndE2EFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        base = Path(cls.temp_dir.name)
        cls.tls_cert_dir, cls.ca_path = generate_test_tls_pki(base, hostname="localhost")
        cls.rsa_priv, cls.rsa_cert_bytes = load_server_identity(cls.tls_cert_dir)
        cls.pinned_cert_path = str(cls.tls_cert_dir / "fullchain.pem")

        cls.oidc_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.oidc_jwks = FakeJWKS({"flow-k1": cls.oidc_priv.public_key()})

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def _mint_id_token(
        self,
        nonce: str,
        *,
        sub: str,
        email: str,
        iat_offset: int = -5,
        exp_offset: int = 3600,
    ) -> str:
        now = int(time.time())
        return jwt.encode(
            {
                "iss": "https://accounts.google.com",
                "aud": FLOW_AUD,
                "sub": sub,
                "email": email,
                "email_verified": True,
                "name": email.split("@", 1)[0].title(),
                "nonce": nonce,
                "iat": now + iat_offset,
                "exp": now + exp_offset,
            },
            self.oidc_priv,
            algorithm="RS256",
            headers={"kid": "flow-k1"},
        )

    def _simulate_oauth_login(self, sub: str, email: str) -> dict[str, str]:
        captured: dict[str, str] = {}

        def fake_browser(url: str) -> None:
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            redirect_uri = params["redirect_uri"][0]
            state = params["state"][0]
            captured["nonce"] = params["nonce"][0]

            def callback_request():
                urllib.request.urlopen(f"{redirect_uri}?code=code-{sub}&state={state}").read()

            threading.Thread(target=callback_request, daemon=True).start()

        def token_handler(form: dict[str, str]):
            if form.get("grant_type") == "refresh_token":
                return 200, {
                    "access_token": f"ya29.refreshed-{sub}",
                    "id_token": self._mint_id_token(captured["nonce"], sub=sub, email=email),
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }
            return 200, {
                "access_token": f"ya29.flow-{sub}",
                "refresh_token": f"1//flow-refresh-{sub}",
                "id_token": self._mint_id_token(captured["nonce"], sub=sub, email=email),
                "token_type": "Bearer",
                "expires_in": 3600,
            }

        def userinfo_handler(auth_header: str):
            if auth_header not in (
                f"Bearer ya29.flow-{sub}",
                f"Bearer ya29.refreshed-{sub}",
            ):
                return 401, {"error": "invalid_token"}
            return 200, {"sub": sub, "email": email, "email_verified": True}

        with MockTokenServer(token_handler, userinfo_handler_fn=userinfo_handler) as mock_google:
            return run_login(
                client_id=FLOW_AUD,
                client_secret="flow-secret",
                timeout=5.0,
                open_browser=fake_browser,
                token_endpoint=mock_google.url,
                userinfo_endpoint=mock_google.userinfo_url,
            )

    def test_full_e2e_flow_with_two_authenticated_clients_over_tls_1_3(self):
        auth_a = self._simulate_oauth_login("sub-alice", "alice@example.com")
        auth_b = self._simulate_oauth_login("sub-bob", "bob@example.com")
        self.assertEqual(auth_a["access_token"], "ya29.flow-sub-alice")
        self.assertEqual(auth_a["refresh_token"], "1//flow-refresh-sub-alice")
        self.assertEqual(auth_b["access_token"], "ya29.flow-sub-bob")
        self.assertEqual(auth_b["refresh_token"], "1//flow-refresh-sub-bob")

        access_profiles = {
            "ya29.flow-sub-alice": {
                "sub": "sub-alice",
                "email": "alice@example.com",
                "email_verified": True,
            },
            "ya29.refreshed-sub-alice": {
                "sub": "sub-alice",
                "email": "alice@example.com",
                "email_verified": True,
            },
            "ya29.flow-sub-bob": {
                "sub": "sub-bob",
                "email": "bob@example.com",
                "email_verified": True,
            },
        }

        runtime_cfg = Config(
            domain="localhost",
            port=0,
            bind="127.0.0.1",
            google_client_id=FLOW_AUD,
            google_client_secret="flow-secret",
            allowed_email_domains=("example.com",),
            blocked_google_subs=(),
            max_sessions_per_user=2,
            cert_dir=str(self.tls_cert_dir),
            server_cert_path=self.pinned_cert_path,
        )

        async def run_flow():
            sessions_map = {}
            with (
                patch.object(server, "sessions", sessions_map),
                patch.object(server, "SERVER_PRIV_KEY", self.rsa_priv),
                patch.object(server, "SERVER_CERT_BYTES", self.rsa_cert_bytes),
            ):
                srv = await asyncio.start_server(
                    lambda r, w: server.handle_client(
                        r,
                        w,
                        runtime_cfg=runtime_cfg,
                        jwks=self.oidc_jwks,
                        userinfo_fn=lambda tok: access_profiles[tok],
                    ),
                    "127.0.0.1",
                    0,
                    ssl=server_context(self.tls_cert_dir),
                )
                port = srv.sockets[0].getsockname()[1]

                async with srv:
                    # Cliente A conecta via TLS 1.3 -> AUTH -> registro TP3
                    r_a, w_a = await client.connect_tls(
                        "localhost", port, host="127.0.0.1", cafile=str(self.ca_path)
                    )
                    tls_a = w_a.get_extra_info("ssl_object")
                    self.assertEqual(tls_a.version(), "TLSv1.3")
                    cert_a = tls_a.getpeercert(binary_form=True)
                    email_a = await client.authenticate_with_server(
                        r_a,
                        w_a,
                        auth_a["id_token"],
                        auth_a["nonce"],
                        access_token=auth_a["access_token"],
                    )
                    self.assertEqual(email_a, "alice@example.com")

                    id_a = uuid.uuid4().bytes
                    sk_a, pk_a = generate_key_pair()
                    pk_a_bytes = serialize_public_key(pk_a)
                    await send_frame(w_a, id_a + pk_a_bytes)
                    hs_a = await recv_frame(r_a)
                    verify_server_handshake_response(hs_a, cert_a, pk_a_bytes, id_a)
                    num_peers_a = int.from_bytes(await recv_frame(r_a), "big")
                    self.assertEqual(num_peers_a, 0)

                    # Cliente B conecta via TLS 1.3 -> AUTH -> registro TP3
                    r_b, w_b = await client.connect_tls(
                        "localhost", port, host="127.0.0.1", cafile=str(self.ca_path)
                    )
                    tls_b = w_b.get_extra_info("ssl_object")
                    cert_b = tls_b.getpeercert(binary_form=True)
                    email_b = await client.authenticate_with_server(
                        r_b,
                        w_b,
                        auth_b["id_token"],
                        auth_b["nonce"],
                        access_token=auth_b["access_token"],
                    )
                    self.assertEqual(email_b, "bob@example.com")

                    id_b = uuid.uuid4().bytes
                    sk_b, pk_b = generate_key_pair()
                    pk_b_bytes = serialize_public_key(pk_b)
                    await send_frame(w_b, id_b + pk_b_bytes)
                    hs_b = await recv_frame(r_b)
                    verify_server_handshake_response(hs_b, cert_b, pk_b_bytes, id_b)
                    num_peers_b = int.from_bytes(await recv_frame(r_b), "big")
                    self.assertEqual(num_peers_b, 1)

                    # Ambos recebem anúncios assinados v2 com e-mail
                    ann_for_b = verify_admin_frame(
                        await recv_frame(r_b), cert_b, id_b, None
                    )
                    ann_for_a = verify_admin_frame(
                        await recv_frame(r_a), cert_a, id_a, None
                    )
                    self.assertEqual(ann_for_b.email, "alice@example.com")
                    self.assertEqual(ann_for_a.email, "bob@example.com")

                    # Conferir tabela sessions conforme spec 5.1
                    id_a_str = str(uuid.UUID(bytes=id_a))
                    id_b_str = str(uuid.UUID(bytes=id_b))
                    self.assertEqual(sessions_map[id_a_str]["google_sub"], "sub-alice")
                    self.assertEqual(sessions_map[id_a_str]["email"], "alice@example.com")
                    self.assertEqual(sessions_map[id_b_str]["google_sub"], "sub-bob")
                    self.assertEqual(sessions_map[id_b_str]["email"], "bob@example.com")

                    # Derivação E2E X25519 + HKDF (inalterada do TP3)
                    k_send_a, k_recv_a, iv_a = derive_e2e_keys(
                        sk_a, ann_for_a.public_key, id_a, id_b, ann_for_a.salt_srv
                    )
                    k_send_b, k_recv_b, iv_b = derive_e2e_keys(
                        sk_b, ann_for_b.public_key, id_b, id_a, ann_for_b.salt_srv
                    )
                    peers_b = {id_a_str: {"key_recv": k_recv_b, "seq_recv": -1, "IV_base_recv": None}}
                    peers_a = {id_b_str: {"key_recv": k_recv_a, "seq_recv": -1, "IV_base_recv": None}}

                    # Mensagem A -> B com ID Token no envelope (servidor valida token e encaminha E2E puro)
                    e2e_a2b, _ = encrypt_e2e_message(id_a, id_b, b"Ola Bob via TLS 1.3 + E2E!", k_send_a, iv_a, 0)
                    await send_authenticated_message_frame(
                        w_a, encode_authenticated_message(auth_a["id_token"], e2e_a2b)
                    )
                    relayed_to_b = await recv_frame(r_b)
                    sender_str, pt_b = validate_and_decrypt_frame(relayed_to_b, id_b, peers_b)
                    self.assertEqual(sender_str, id_a_str)
                    self.assertEqual(pt_b, b"Ola Bob via TLS 1.3 + E2E!")

                    # Mensagem B -> A com ID Token no envelope
                    e2e_b2a, _ = encrypt_e2e_message(id_b, id_a, b"Oi Alice, confirmado!", k_send_b, iv_b, 0)
                    await send_authenticated_message_frame(
                        w_b, encode_authenticated_message(auth_b["id_token"], e2e_b2a)
                    )
                    relayed_to_a = await recv_frame(r_a)
                    sender_str_a, pt_a = validate_and_decrypt_frame(relayed_to_a, id_a, peers_a)
                    self.assertEqual(sender_str_a, id_b_str)
                    self.assertEqual(pt_a, b"Oi Alice, confirmado!")

                    # Cliente A renova via refresh_token -> gera novo access_token -> servidor confirma AUTH_OK -> envia nova msg
                    def refresh_token_handler(form: dict[str, str]):
                        self.assertEqual(form.get("grant_type"), "refresh_token")
                        self.assertEqual(form.get("refresh_token"), auth_a["refresh_token"])
                        return 200, {
                            "access_token": "ya29.refreshed-sub-alice",
                            "id_token": self._mint_id_token("", sub="sub-alice", email="alice@example.com"),
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        }

                    with (
                        MockTokenServer(
                            refresh_token_handler,
                            userinfo_handler_fn=lambda h: (200, access_profiles["ya29.refreshed-sub-alice"])
                            if h == "Bearer ya29.refreshed-sub-alice"
                            else (401, {"error": "invalid_token"}),
                        ) as refresh_srv,
                        patch.dict(client.auth, auth_a, clear=True),
                    ):
                        renewed = await client.refresh_session_tokens(
                            runtime_cfg,
                            writer=w_a,
                            token_endpoint=refresh_srv.url,
                            userinfo_endpoint=refresh_srv.userinfo_url,
                        )
                        self.assertEqual(renewed["access_token"], "ya29.refreshed-sub-alice")
                        ok_ref, email_ref = decode_auth_result(await recv_auth_frame(r_a))
                        self.assertTrue(ok_ref)
                        self.assertEqual(email_ref, "alice@example.com")

                        e2e_a2b_2, _ = encrypt_e2e_message(
                            id_a, id_b, b"Mensagem apos refresh_token!", k_send_a, iv_a, 1
                        )
                        await send_authenticated_message_frame(
                            w_a, encode_authenticated_message(renewed["id_token"], e2e_a2b_2)
                        )
                        relayed_to_b_2 = await recv_frame(r_b)
                        _, pt_b_2 = validate_and_decrypt_frame(relayed_to_b_2, id_b, peers_b)
                        self.assertEqual(pt_b_2, b"Mensagem apos refresh_token!")

                    w_a.close()
                    w_b.close()
                    await w_a.wait_closed()
                    await w_b.wait_closed()

        asyncio.run(run_flow())

    def test_tampered_token_and_policies_rejected_over_tls_1_3(self):
        runtime_cfg = Config(
            domain="localhost",
            port=0,
            bind="127.0.0.1",
            google_client_id=FLOW_AUD,
            google_client_secret="flow-secret",
            allowed_email_domains=("ufc.br",),
            blocked_google_subs=(),
            max_sessions_per_user=1,
            cert_dir=str(self.tls_cert_dir),
            server_cert_path=self.pinned_cert_path,
        )

        async def run_negative_flows():
            sessions_map = {}
            with (
                patch.object(server, "sessions", sessions_map),
                patch.object(server, "SERVER_PRIV_KEY", self.rsa_priv),
                patch.object(server, "SERVER_CERT_BYTES", self.rsa_cert_bytes),
            ):
                srv = await asyncio.start_server(
                    lambda r, w: server.handle_client(
                        r, w, runtime_cfg=runtime_cfg, jwks=self.oidc_jwks
                    ),
                    "127.0.0.1",
                    0,
                    ssl=server_context(self.tls_cert_dir),
                )
                port = srv.sockets[0].getsockname()[1]

                async with srv:
                    # 1) Token adulterado (assinatura corrompida) -> AUTH_FAIL("bad_signature")
                    r1, w1 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(self.ca_path))
                    nonce = secrets.token_urlsafe(32)
                    good = self._mint_id_token(nonce, sub="s1", email="a@ufc.br")
                    header_b64, payload_b64, sig_b64 = good.split(".")
                    flipped_first = "A" if sig_b64[0] != "A" else "B"
                    tampered = f"{header_b64}.{payload_b64}.{flipped_first}{sig_b64[1:]}"
                    await send_auth_frame(w1, encode_auth(tampered, nonce))
                    ok, reason = decode_auth_result(await recv_auth_frame(r1))
                    self.assertFalse(ok)
                    self.assertEqual(reason, AUTH_FAIL_BAD_SIGNATURE)
                    w1.close()
                    await w1.wait_closed()

                    # 2) Domínio fora da allowlist -> AUTH_FAIL("domain_not_allowed")
                    r2, w2 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(self.ca_path))
                    nonce2 = secrets.token_urlsafe(32)
                    tok2 = self._mint_id_token(nonce2, sub="s2", email="invasor@externo.com")
                    await send_auth_frame(w2, encode_auth(tok2, nonce2))
                    ok2, reason2 = decode_auth_result(await recv_auth_frame(r2))
                    self.assertFalse(ok2)
                    self.assertEqual(reason2, AUTH_FAIL_DOMAIN_NOT_ALLOWED)
                    w2.close()
                    await w2.wait_closed()

                    # 3) Pular AUTH mandando registro direto -> AUTH_FAIL("malformed")
                    r3, w3 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(self.ca_path))
                    await send_frame(w3, uuid.uuid4().bytes + b"\x01" * 32)
                    ok3, reason3 = decode_auth_result(await recv_auth_frame(r3))
                    self.assertFalse(ok3)
                    self.assertEqual(reason3, AUTH_FAIL_MALFORMED)
                    w3.close()
                    await w3.wait_closed()

                    # 4) Limite de sessões (max=1) -> 2ª conexão com mesmo sub recebe session_limit
                    r4, w4 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(self.ca_path))
                    nonce4 = secrets.token_urlsafe(32)
                    tok4 = self._mint_id_token(nonce4, sub="sub-dup", email="aluno@ufc.br")
                    email4 = await client.authenticate_with_server(r4, w4, tok4, nonce4)
                    self.assertEqual(email4, "aluno@ufc.br")
                    cid4 = uuid.uuid4().bytes
                    _, pk4 = generate_key_pair()
                    await send_frame(w4, cid4 + serialize_public_key(pk4))
                    await recv_frame(r4)  # handshake
                    await recv_frame(r4)  # num_peers

                    r5, w5 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(self.ca_path))
                    nonce5 = secrets.token_urlsafe(32)
                    tok5 = self._mint_id_token(nonce5, sub="sub-dup", email="aluno@ufc.br")
                    with self.assertRaises(client.ServerAuthRejectedError) as rej:
                        await client.authenticate_with_server(r5, w5, tok5, nonce5)
                    self.assertEqual(rej.exception.reason, AUTH_FAIL_SESSION_LIMIT)

                    # 5) Na sessão já conectada (r4/w4), enviar mensagem com token expirado é rejeitado
                    expired_tok = self._mint_id_token(
                        nonce4, sub="sub-dup", email="aluno@ufc.br", iat_offset=-7200, exp_offset=-120
                    )
                    e2e_dummy = b"\x01" * 12 + cid4 + uuid.uuid4().bytes + (0).to_bytes(8, "big") + b"\xFF" * 20
                    await send_authenticated_message_frame(
                        w4, encode_authenticated_message(expired_tok, e2e_dummy)
                    )
                    ok_msg, reason_msg = decode_auth_result(await recv_auth_frame(r4))
                    self.assertFalse(ok_msg)
                    self.assertEqual(reason_msg, AUTH_FAIL_EXPIRED_TOKEN)

                    w4.close()
                    w5.close()
                    await w4.wait_closed()
                    await w5.wait_closed()

        asyncio.run(run_negative_flows())


if __name__ == "__main__":
    unittest.main()
