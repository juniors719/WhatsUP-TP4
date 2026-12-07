import asyncio
import secrets
import unittest
import uuid
from unittest.mock import patch

from client import (
    AUTH_ERROR_MESSAGES,
    PeerData,
    add_peer,
    client_lock,
    ensure_fresh_tokens,
    format_auth_failure,
    receive_messages,
    refresh_session_tokens,
    send_chat_message,
)
from client_terminal import terminal_chat
from config import Config
from protocol.auth_frames import (
    decode_authenticated_message,
    decode_token_refresh,
    encode_auth_fail,
    encode_auth_ok,
)
from protocol.constants import AUTH_FAIL_EXPIRED_TOKEN, AUTH_FAIL_REASONS
from tests.test_auth_client import MockTokenServer
from protocol.crypto import (
    encrypt_e2e_message,
    validate_and_decrypt_frame,
)
from protocol.keys import generate_key_pair, serialize_public_key


class MemoryWriter:
    def __init__(self):
        self.frames = []

    def write(self, data):
        self.frames.append(data)

    async def drain(self):
        pass


class MemoryScreen:
    def __init__(self, keys):
        self.keys = iter(keys)
        self.rows = {}
        self.frames = []

    def keypad(self, _enabled):
        pass

    def nodelay(self, _enabled):
        pass

    def getmaxyx(self):
        return 24, 80

    def erase(self):
        self.rows = {}

    def get_wch(self):
        return next(self.keys)

    def addnstr(self, row, _column, text, count):
        self.rows[row] = text[:count]

    def refresh(self):
        self.frames.append("\n".join(self.rows.values()))


class TestClientPeerRegistration(unittest.TestCase):
    def setUp(self):
        self.salt_srv = secrets.token_bytes(16)

    def test_duplicate_peer_announcement_preserves_session_state(self):
        client_id = uuid.uuid4().bytes
        peer_id = uuid.uuid4().bytes
        sk, _ = generate_key_pair()
        _, peer_pk = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=peer_id))
        peers: dict[str, PeerData] = {}
        public_key_bytes = serialize_public_key(peer_pk)

        async def announce_peer():
            await add_peer(
                peer_id_str, peer_id, public_key_bytes, client_id, sk,
                self.salt_srv,
            )
            peers[peer_id_str]["seq_send"] = 4
            peers[peer_id_str]["seq_recv"] = 3
            peers[peer_id_str]["IV_base_recv"] = b"\x01\x02\x03\x04"
            await add_peer(
                peer_id_str, peer_id, public_key_bytes, client_id, sk,
                self.salt_srv,
            )

        with patch("client.peers", peers), patch("client.history", {}):
            asyncio.run(announce_peer())

        self.assertEqual(peers[peer_id_str]["seq_send"], 4)
        self.assertEqual(peers[peer_id_str]["seq_recv"], 3)
        self.assertEqual(peers[peer_id_str]["IV_base_recv"], b"\x01\x02\x03\x04")

    def test_peer_reconnection_with_changed_public_key_restarts_state(self):
        client_id = uuid.uuid4().bytes
        peer_id = uuid.uuid4().bytes
        sk, _ = generate_key_pair()
        _, original_peer_pk = generate_key_pair()
        _, replacement_peer_pk = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=peer_id))
        peers: dict[str, PeerData] = {}

        async def announce_keys():
            await add_peer(
                peer_id_str, peer_id, serialize_public_key(original_peer_pk),
                client_id, sk, self.salt_srv,
            )
            await add_peer(
                peer_id_str, peer_id, serialize_public_key(replacement_peer_pk),
                client_id, sk, self.salt_srv,
            )

        with patch("client.peers", peers), patch("client.history", {}):
            asyncio.run(announce_keys())

        self.assertEqual(
            serialize_public_key(peers[peer_id_str]["public_key_b"]),
            serialize_public_key(replacement_peer_pk),
        )
        self.assertEqual(peers[peer_id_str]["seq_send"], 0)
        self.assertEqual(peers[peer_id_str]["seq_recv"], -1)

    def test_peers_derive_matching_keys_and_exchange_message(self):
        client_a_id = uuid.uuid4().bytes
        client_b_id = uuid.uuid4().bytes
        client_a_sk, client_a_pk = generate_key_pair()
        client_b_sk, client_b_pk = generate_key_pair()

        peers_a: dict[str, PeerData] = {}
        peers_b: dict[str, PeerData] = {}
        client_a_peer_id = str(uuid.UUID(bytes=client_b_id))
        client_b_peer_id = str(uuid.UUID(bytes=client_a_id))

        with patch("client.peers", peers_a), patch("client.history", {}):
            asyncio.run(add_peer(
                client_a_peer_id, client_b_id,
                serialize_public_key(client_b_pk), client_a_id, client_a_sk,
                self.salt_srv,
            ))
        with patch("client.peers", peers_b), patch("client.history", {}):
            asyncio.run(add_peer(
                client_b_peer_id, client_a_id,
                serialize_public_key(client_a_pk), client_b_id, client_b_sk,
                self.salt_srv,
            ))

        plaintext = b"Mensagem entre clientes"
        peer_a = peers_a[client_a_peer_id]
        frame, _ = encrypt_e2e_message(
            sender_id=client_a_id,
            recipient_id=client_b_id,
            plaintext=plaintext,
            key_send=peer_a["key_send"],
            iv_base_send=peer_a["IV_base_send"],
            seq_send=peer_a["seq_send"],
        )

        sender_id, received = validate_and_decrypt_frame(
            frame, client_b_id, peers_b
        )

        self.assertEqual(sender_id, client_b_peer_id)
        self.assertEqual(received, plaintext)

    def test_conversation_sends_multiple_messages_without_reselecting_peer(self):
        client_id = uuid.uuid4().bytes
        peer_id = uuid.uuid4().bytes
        sk, client_pk = generate_key_pair()
        peer_sk, peer_pk = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=peer_id))
        peers: dict[str, PeerData] = {}
        writer = MemoryWriter()
        history = {}

        async def send_messages():
            await add_peer(
                peer_id_str, peer_id, serialize_public_key(peer_pk), client_id, sk,
                self.salt_srv,
            )
            await send_chat_message(
                writer, client_id, peer_id_str, "Oi"
            )
            await send_chat_message(
                writer, client_id, peer_id_str, "Tudo bem?"
            )

        with patch("client.peers", peers), patch("client.history", history):
            asyncio.run(send_messages())
        self.assertEqual(len(writer.frames), 2)
        self.assertEqual(peers[peer_id_str]["seq_send"], 2)
        self.assertEqual(
            [entry["message"] for entry in history[peer_id_str]],
            ["Oi", "Tudo bem?"]
        )

        receiver_peers: dict[str, PeerData] = {}
        with patch("client.peers", receiver_peers), patch("client.history", {}):
            asyncio.run(add_peer(
                str(uuid.UUID(bytes=client_id)), client_id,
                serialize_public_key(client_pk), peer_id, peer_sk,
                self.salt_srv,
            ))
        received_messages = []
        for framed_data in writer.frames:
            payload_size = int.from_bytes(framed_data[:4], "big")
            payload = framed_data[4:4 + payload_size]
            _, plaintext = validate_and_decrypt_frame(
                payload, peer_id, receiver_peers
            )
            received_messages.append(plaintext.decode("utf-8"))

        self.assertEqual(received_messages, ["Oi", "Tudo bem?"])

    def test_terminal_chat_keeps_messages_and_input_in_one_screen(self):
        client_id = uuid.uuid4().bytes
        peer_id = uuid.uuid4().bytes
        sk, _ = generate_key_pair()
        peer_sk, peer_pk = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=peer_id))
        peers: dict[str, PeerData] = {}
        writer = MemoryWriter()
        history = {}
        screen = MemoryScreen(["\n", "h", "i", "\n", "\x1b", "q"])

        with (
            patch("client.peers", peers),
            patch("client.history", history),
            patch("client_terminal.curses.initscr", return_value=screen),
            patch("client_terminal.curses.noecho"),
            patch("client_terminal.curses.cbreak"),
            patch("client_terminal.curses.nocbreak"),
            patch("client_terminal.curses.echo"),
            patch("client_terminal.curses.endwin"),
            patch("client_terminal.locale.setlocale"),
        ):
            async def run_chat():
                await add_peer(
                    peer_id_str, peer_id, serialize_public_key(peer_pk),
                    client_id, sk, self.salt_srv,
                )
                await terminal_chat(
                    writer,
                    client_id,
                    peers,
                    history,
                    client_lock,
                    send_chat_message,
                )

            asyncio.run(run_chat())

        self.assertEqual(len(writer.frames), 1)
        self.assertEqual(history[peer_id_str][0]["message"], "hi")
        self.assertTrue(any("Você: hi" in frame for frame in screen.frames))

    def test_terminal_chat_displays_authenticated_user_and_peer_email(self):
        client_id = uuid.uuid4().bytes
        peer_id = uuid.uuid4().bytes
        sk, _ = generate_key_pair()
        _, peer_pk = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=peer_id))
        peers: dict[str, PeerData] = {}
        writer = MemoryWriter()
        history = {}
        screen = MemoryScreen(["q"])

        with (
            patch("client.peers", peers),
            patch("client.history", history),
            patch("client_terminal.curses.initscr", return_value=screen),
            patch("client_terminal.curses.noecho"),
            patch("client_terminal.curses.cbreak"),
            patch("client_terminal.curses.nocbreak"),
            patch("client_terminal.curses.echo"),
            patch("client_terminal.curses.endwin"),
            patch("client_terminal.locale.setlocale"),
        ):
            async def run_chat():
                await add_peer(
                    peer_id_str,
                    peer_id,
                    serialize_public_key(peer_pk),
                    client_id,
                    sk,
                    self.salt_srv,
                    email="bob@example.com",
                )
                await terminal_chat(
                    writer,
                    client_id,
                    peers,
                    history,
                    client_lock,
                    send_chat_message,
                    user_email="alice@example.com",
                )

            asyncio.run(run_chat())

        self.assertTrue(any("alice@example.com" in frame for frame in screen.frames))
        self.assertTrue(any("bob@example.com" in frame for frame in screen.frames))

    def test_every_auth_fail_reason_has_friendly_ptbr_message(self):
        for reason in AUTH_FAIL_REASONS:
            self.assertIn(reason, AUTH_ERROR_MESSAGES)
            msg = format_auth_failure(reason)
            self.assertTrue(len(msg) > 10)

    def test_send_chat_message_wraps_e2e_frame_with_id_token_when_authenticated(self):
        client_id = uuid.uuid4().bytes
        peer_id = uuid.uuid4().bytes
        sk, client_pk = generate_key_pair()
        peer_sk, peer_pk = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=peer_id))
        peers: dict[str, PeerData] = {}
        writer = MemoryWriter()
        history = {}
        fake_auth = {
            "id_token": "hdr.pay.sig-token",
            "email": "alice@example.com",
            "google_sub": "sub-alice",
        }

        async def send_auth_msg():
            await add_peer(
                peer_id_str,
                peer_id,
                serialize_public_key(peer_pk),
                client_id,
                sk,
                self.salt_srv,
            )
            await send_chat_message(writer, client_id, peer_id_str, "Oi autenticado")

        with (
            patch("client.peers", peers),
            patch("client.history", history),
            patch("client.auth", fake_auth),
        ):
            asyncio.run(send_auth_msg())

        self.assertEqual(len(writer.frames), 1)
        framed = writer.frames[0]
        envelope = framed[4:]
        token_out, e2e_frame = decode_authenticated_message(envelope)
        self.assertEqual(token_out, "hdr.pay.sig-token")

        receiver_peers: dict[str, PeerData] = {}
        with patch("client.peers", receiver_peers), patch("client.history", {}):
            asyncio.run(
                add_peer(
                    str(uuid.UUID(bytes=client_id)),
                    client_id,
                    serialize_public_key(client_pk),
                    peer_id,
                    peer_sk,
                    self.salt_srv,
                )
            )
        _, plaintext = validate_and_decrypt_frame(e2e_frame, peer_id, receiver_peers)
        self.assertEqual(plaintext.decode("utf-8"), "Oi autenticado")

    def test_receive_messages_reports_server_auth_fail_on_message_rejection(self):
        client_id = uuid.uuid4().bytes
        sk, _ = generate_key_pair()
        history = {}
        fail_payload = encode_auth_fail(AUTH_FAIL_EXPIRED_TOKEN)

        async def run_recv():
            reader = asyncio.StreamReader()
            reader.feed_data(len(fail_payload).to_bytes(4, "big") + fail_payload)
            reader.feed_eof()
            await receive_messages(reader, client_id, sk, b"unused-cert")

        with patch("client.history", history):
            asyncio.run(run_recv())

        self.assertIn("*", history)
        self.assertIn("Login expirado", history["*"][0]["message"])

    def test_ensure_fresh_tokens_renews_access_token_and_notifies_server(self):
        fake_auth = {
            "access_token": "ya29.antigo",
            "refresh_token": "1//refresh-xyz",
            "id_token": "old.jwt.token",
            "email": "alice@example.com",
            "google_sub": "sub-999",
            "expires_at": "1000.0",
        }
        writer = MemoryWriter()
        cfg = Config(
            domain="localhost",
            port=8443,
            bind="127.0.0.1",
            google_client_id="cid",
            google_client_secret="csec",
            allowed_email_domains=(),
            blocked_google_subs=(),
            max_sessions_per_user=2,
            cert_dir="certs/tls",
            server_cert_path="certs/tls/fullchain.pem",
        )

        def refresh_handler(form):
            self.assertEqual(form["grant_type"], "refresh_token")
            self.assertEqual(form["refresh_token"], "1//refresh-xyz")
            return 200, {
                "access_token": "ya29.novo-gerado",
                "id_token": "new.jwt.token",
                "expires_in": 3600,
                "token_type": "Bearer",
            }

        with MockTokenServer(refresh_handler) as srv, patch("client.auth", fake_auth):
            # Ainda longe de expirar (now=100 < 1000-60) -> não renova
            renewed_early = asyncio.run(
                ensure_fresh_tokens(cfg, writer=writer, now=100.0, token_endpoint=srv.url)
            )
            self.assertFalse(renewed_early)
            self.assertEqual(fake_auth["access_token"], "ya29.antigo")

            # Dentro da janela de expiração (now=960 >= 1000-60) -> renova via refresh_token!
            renewed = asyncio.run(
                ensure_fresh_tokens(
                    cfg,
                    writer=writer,
                    now=960.0,
                    token_endpoint=srv.url,
                    userinfo_endpoint=srv.userinfo_url,
                )
            )
            self.assertTrue(renewed)
            self.assertEqual(fake_auth["access_token"], "ya29.novo-gerado")
            self.assertEqual(fake_auth["id_token"], "new.jwt.token")
            self.assertEqual(len(writer.frames), 1)
            acc_sent, id_sent = decode_token_refresh(writer.frames[0][4:])
            self.assertEqual(acc_sent, "ya29.novo-gerado")
            self.assertEqual(id_sent, "new.jwt.token")

        # receive_messages trata AUTH_OK de confirmação do refresh limpo
        history = {}
        ok_payload = encode_auth_ok("alice@example.com")

        async def run_recv_ok():
            reader = asyncio.StreamReader()
            reader.feed_data(len(ok_payload).to_bytes(4, "big") + ok_payload)
            reader.feed_eof()
            await receive_messages(reader, uuid.uuid4().bytes, generate_key_pair()[0], b"cert")

        with patch("client.history", history):
            asyncio.run(run_recv_ok())
        self.assertIn("refresh_token", history["*"][0]["message"])


if __name__ == "__main__":
    unittest.main()
