from __future__ import annotations
import asyncio
import secrets
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import jwt
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from jwt import PyJWKClientError
import client
import server
from config import Config
from protocol.admin import verify_admin_frame
from protocol.auth_frames import (
    decode_auth_result,
    encode_auth,
    encode_authenticated_message,
    encode_token_refresh,
    recv_auth_frame,
    send_auth_frame,
    send_authenticated_message_frame,
)
from protocol.crypto import decrypt_e2e_message, derive_e2e_keys, encrypt_e2e_message
from protocol.framing import recv_frame, send_frame
from protocol.handshake import verify_server_handshake_response
from protocol.keys import generate_key_pair, serialize_public_key
from protocol.tls import load_server_identity, server_context

DEMO_AUDIENCE = "offline-demo.apps.googleusercontent.com"
DEMO_KID = "offline-google-signing-key"
DEMO_MESSAGE = "SEGREDO_E2E_que_so_B_deve_ler"

#--------------------------------------------------------------------------------------

def create_demo_tls_pki(directory: Path) -> Path:
    """Cria uma CA e um certificado TLS de localhost, ambos descartaveis."""
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WhatsUp Demo CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    tls_dir = directory / "tls"
    tls_dir.mkdir()
    (tls_dir / "fullchain.pem").write_bytes(
        server_cert.public_bytes(serialization.Encoding.PEM)
        + ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    (tls_dir / "privkey.pem").write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    ca_path = directory / "demo-ca.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    return ca_path

class DemoJWKS:
    """Substitui a consulta JWKS do Google por uma chave local da demonstracao."""

    def __init__(self, public_key: rsa.RSAPublicKey) -> None:
        self.public_key = public_key

    def get_signing_key_from_jwt(self, token: str) -> SimpleNamespace:
        if jwt.get_unverified_header(token).get("kid") != DEMO_KID:
            raise PyJWKClientError("kid desconhecido na JWKS simulada")
        return SimpleNamespace(key=self.public_key)

def create_demo_id_token(
    private_key: rsa.RSAPrivateKey,
    nonce: str,
    subject: str,
    email: str,
) -> str:
    """Emite um ID Token OIDC local com os claims exigidos pelo servidor."""
    now = int(time.time())
    return jwt.encode(
        {
            "iss": "https://accounts.google.com",
            "aud": DEMO_AUDIENCE,
            "sub": subject,
            "email": email,
            "email_verified": True,
            "nonce": nonce,
            "iat": now - 1,
            "exp": now + 300,
        },
        private_key,
        algorithm="RS256",
        headers={"kid": DEMO_KID},
    )

class RecordingTCPProxy:
    """Relay TCP simples que guarda os bytes TLS vistos por um observador de rede."""

    def __init__(self, backend_port: int) -> None:
        self.backend_port = backend_port
        self.wire_capture = bytearray()
        self._server: asyncio.AbstractServer | None = None
        self._handlers: set[asyncio.Task[None]] = set()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._accept, "127.0.0.1", 0)

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            raise RuntimeError("Proxy de captura ainda nao foi iniciado")
        return int(self._server.sockets[0].getsockname()[1])

    def _accept(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._relay(reader, writer))
        self._handlers.add(task)
        task.add_done_callback(self._handlers.discard)

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(
                "127.0.0.1",
                self.backend_port,
            )

            async def forward(
                source: asyncio.StreamReader,
                destination: asyncio.StreamWriter,
            ) -> None:
                while data := await source.read(65536):
                    self.wire_capture.extend(data)
                    destination.write(data)
                    await destination.drain()
                if destination.can_write_eof():
                    destination.write_eof()
                    await destination.drain()

            await asyncio.gather(
                forward(client_reader, upstream_writer),
                forward(upstream_reader, client_writer),
            )
        finally:
            client_writer.close()
            if upstream_writer is not None:
                upstream_writer.close()
            await asyncio.gather(
                client_writer.wait_closed(),
                *(
                    [upstream_writer.wait_closed()]
                    if upstream_writer is not None
                    else []
                ),
                return_exceptions=True,
            )

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        await self.wait_for_idle()

    async def wait_for_idle(self) -> None:
        if self._handlers:
            await asyncio.gather(*tuple(self._handlers), return_exceptions=True)

async def close_writers(writers: list[asyncio.StreamWriter]) -> None:
    for writer in writers:
        writer.close()
    if writers:
        await asyncio.gather(
            *(writer.wait_closed() for writer in writers),
            return_exceptions=True,
        )

async def run_demo() -> None:
    print("=" * 72)
    print("DEMONSTRACAO")
    print("=" * 72)

    with tempfile.TemporaryDirectory(prefix="whatsup-demo-") as temp_dir:
        root = Path(temp_dir)
        ca_path = create_demo_tls_pki(root)
        tls_dir = root / "tls"
        server_private_key, server_cert_bytes = load_server_identity(tls_dir)

        oidc_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        jwks = DemoJWKS(oidc_private_key.public_key())
        runtime_config = Config(
            domain="localhost",
            port=0,
            bind="127.0.0.1",
            google_client_id=DEMO_AUDIENCE,
            google_client_secret="offline-only",
            allowed_email_domains=("demo.invalid",),
            blocked_google_subs=(),
            max_sessions_per_user=2,
            cert_dir=str(tls_dir),
            server_cert_path=str(tls_dir / "fullchain.pem"),
        )
        demo_access_profiles = {
            "ya29.demo-alice": {"sub": "demo-sub-a", "email": "alice@demo.invalid", "email_verified": True},
            "ya29.demo-alice-refreshed": {"sub": "demo-sub-a", "email": "alice@demo.invalid", "email_verified": True},
            "ya29.demo-bob": {"sub": "demo-sub-b", "email": "bob@demo.invalid", "email_verified": True},
            "ya29.demo-charlie": {"sub": "demo-sub-msg", "email": "charlie@demo.invalid", "email_verified": True},
        }
        server_sessions: dict[str, server.SessionData] = {}
        client_writers: list[asyncio.StreamWriter] = []
        proxy: RecordingTCPProxy | None = None
        tcp_server: asyncio.AbstractServer | None = None

        with (
            patch.object(server, "sessions", server_sessions),
            patch.object(server, "SERVER_PRIV_KEY", server_private_key),
            patch.object(server, "SERVER_CERT_BYTES", server_cert_bytes),
        ):
            try:
                # 1. Inicia o servidor
                tcp_server = await asyncio.start_server(
                    lambda reader, writer: server.handle_client(
                        reader,
                        writer,
                        runtime_cfg=runtime_config,
                        jwks=jwks,
                        userinfo_fn=lambda tok: demo_access_profiles[tok],
                    ),
                    "127.0.0.1",
                    0,
                    ssl=server_context(tls_dir),
                )
                server_port = int(tcp_server.sockets[0].getsockname()[1])

                # 2. Interpoe um relay TCP passivo para guardar os bytes em transito.
                proxy = RecordingTCPProxy(server_port)
                await proxy.start()

                async def connect_demo_client() -> tuple[
                    asyncio.StreamReader,
                    asyncio.StreamWriter,
                ]:
                    reader, writer = await client.connect_tls(
                        "localhost",
                        proxy.port,
                        host="127.0.0.1",
                        cafile=str(ca_path),
                    )
                    client_writers.append(writer)
                    return reader, writer

                print("\n[1/4] TLS 1.3 e autenticacao dos dois clientes")
                nonce_a = secrets.token_urlsafe(32)
                token_a = create_demo_id_token(
                    oidc_private_key,
                    nonce_a,
                    "demo-sub-a",
                    "alice@demo.invalid",
                )
                reader_a, writer_a = await connect_demo_client()
                email_a = await client.authenticate_with_server(
                    reader_a,
                    writer_a,
                    token_a,
                    nonce_a,
                    access_token="ya29.demo-alice",
                )
                tls_a = writer_a.get_extra_info("ssl_object")
                print(
                    f"  Cliente A autenticado como {email_a}; "
                    f"{tls_a.version()} / {tls_a.cipher()[0]}"
                )

                id_a = uuid.uuid4().bytes
                private_a, public_a = generate_key_pair()
                public_a_bytes = serialize_public_key(public_a)
                await send_frame(writer_a, id_a + public_a_bytes)
                cert_a = tls_a.getpeercert(binary_form=True)
                verify_server_handshake_response(
                    await recv_frame(reader_a),
                    cert_a,
                    public_a_bytes,
                    id_a,
                )
                peers_a = int.from_bytes(await recv_frame(reader_a), "big")
                assert peers_a == 0

                nonce_b = secrets.token_urlsafe(32)
                token_b = create_demo_id_token(
                    oidc_private_key,
                    nonce_b,
                    "demo-sub-b",
                    "bob@demo.invalid",
                )
                reader_b, writer_b = await connect_demo_client()
                email_b = await client.authenticate_with_server(
                    reader_b,
                    writer_b,
                    token_b,
                    nonce_b,
                    access_token="ya29.demo-bob",
                )
                tls_b = writer_b.get_extra_info("ssl_object")
                print(
                    f"  Cliente B autenticado como {email_b}; "
                    f"{tls_b.version()} / {tls_b.cipher()[0]}"
                )

                id_b = uuid.uuid4().bytes
                private_b, public_b = generate_key_pair()
                public_b_bytes = serialize_public_key(public_b)
                await send_frame(writer_b, id_b + public_b_bytes)
                cert_b = tls_b.getpeercert(binary_form=True)
                verify_server_handshake_response(
                    await recv_frame(reader_b),
                    cert_b,
                    public_b_bytes,
                    id_b,
                )
                peers_b = int.from_bytes(await recv_frame(reader_b), "big")
                assert peers_b == 1

                # 3. Clientes validam os anuncios assinados e derivam chaves E2E.
                announcement_b_knows_a = verify_admin_frame(
                    await recv_frame(reader_b),
                    cert_b,
                    id_b,
                    None,
                )
                announcement_a_knows_b = verify_admin_frame(
                    await recv_frame(reader_a),
                    cert_a,
                    id_a,
                    None,
                )
                assert announcement_b_knows_a.announced_id == id_a
                assert announcement_a_knows_b.announced_id == id_b
                assert announcement_b_knows_a.salt_srv == announcement_a_knows_b.salt_srv

                key_a_send, _, iv_a = derive_e2e_keys(
                    private_a,
                    announcement_a_knows_b.public_key,
                    id_a,
                    id_b,
                    announcement_a_knows_b.salt_srv,
                )
                _, key_b_recv, _ = derive_e2e_keys(
                    private_b,
                    announcement_b_knows_a.public_key,
                    id_b,
                    id_a,
                    announcement_b_knows_a.salt_srv,
                )

                print("\n[2/4] O relay valida o ID Token na mensagem e encaminha sem decifrar")
                e2e_frame, _ = encrypt_e2e_message(
                    id_a,
                    id_b,
                    DEMO_MESSAGE.encode("utf-8"),
                    key_a_send,
                    iv_a,
                    0,
                )
                await send_authenticated_message_frame(
                    writer_a,
                    encode_authenticated_message(token_a, e2e_frame),
                )
                relayed_frame = await asyncio.wait_for(recv_frame(reader_b), timeout=3.0)

                relay_sessions = list(server_sessions.values())
                assert len(relay_sessions) == 2
                assert all(
                    "private_key" not in session
                    and "key_send" not in session
                    and "key_recv" not in session
                    for session in relay_sessions
                )
                print("  Estado de sessao do servidor contem IDs/chaves publicas, nao chaves E2E.")

                # Simula a tentativa do relay sem a chave E2E: a tag autentica
                # impede que uma chave incorreta produza plaintext.
                try:
                    decrypt_e2e_message(
                        relayed_frame,
                        secrets.token_bytes(16),
                        id_b,
                        None,
                    )
                except InvalidTag:
                    print("  Tentativa do relay com chave indisponivel: InvalidTag; sem plaintext.")
                else:
                    raise AssertionError("Relay conseguiu decifrar a mensagem E2E")

                _, plaintext, _, sequence, _ = decrypt_e2e_message(
                    relayed_frame,
                    key_b_recv,
                    id_b,
                    None,
                )
                assert plaintext.decode("utf-8") == DEMO_MESSAGE
                print(f"  Destinatario B decifrou seq={sequence}: {plaintext.decode('utf-8')}")

                # Simula renovacao via refresh_token gerando novo access_token e novo id_token
                refreshed_token_a = create_demo_id_token(
                    oidc_private_key,
                    nonce_a,
                    "demo-sub-a",
                    "alice@demo.invalid",
                )
                await send_auth_frame(
                    writer_a,
                    encode_token_refresh("ya29.demo-alice-refreshed", refreshed_token_a),
                )
                ok_ref, email_ref = decode_auth_result(await recv_auth_frame(reader_a))
                assert ok_ref and email_ref == "alice@demo.invalid"
                print("  Renovacao via refresh_token OK: novo access_token validado pelo servidor.")

                print("\n[3/4] TLS protege os dados da aplicacao contra observacao na rede")
                # Fecha os clientes autenticados para esvaziar os relays de captura.
                await close_writers([writer_a, writer_b])
                await proxy.wait_for_idle()
                raw_traffic = bytes(proxy.wire_capture)
                assert b"\x17\x03\x03" in raw_traffic, (
                    "A captura nao contem registros TLS 1.3 cifrados esperados"
                )
                hidden_values = [
                    email_a.encode("utf-8"),
                    email_b.encode("utf-8"),
                    token_a.encode("ascii"),
                    token_b.encode("ascii"),
                    id_a,
                    id_b,
                    public_a_bytes,
                    public_b_bytes,
                    DEMO_MESSAGE.encode("utf-8"),
                ]
                assert all(value not in raw_traffic for value in hidden_values), (
                    "Um dado da aplicacao apareceu em claro na captura TCP"
                )
                print("  A captura TCP contem registros TLS cifrados.")
                print("  Emails, tokens, IDs, chaves publicas e plaintext nao aparecem em claro.")
                print(
                    "  Limite: IPs, portas, tamanhos e tempos dos pacotes continuam visiveis; "
                    "o servidor, como ponta TLS, ve os dados recebidos."
                )

                print("\n[4/4] O servidor rejeita clientes sem autenticacao valida")
                reader_unauth, writer_unauth = await connect_demo_client()
                _, public_unauth = generate_key_pair()
                # Envia um registro diretamente, pulando o frame AUTH esperado.
                await send_frame(
                    writer_unauth,
                    b"\x00" * 16 + serialize_public_key(public_unauth),
                )
                accepted_unauth, reason_unauth = decode_auth_result(
                    await recv_auth_frame(reader_unauth)
                )
                assert not accepted_unauth and reason_unauth == "malformed"
                print(
                    f"  Registro sem AUTH: AUTH_OK={accepted_unauth}, "
                    f"motivo={reason_unauth!r}"
                )

                reader_forged, writer_forged = await connect_demo_client()
                nonce_forged = secrets.token_urlsafe(32)
                attacker_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048,
                )
                forged_token = create_demo_id_token(
                    attacker_key,
                    nonce_forged,
                    "forged-sub",
                    "intruder@demo.invalid",
                )
                await send_auth_frame(
                    writer_forged,
                    encode_auth(forged_token, nonce_forged),
                )
                accepted_forged, reason_forged = decode_auth_result(
                    await recv_auth_frame(reader_forged)
                )
                assert not accepted_forged and reason_forged == "bad_signature"
                print(
                    f"  ID Token assinado por outra chave: AUTH_OK={accepted_forged}, "
                    f"motivo={reason_forged!r}"
                )

                reader_msg_unauth, writer_msg_unauth = await connect_demo_client()
                nonce_msg = secrets.token_urlsafe(32)
                tok_msg = create_demo_id_token(
                    oidc_private_key,
                    nonce_msg,
                    "demo-sub-msg",
                    "charlie@demo.invalid",
                )
                await client.authenticate_with_server(
                    reader_msg_unauth,
                    writer_msg_unauth,
                    tok_msg,
                    nonce_msg,
                )
                cid_msg = uuid.uuid4().bytes
                _, pub_msg = generate_key_pair()
                await send_frame(writer_msg_unauth, cid_msg + serialize_public_key(pub_msg))
                await recv_frame(reader_msg_unauth)  # handshake
                await recv_frame(reader_msg_unauth)  # num_peers = 0
                raw_e2e_without_token = (
                    b"\x01" * 12
                    + cid_msg
                    + uuid.uuid4().bytes
                    + (0).to_bytes(8, "big")
                    + b"\xAA" * 20
                )
                await send_frame(writer_msg_unauth, raw_e2e_without_token)
                accepted_msg, reason_msg = decode_auth_result(
                    await recv_auth_frame(reader_msg_unauth)
                )
                assert not accepted_msg and reason_msg == "malformed"
                print(
                    f"  Mensagem enviada sem ID Token OIDC: AUTH_OK={accepted_msg}, "
                    f"motivo={reason_msg!r}"
                )

                await close_writers([writer_unauth, writer_forged, writer_msg_unauth])
                await proxy.close()
                print("\n[OK] As tres propriedades foram demonstradas.")
            finally:
                await close_writers(client_writers)
                if proxy is not None:
                    await proxy.close()
                if tcp_server is not None:
                    tcp_server.close()
                    await tcp_server.wait_closed()


def main() -> None:
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
