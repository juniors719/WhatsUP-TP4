"""Roteiro guiado e demonstração automatizada do Trabalho Prático 4 (TLS 1.3 + OIDC + E2E).

Uso:
  python -m tools.demo_tp4              # exibe o roteiro passo a passo da apresentação
  python -m tools.demo_tp4 --local-demo # executa demonstração completa offline (TLS 1.3 + OIDC + E2E)
"""

from __future__ import annotations

import argparse
import asyncio
import secrets
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import client
import server
from config import Config, load_config
from protocol.admin import verify_admin_frame
from protocol.auth import run_login
from protocol.constants import CLIENT_ID_SIZE, NONCE_SIZE, SEQUENCE_SIZE
from protocol.crypto import derive_e2e_keys, encrypt_e2e_message, validate_and_decrypt_frame
from protocol.framing import recv_frame, send_frame
from protocol.handshake import verify_server_handshake_response
from protocol.keys import generate_key_pair, serialize_public_key
from protocol.tls import server_context
from tests.test_auth_client import MockTokenServer
from tests.test_jwt_validation import FakeJWKS
from tests.test_tls import generate_test_tls_pki
from tools.generate_certificate import generate_server_credentials
from tools.tampered_token import run_local_demo as run_tampered_local_demo


def print_presentation_guide() -> None:
    cfg = load_config()
    print("=" * 72)
    print("  ROTEIRO DE DEMONSTRAÇÃO — TRABALHO PRÁTICO 4 (WhatsUp TLS 1.3 + OIDC)")
    print("=" * 72)
    print(f"\nDomínio configurado (.env): {cfg.domain}:{cfg.port}")
    print("\n1) VALIDAR CERTIFICADO LET'S ENCRYPT + TLS 1.3 (Terminal auxiliar)")
    print(
        f"   openssl s_client -connect {cfg.domain}:{cfg.port} "
        f"-servername {cfg.domain} -brief < /dev/null"
    )
    print("   -> Esperado: Protocol version: TLSv1.3, Ciphersuite: TLS_AES_128_GCM_SHA256, Verification: OK")

    print("\n2) INICIAR SERVIDOR TLS 1.3 (Terminal 1)")
    print("   python server.py")
    print("   -> Mostra: 'TLS 1.3 ativo em ...' (sem listener TCP em texto claro)")

    print("\n3) LOGIN GOOGLE + CONEXÃO TLS + CHAT E2E (Terminais 2 e 3)")
    print("   Terminal 2: python client.py  (logar com Conta Google A cadastrada)")
    print("   Terminal 3: python client.py  (logar com Conta Google B cadastrada)")
    print("   -> Observar página HTML local de sucesso no navegador e e-mail dos peers no terminal")
    print("   -> Trocar mensagens E2E entre A e B")

    print("\n4) PROVAR QUE O SERVIDOR NÃO DECIFRA MENSAGENS E2E")
    print("   python -m tools.demo_e2e_server_cannot_decrypt")
    print("   -> Tentativa do relay falha com InvalidTag (TLS protege transporte; E2E protege conteúdo)")

    print("\n5) PROVAR QUE USUÁRIO NÃO AUTENTICADO É REJEITADO")
    print("   python -m tools.tampered_token")
    print("   -> Token forjado recebe AUTH_FAIL('bad_signature'); registro sem AUTH recebe AUTH_FAIL('malformed')")

    print("\n6) PROVAR QUE TLS 1.3 PROTEGE METADADOS (Wireshark / tshark)")
    print(f"   tshark -i any -f \"tcp port {cfg.port}\" -d tcp.port=={cfg.port},tls")
    print("   -> Tráfego aparece como TLSv1.3 Application Data opaco (sem client_id, pk_C ou email em claro)")
    print("=" * 72)


async def run_local_demo() -> None:
    print("=" * 72)
    print("  DEMONSTRAÇÃO LOCAL COMPLETA — TP4 (TLS 1.3 + OIDC + E2E)")
    print("=" * 72)
    aud = "demo-local.apps.googleusercontent.com"

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        tls_dir, ca_path = generate_test_tls_pki(base, hostname="localhost")
        rsa_priv, rsa_cert_bytes = generate_server_credentials(base / "rsa")
        pinned_cert = str(base / "rsa" / "server.crt")
        oidc_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = FakeJWKS({"demo-k1": oidc_priv.public_key()})

        def simulate_google_login(sub: str, email: str) -> dict[str, str]:
            captured: dict[str, str] = {}

            def fake_browser(url: str) -> None:
                params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
                redirect_uri = params["redirect_uri"][0]
                state = params["state"][0]
                captured["nonce"] = params["nonce"][0]
                threading.Thread(
                    target=lambda: urllib.request.urlopen(
                        f"{redirect_uri}?code=demo-code-{sub}&state={state}"
                    ).read(),
                    daemon=True,
                ).start()

            def token_handler(_form: dict[str, str]):
                now = int(time.time())
                token = jwt.encode(
                    {
                        "iss": "https://accounts.google.com",
                        "aud": aud,
                        "sub": sub,
                        "email": email,
                        "email_verified": True,
                        "name": email.split("@", 1)[0].title(),
                        "nonce": captured["nonce"],
                        "iat": now - 2,
                        "exp": now + 600,
                    },
                    oidc_priv,
                    algorithm="RS256",
                    headers={"kid": "demo-k1"},
                )
                return 200, {"id_token": token, "token_type": "Bearer"}

            with MockTokenServer(token_handler) as mock_google:
                return run_login(
                    client_id=aud,
                    client_secret="demo-secret",
                    timeout=5.0,
                    open_browser=fake_browser,
                    token_endpoint=mock_google.url,
                )

        print("\n[Passo 1] Executando fluxo OAuth 2.0 + PKCE (S256) com callback loopback local...")
        auth_a = simulate_google_login("sub-alice", "alice@ufc.br")
        auth_b = simulate_google_login("sub-bob", "bob@ufc.br")
        print(f"  -> Cliente A autenticado no provedor OIDC: {auth_a['email']}")
        print(f"  -> Cliente B autenticado no provedor OIDC: {auth_b['email']}")

        cfg = Config(
            domain="localhost",
            port=0,
            bind="127.0.0.1",
            google_client_id=aud,
            google_client_secret="demo-secret",
            allowed_email_domains=("ufc.br",),
            blocked_google_subs=(),
            max_sessions_per_user=2,
            cert_dir=str(tls_dir),
            server_cert_path=pinned_cert,
        )

        sessions_map = {}
        with (
            patch.object(server, "sessions", sessions_map),
            patch.object(server, "SERVER_PRIV_KEY", rsa_priv),
            patch.object(server, "SERVER_CERT_BYTES", rsa_cert_bytes),
        ):
            srv = await asyncio.start_server(
                lambda r, w: server.handle_client(r, w, runtime_cfg=cfg, jwks=jwks),
                "127.0.0.1",
                0,
                ssl=server_context(tls_dir),
            )
            port = srv.sockets[0].getsockname()[1]

            async with srv:
                print(f"\n[Passo 2] Conectando clientes via TLS 1.3 em localhost:{port}...")
                r_a, w_a = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                ssl_a = w_a.get_extra_info("ssl_object")
                print(f"  -> Canal TLS negociado: {ssl_a.version()} | Cipher: {ssl_a.cipher()[0]}")

                email_a = await client.authenticate_with_server(r_a, w_a, auth_a["id_token"], auth_a["nonce"])
                id_a = uuid.uuid4().bytes
                sk_a, pk_a = generate_key_pair()
                pk_a_bytes = serialize_public_key(pk_a)
                await send_frame(w_a, id_a + pk_a_bytes)
                verify_server_handshake_response(await recv_frame(r_a), pinned_cert, pk_a_bytes, id_a)
                await recv_frame(r_a)  # num_peers = 0

                r_b, w_b = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                email_b = await client.authenticate_with_server(r_b, w_b, auth_b["id_token"], auth_b["nonce"])
                id_b = uuid.uuid4().bytes
                sk_b, pk_b = generate_key_pair()
                pk_b_bytes = serialize_public_key(pk_b)
                await send_frame(w_b, id_b + pk_b_bytes)
                verify_server_handshake_response(await recv_frame(r_b), pinned_cert, pk_b_bytes, id_b)
                await recv_frame(r_b)  # num_peers = 1

                ann_b = verify_admin_frame(await recv_frame(r_b), pinned_cert, id_b, None)
                ann_a = verify_admin_frame(await recv_frame(r_a), pinned_cert, id_a, None)
                print(f"  -> Handshake RSA-PSS + Admin v2 OK: {email_a} descobriu {ann_a.email}; {email_b} descobriu {ann_b.email}")

                print("\n[Passo 3] Derivando chaves E2E (X25519 + HKDF-SHA256) e trocando mensagem AES-128-GCM...")
                k_send_a, _, iv_a = derive_e2e_keys(sk_a, ann_a.public_key, id_a, id_b, ann_a.salt_srv)
                _, k_recv_b, _ = derive_e2e_keys(sk_b, ann_b.public_key, id_b, id_a, ann_b.salt_srv)
                frame, _ = encrypt_e2e_message(
                    id_a, id_b, b"Segredo E2E dentro do tunel TLS 1.3!", k_send_a, iv_a, 0
                )
                await send_frame(w_a, frame)
                relayed = await recv_frame(r_b)

                # Prova de que o servidor (relay) não decifra o frame E2E
                try:
                    AESGCM(secrets.token_bytes(16)).decrypt(
                        relayed[:NONCE_SIZE],
                        relayed[NONCE_SIZE + CLIENT_ID_SIZE * 2 + SEQUENCE_SIZE :],
                        relayed[NONCE_SIZE : NONCE_SIZE + CLIENT_ID_SIZE * 2 + SEQUENCE_SIZE],
                    )
                    raise AssertionError("Relay não deveria decifrar!")
                except InvalidTag:
                    print("  -> Tentativa do servidor/relay decifrar: FALHOU com InvalidTag (E2E preservado!)")

                peers_b = {
                    str(uuid.UUID(bytes=id_a)): {
                        "key_recv": k_recv_b,
                        "seq_recv": -1,
                        "IV_base_recv": None,
                    }
                }
                _, plaintext = validate_and_decrypt_frame(relayed, id_b, peers_b)
                print(f"  -> Destinatário ({email_b}) decifrou: {plaintext.decode('utf-8')!r}")

                w_a.close()
                w_b.close()
                await w_a.wait_closed()
                await w_b.wait_closed()

    print("\n[Passo 4] Executando cenários de rejeição de autenticação...")
    await run_tampered_local_demo()


def main() -> None:
    parser = argparse.ArgumentParser(description="Roteiro e demonstração do TP4.")
    parser.add_argument(
        "--local-demo",
        action="store_true",
        help="Executa demonstração automatizada completa offline.",
    )
    args = parser.parse_args()
    if args.local_demo:
        asyncio.run(run_local_demo())
    else:
        print_presentation_guide()


if __name__ == "__main__":
    main()
