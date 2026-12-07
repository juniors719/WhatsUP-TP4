"""Demonstração TP4: usuário não autenticado ou com token adulterado é rejeitado.

Uso:
  python -m tools.tampered_token              # testa contra o servidor TLS configurado no .env
  python -m tools.tampered_token --local-demo # roda demo autocontida offline (TLS 1.3 + OIDC simulado)
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import secrets
import tempfile
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import client
import server
from config import Config, load_config
from protocol.auth_frames import (
    decode_auth_result,
    encode_auth,
    encode_authenticated_message,
    recv_auth_frame,
    send_auth_frame,
    send_authenticated_message_frame,
)
from protocol.framing import send_frame
from protocol.keys import generate_key_pair, serialize_public_key
from protocol.tls import server_context
from tests.test_jwt_validation import FakeJWKS
from tests.test_tls import generate_test_tls_pki
from tools.generate_certificate import generate_server_credentials


def _tamper_jwt_payload(token: str, new_email: str = "admin-forjado@ufc.br") -> str:
    """Altera o payload de um JWT sem conseguir refazer a assinatura RS256."""
    header_b64, payload_b64, sig_b64 = token.split(".")
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))
    claims["email"] = new_email
    forged_payload = (
        base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header_b64}.{forged_payload}.{sig_b64}"


def _build_forged_jwt(audience: str, nonce: str) -> str:
    """Cria um JWT assinado por chave RSA desconhecida (não pertence às JWKS do Google)."""
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    return jwt.encode(
        {
            "iss": "https://accounts.google.com",
            "aud": audience or "fake-aud.apps.googleusercontent.com",
            "sub": "attacker-sub-000",
            "email": "invasor@example.com",
            "email_verified": True,
            "nonce": nonce,
            "iat": now,
            "exp": now + 600,
        },
        attacker_key,
        algorithm="RS256",
        headers={"kid": "chave-desconhecida-atacante"},
    )


async def run_against_live_server() -> None:
    cfg = load_config()
    print(f"=== DEMO DE REJEIÇÃO CONTRA SERVIDOR REAL ({cfg.domain}:{cfg.port}) ===\n")

    # Cenário 1: JWT assinado por chave falsa -> bad_signature
    nonce = secrets.token_urlsafe(32)
    forged_jwt = _build_forged_jwt(cfg.google_client_id, nonce)
    reader, writer = await client.connect_tls(cfg.domain, cfg.port)
    ssl_obj = writer.get_extra_info("ssl_object")
    print(f"[1] Túnel estabelecido: {ssl_obj.version()} / {ssl_obj.cipher()[0]}")
    await send_auth_frame(writer, encode_auth(forged_jwt, nonce))
    ok, reason = decode_auth_result(await recv_auth_frame(reader))
    print(f"    Envio de ID Token forjado -> AUTH_OK={ok}, motivo={reason!r}")
    assert not ok
    writer.close()
    await writer.wait_closed()

    # Cenário 2: Pular fase AUTH enviando frame de registro TP3 diretamente -> malformed
    reader2, writer2 = await client.connect_tls(cfg.domain, cfg.port)
    _, pk = generate_key_pair()
    await send_frame(writer2, uuid.uuid4().bytes + serialize_public_key(pk))
    ok2, reason2 = decode_auth_result(await recv_auth_frame(reader2))
    print(f"[2] Registro TP3 enviado sem AUTH -> AUTH_OK={ok2}, motivo={reason2!r}")
    assert not ok2 and reason2 == "malformed"
    writer2.close()
    await writer2.wait_closed()

    print("\n[OK] Servidor rejeitou todas as tentativas não autenticadas e encerrou as conexões.")


async def run_local_demo() -> None:
    print("=== DEMO LOCAL DE REJEIÇÃO DE AUTENTICAÇÃO (TLS 1.3 + OIDC SIMULADO) ===\n")
    aud = "demo-tp4.apps.googleusercontent.com"

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        tls_dir, ca_path = generate_test_tls_pki(base, hostname="localhost")
        rsa_priv, rsa_cert_bytes = generate_server_credentials(base / "rsa")
        oidc_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = FakeJWKS({"demo-k1": oidc_priv.public_key()})

        def mint(nonce: str, sub: str, email: str) -> str:
            now = int(time.time())
            return jwt.encode(
                {
                    "iss": "https://accounts.google.com",
                    "aud": aud,
                    "sub": sub,
                    "email": email,
                    "email_verified": True,
                    "nonce": nonce,
                    "iat": now - 2,
                    "exp": now + 600,
                },
                oidc_priv,
                algorithm="RS256",
                headers={"kid": "demo-k1"},
            )

        cfg = Config(
            domain="localhost",
            port=0,
            bind="127.0.0.1",
            google_client_id=aud,
            google_client_secret="demo-secret",
            allowed_email_domains=("ufc.br",),
            blocked_google_subs=("sub-bloqueado",),
            max_sessions_per_user=1,
            cert_dir=str(tls_dir),
            server_cert_path=str(base / "rsa" / "server.crt"),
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
                # 1) Token com claim adulterado (1 alteração no e-mail) -> bad_signature
                n1 = secrets.token_urlsafe(32)
                tampered = _tamper_jwt_payload(mint(n1, "sub-1", "alice@ufc.br"))
                r1, w1 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                await send_auth_frame(w1, encode_auth(tampered, n1))
                ok1, reason1 = decode_auth_result(await recv_auth_frame(r1))
                print(f"[1] Token adulterado (payload modificado) -> AUTH_OK={ok1}, motivo={reason1!r}")
                assert not ok1 and reason1 == "bad_signature"
                w1.close()
                await w1.wait_closed()

                # 2) Registro sem AUTH -> malformed
                r2, w2 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                _, pk2 = generate_key_pair()
                await send_frame(w2, uuid.uuid4().bytes + serialize_public_key(pk2))
                ok2, reason2 = decode_auth_result(await recv_auth_frame(r2))
                print(f"[2] Registro TP3 sem AUTH prévio          -> AUTH_OK={ok2}, motivo={reason2!r}")
                assert not ok2 and reason2 == "malformed"
                w2.close()
                await w2.wait_closed()

                # 3) Domínio fora da política -> domain_not_allowed
                n3 = secrets.token_urlsafe(32)
                r3, w3 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                await send_auth_frame(w3, encode_auth(mint(n3, "sub-3", "externo@outro.com"), n3))
                ok3, reason3 = decode_auth_result(await recv_auth_frame(r3))
                print(f"[3] Domínio não autorizado                -> AUTH_OK={ok3}, motivo={reason3!r}")
                assert not ok3 and reason3 == "domain_not_allowed"
                w3.close()
                await w3.wait_closed()

                # 4) Limite de sessões -> session_limit
                n4 = secrets.token_urlsafe(32)
                r4, w4 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                email4 = await client.authenticate_with_server(r4, w4, mint(n4, "sub-dup", "alice@ufc.br"), n4)
                _, pk4 = generate_key_pair()
                await send_frame(w4, uuid.uuid4().bytes + serialize_public_key(pk4))
                from protocol.framing import recv_frame
                await recv_frame(r4)
                await recv_frame(r4)

                n5 = secrets.token_urlsafe(32)
                r5, w5 = await client.connect_tls("localhost", port, host="127.0.0.1", cafile=str(ca_path))
                await send_auth_frame(w5, encode_auth(mint(n5, "sub-dup", "alice@ufc.br"), n5))
                ok5, reason5 = decode_auth_result(await recv_auth_frame(r5))
                print(f"[4] 2ª sessão p/ {email4} (max=1)     -> AUTH_OK={ok5}, motivo={reason5!r}")
                assert not ok5 and reason5 == "session_limit"

                # 5) Envio de mensagem na sessão já autenticada usando token adulterado -> bad_signature
                bad_msg_token = _tamper_jwt_payload(mint(n4, "sub-dup", "alice@ufc.br"))
                dummy_e2e = b"\x01" * 12 + uuid.uuid4().bytes * 2 + (0).to_bytes(8, "big") + b"\xEE" * 20
                await send_authenticated_message_frame(
                    w4, encode_authenticated_message(bad_msg_token, dummy_e2e)
                )
                ok6, reason6 = decode_auth_result(await recv_auth_frame(r4))
                print(f"[5] Mensagem enviada c/ token adulterado -> AUTH_OK={ok6}, motivo={reason6!r}")
                assert not ok6 and reason6 == "bad_signature"

                w4.close()
                w5.close()
                await w4.wait_closed()
                await w5.wait_closed()

    print("\n[OK] Todos os 5 cenários de rejeição confirmados!")


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo TP4 de rejeição de conexões não autenticadas.")
    parser.add_argument(
        "--local-demo",
        action="store_true",
        help="Executa demonstração autocontida offline com servidor TLS 1.3 e JWKS simulados.",
    )
    args = parser.parse_args()
    if args.local_demo:
        asyncio.run(run_local_demo())
    else:
        asyncio.run(run_against_live_server())


if __name__ == "__main__":
    main()
