"""Contextos TLS 1.3 obrigatórios para servidor e cliente (TP4)."""

from __future__ import annotations

import socket
import ssl
from pathlib import Path


def server_context(cert_dir: str | Path = "certs/tls") -> ssl.SSLContext:
    """Cria SSLContext do servidor exigindo TLS 1.3 e cadeia X.509 válida (Let's Encrypt)."""
    base_dir = Path(cert_dir)
    fullchain_path = base_dir / "fullchain.pem"
    privkey_path = base_dir / "privkey.pem"

    if not fullchain_path.is_file() or not privkey_path.is_file():
        raise FileNotFoundError(
            f"Certificado TLS não encontrado em '{base_dir}'. "
            "Coloque 'fullchain.pem' e 'privkey.pem' (emitidos pelo Let's Encrypt) "
            "nesse diretório ou ajuste CERT_DIR no arquivo .env."
        )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(fullchain_path), keyfile=str(privkey_path))
    return ctx


def client_context(cafile: str | Path | None = None) -> ssl.SSLContext:
    """Cria SSLContext do cliente exigindo TLS 1.3, validação de AC e hostname.

    Em produção, ``cafile`` deve permanecer ``None`` para validar contra as ACs
    confiáveis do sistema (incluindo ISRG Root X1 / Let's Encrypt). O parâmetro
    ``cafile`` existe apenas para injeção de AC descartável em testes offline e
    nunca desativa verificação de certificado ou hostname.
    """
    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=str(cafile) if cafile is not None else None,
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def format_tls_error(exc: BaseException, domain: str, port: int) -> str:
    """Converte erros comuns de TLS/rede em mensagens amigáveis em PT-BR."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        detail = getattr(exc, "verify_message", None) or str(exc)
        return (
            f"Certificado ou hostname TLS inválido para '{domain}' — "
            "confira WHTS_DOMAIN e se o certificado Let's Encrypt é válido "
            f"({detail})."
        )
    if isinstance(exc, ssl.SSLError):
        return (
            f"Falha no handshake TLS 1.3 com {domain}:{port} — "
            f"verifique se o servidor está usando TLS 1.3 ({exc})."
        )
    if isinstance(exc, ConnectionRefusedError):
        return (
            f"Servidor inacessível em {domain}:{port} (conexão recusada) — "
            "verifique se server.py está em execução e se a porta está aberta."
        )
    if isinstance(exc, socket.gaierror):
        return (
            f"Falha na resolução DNS para '{domain}' — "
            "confira WHTS_DOMAIN e sua conexão de rede."
        )
    if isinstance(exc, TimeoutError):
        return f"Tempo esgotado ao conectar em {domain}:{port}."
    return f"Erro de conexão com {domain}:{port}: {exc}"
