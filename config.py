"""Configuração centralizada do WhatsUp TP4 carregada via variáveis de ambiente/.env."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _parse_csv(value: str, *, lowercase: bool = False) -> tuple[str, ...]:
    items: list[str] = []
    for raw in value.split(","):
        cleaned = raw.strip()
        if not cleaned:
            continue
        items.append(cleaned.lower() if lowercase else cleaned)
    return tuple(items)


def _parse_positive_int(raw: str, name: str, default: int) -> int:
    text = raw.strip()
    if not text:
        return default
    try:
        parsed = int(text)
    except ValueError as exc:
        raise ValueError(f"{name} deve ser um inteiro positivo, recebido: {raw!r}") from exc
    if parsed <= 0:
        raise ValueError(f"{name} deve ser maior que zero, recebido: {parsed}")
    return parsed


@dataclass(frozen=True)
class Config:
    domain: str
    port: int
    bind: str
    google_client_id: str
    google_client_secret: str
    allowed_email_domains: tuple[str, ...]
    blocked_google_subs: tuple[str, ...]
    max_sessions_per_user: int
    cert_dir: str
    # Compatibilidade com demonstrações offline antigas; o cliente não usa pinning.
    server_cert_path: str


def load_config(dotenv_path: str | Path | None = None, *, override: bool = False) -> Config:
    """Carrega variáveis do .env (se existir) e retorna um objeto Config imutável."""
    load_dotenv(dotenv_path=dotenv_path, override=override)

    domain = os.getenv("WHTS_DOMAIN", "localhost").strip() or "localhost"
    port = _parse_positive_int(os.getenv("WHTS_TLS_PORT", "8443"), "WHTS_TLS_PORT", 8443)
    bind = os.getenv("WHTS_BIND", "0.0.0.0").strip() or "0.0.0.0"
    google_client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    google_client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    allowed_email_domains = _parse_csv(
        os.getenv("ALLOWED_EMAIL_DOMAINS", ""), lowercase=True
    )
    blocked_google_subs = _parse_csv(os.getenv("BLOCKED_GOOGLE_SUBS", ""))
    max_sessions_per_user = _parse_positive_int(
        os.getenv("MAX_SESSIONS_PER_USER", "2"), "MAX_SESSIONS_PER_USER", 2
    )
    cert_dir = os.getenv("CERT_DIR", "certs/tls").strip() or "certs/tls"
    server_cert_path = (
        os.getenv("SERVER_CERT_PATH", f"{cert_dir}/fullchain.pem").strip()
        or f"{cert_dir}/fullchain.pem"
    )

    return Config(
        domain=domain,
        port=port,
        bind=bind,
        google_client_id=google_client_id,
        google_client_secret=google_client_secret,
        allowed_email_domains=allowed_email_domains,
        blocked_google_subs=blocked_google_subs,
        max_sessions_per_user=max_sessions_per_user,
        cert_dir=cert_dir,
        server_cert_path=server_cert_path,
    )


cfg = load_config()
