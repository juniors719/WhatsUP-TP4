"""Validação de ID Token OIDC (Google JWKS) e políticas de autorização do servidor."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable
from typing import Any

import jwt
import requests
from jwt import PyJWKClient, PyJWKClientConnectionError, PyJWKClientError

from protocol.constants import (
    AUTH_FAIL_BAD_AUDIENCE,
    AUTH_FAIL_BAD_ISSUER,
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_DOMAIN_NOT_ALLOWED,
    AUTH_FAIL_EMAIL_NOT_VERIFIED,
    AUTH_FAIL_EXPIRED_TOKEN,
    AUTH_FAIL_INVALID_TOKEN,
    AUTH_FAIL_JWKS_UNAVAILABLE,
    AUTH_FAIL_NONCE_MISMATCH,
    AUTH_FAIL_REASONS,
    AUTH_FAIL_SESSION_LIMIT,
    AUTH_FAIL_USER_BLOCKED,
    MAX_TOKEN_AGE_SECONDS,
)

GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_USERINFO_URI = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_VALID_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})
JWT_LEEWAY_SECONDS = 60

_jwks_lock = threading.Lock()
_jwks_client: PyJWKClient | None = None


class AuthError(Exception):
    """Erro tipado de autenticação/autorização mapeável diretamente para AUTH_FAIL."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in AUTH_FAIL_REASONS:
            raise ValueError(f"Motivo de AuthError inválido: {reason!r}")
        self.reason = reason
        self.detail = detail
        super().__init__(detail or reason)


def _default_jwks() -> PyJWKClient:
    """Retorna singleton thread-safe de PyJWKClient com cache das chaves Google."""
    global _jwks_client
    with _jwks_lock:
        if _jwks_client is None:
            _jwks_client = PyJWKClient(
                GOOGLE_JWKS_URI,
                cache_keys=True,
                lifespan=86400,
            )
        return _jwks_client


def validate_id_token(
    token: str,
    expected_nonce: str,
    expected_audience: str,
    *,
    jwks: Any | None = None,
    max_token_age: int = MAX_TOKEN_AGE_SECONDS,
    leeway: int = JWT_LEEWAY_SECONDS,
    now: float | None = None,
    require_nonce: bool = True,
) -> dict[str, Any]:
  
    if not expected_audience:
        raise AuthError(
            AUTH_FAIL_BAD_AUDIENCE,
            "GOOGLE_CLIENT_ID não configurado no servidor",
        )
    if not isinstance(token, str) or token.count(".") != 2 or any(not p for p in token.split(".")):
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Formato de JWT inválido")

    try:
        # O header ainda não foi autenticado; aqui só rejeitamos algoritmos não permitidos.
        header = jwt.get_unverified_header(token)
    except jwt.DecodeError as exc:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Cabeçalho JWT malformado") from exc

    if header.get("alg") != "RS256":
        raise AuthError(AUTH_FAIL_BAD_SIGNATURE, "Algoritmo JWT não permitido (esperado RS256)")

    jwks_client = jwks if jwks is not None else _default_jwks()
    try:
        # O kid do header indica qual chave pública da JWKS deve verificar a assinatura.
        signing_key = jwks_client.get_signing_key_from_jwt(token)
    except (PyJWKClientConnectionError, OSError, TimeoutError) as exc:
        raise AuthError(AUTH_FAIL_JWKS_UNAVAILABLE, "Falha ao consultar JWKS do Google") from exc
    except PyJWKClientError as exc:
        raise AuthError(AUTH_FAIL_BAD_SIGNATURE, "Chave de assinatura (kid) não encontrada") from exc
    except jwt.DecodeError as exc:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "JWT malformado ao localizar chave") from exc

    try:
        # A validação do issuer é manual logo abaixo para aceitar os dois formatos Google.
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=expected_audience,
            leeway=leeway,
            options={
                "require": ["exp", "iat", "sub", "aud", "iss"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": False,
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthError(AUTH_FAIL_EXPIRED_TOKEN, "ID Token expirado") from exc
    except jwt.ImmatureSignatureError as exc:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Claim iat no futuro") from exc
    except jwt.InvalidAudienceError as exc:
        raise AuthError(AUTH_FAIL_BAD_AUDIENCE, "Audiência (aud) inválida") from exc
    except (jwt.InvalidSignatureError, jwt.InvalidAlgorithmError) as exc:
        raise AuthError(AUTH_FAIL_BAD_SIGNATURE, "Assinatura do ID Token inválida") from exc
    except (jwt.MissingRequiredClaimError, jwt.DecodeError, jwt.InvalidTokenError) as exc:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "ID Token inválido") from exc

    # PyJWT não verifica iss nesta chamada; só aceitamos os emissores oficiais do Google.
    if claims.get("iss") not in GOOGLE_VALID_ISSUERS:
        raise AuthError(AUTH_FAIL_BAD_ISSUER, "Emissor (iss) não reconhecido")

    # Além de exp, impõe um limite à idade do token com base em iat.
    iat = claims.get("iat")
    current_ts = time.time() if now is None else now
    if not isinstance(iat, (int, float)):
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Claim iat inválido")
    if iat - current_ts > leeway:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Claim iat no futuro")
    if current_ts - iat > max_token_age + leeway:
        raise AuthError(AUTH_FAIL_EXPIRED_TOKEN, "ID Token antigo demais (iat)")

    if require_nonce:
        if not expected_nonce or claims.get("nonce") != expected_nonce:
            raise AuthError(AUTH_FAIL_NONCE_MISMATCH, "Nonce do ID Token não confere")
    elif claims.get("nonce") and expected_nonce and claims.get("nonce") != expected_nonce:
        raise AuthError(AUTH_FAIL_NONCE_MISMATCH, "Nonce do ID Token não confere")

    if claims.get("email_verified") is not True:
        raise AuthError(AUTH_FAIL_EMAIL_NOT_VERIFIED, "E-mail Google não verificado")

    email = claims.get("email")
    sub = claims.get("sub")
    if not isinstance(email, str) or not email.strip() or not isinstance(sub, str) or not sub.strip():
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Claims sub/email ausentes")

    return claims


def authorize_user(
    claims: dict[str, Any],
    *,
    active_user_sessions: int = 0,
    allowed_domains: Iterable[str] = (),
    blocked_subs: Iterable[str] = (),
    max_sessions_per_user: int = 2,
) -> None:
    """Aplica políticas de autorização (domínio, blocklist por sub e limite de sessões)."""
    email = claims.get("email")
    sub = claims.get("sub")
    if not isinstance(email, str) or "@" not in email:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Endereço de e-mail malformado")

    local_part, domain = email.rsplit("@", 1)
    if not local_part.strip() or not domain.strip():
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Endereço de e-mail malformado")
    normalized_domain = domain.strip().lower()

    normalized_allowed = {d.strip().lower() for d in allowed_domains if d.strip()}
    if normalized_allowed and normalized_domain not in normalized_allowed:
        raise AuthError(AUTH_FAIL_DOMAIN_NOT_ALLOWED, f"Domínio não autorizado: {normalized_domain}")

    normalized_blocked = {s.strip() for s in blocked_subs if s.strip()}
    if isinstance(sub, str) and sub in normalized_blocked:
        raise AuthError(AUTH_FAIL_USER_BLOCKED, "Usuário bloqueado pelo servidor")

    if active_user_sessions >= max_sessions_per_user:
        raise AuthError(AUTH_FAIL_SESSION_LIMIT, "Limite de sessões simultâneas atingido")


def verify_access_token(
    access_token: str,
    expected_sub: str,
    *,
    userinfo_endpoint: str = GOOGLE_USERINFO_URI,
    timeout: float = 10.0,
    userinfo_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Valida o access_token OAuth 2.0 no endpoint UserInfo e confirma o sub da sessão."""
    if not isinstance(access_token, str) or not access_token:
        raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Access token OAuth 2.0 ausente")

    if userinfo_fn is not None:
        profile = userinfo_fn(access_token)
    else:
        try:
            response = requests.get(
                userinfo_endpoint,
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=timeout,
            )
        except requests.RequestException as exc:
            raise AuthError(
                AUTH_FAIL_JWKS_UNAVAILABLE,
                "Falha ao consultar endpoint UserInfo do Google",
            ) from exc

        if response.status_code in (401, 403):
            raise AuthError(
                AUTH_FAIL_INVALID_TOKEN,
                "Access token OAuth 2.0 inválido, expirado ou revogado",
            )
        if response.status_code != 200:
            raise AuthError(
                AUTH_FAIL_JWKS_UNAVAILABLE,
                f"Erro inesperado do UserInfo (HTTP {response.status_code})",
            )

        try:
            profile = response.json()
        except ValueError as exc:
            raise AuthError(AUTH_FAIL_INVALID_TOKEN, "Resposta UserInfo inválida") from exc

    if not isinstance(profile, dict) or profile.get("sub") != expected_sub:
        raise AuthError(
            AUTH_FAIL_INVALID_TOKEN,
            "Access token não corresponde ao usuário do ID Token",
        )
    if profile.get("email_verified") is not True:
        raise AuthError(AUTH_FAIL_EMAIL_NOT_VERIFIED, "E-mail no UserInfo não verificado")

    return profile
