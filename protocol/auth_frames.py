"""Codecs e framing do protocolo de autenticação OIDC (AUTH / AUTH_OK / AUTH_FAIL).

Wire format (prefixado por 4 bytes big-endian com o tamanho do payload):
- AUTH      (C -> S): token_len(4B) || id_token(UTF-8) || nonce(43B ASCII)
- AUTH_OK   (S -> C): status(1B=0x01) || email_len(4B) || email(UTF-8)
- AUTH_FAIL (S -> C): status(1B=0x00) || reason_len(4B) || reason(UTF-8)
"""

from __future__ import annotations

import asyncio

from protocol.constants import (
    AUTH_FAIL_REASONS,
    AUTH_NONCE_LENGTH,
    AUTH_STATUS_FAIL,
    AUTH_STATUS_OK,
    MAX_AUTH_PAYLOAD,
)


def encode_auth(id_token: str, nonce: str) -> bytes:
    """Serializa um frame AUTH com id_token UTF-8 e nonce ASCII de 43 bytes."""
    if not isinstance(id_token, str) or not id_token:
        raise ValueError("id_token deve ser uma string não vazia")
    if not isinstance(nonce, str):
        raise ValueError("nonce deve ser uma string")

    try:
        nonce_bytes = nonce.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("nonce deve conter apenas caracteres ASCII") from exc

    if len(nonce_bytes) != AUTH_NONCE_LENGTH:
        raise ValueError(
            f"nonce deve ter exatamente {AUTH_NONCE_LENGTH} bytes ASCII, "
            f"recebido {len(nonce_bytes)}"
        )

    token_bytes = id_token.encode("utf-8")
    payload = len(token_bytes).to_bytes(4, "big") + token_bytes + nonce_bytes
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(
            f"Payload AUTH excede o limite de {MAX_AUTH_PAYLOAD} bytes ({len(payload)} bytes)"
        )
    return payload


def decode_auth(payload: bytes) -> tuple[str, str]:
    """Decodifica um frame AUTH retornando (id_token, nonce)."""
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Payload AUTH excede o limite de {MAX_AUTH_PAYLOAD} bytes")
    if len(payload) < 4 + 1 + AUTH_NONCE_LENGTH:
        raise ValueError("Payload AUTH muito curto ou malformado")

    token_len = int.from_bytes(payload[:4], "big")
    expected_len = 4 + token_len + AUTH_NONCE_LENGTH
    if token_len == 0 or len(payload) != expected_len:
        raise ValueError("Tamanho do frame AUTH inconsistente com token_len e nonce")

    token_bytes = payload[4 : 4 + token_len]
    nonce_bytes = payload[4 + token_len :]
    try:
        id_token = token_bytes.decode("utf-8")
        nonce = nonce_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Codificação inválida no frame AUTH") from exc

    return id_token, nonce


def encode_auth_ok(email: str) -> bytes:
    """Serializa o frame AUTH_OK contendo o e-mail verificado do usuário."""
    if not isinstance(email, str) or not email.strip():
        raise ValueError("email deve ser uma string não vazia")
    email_bytes = email.encode("utf-8")
    payload = bytes([AUTH_STATUS_OK]) + len(email_bytes).to_bytes(4, "big") + email_bytes
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Payload AUTH_OK excede o limite de {MAX_AUTH_PAYLOAD} bytes")
    return payload


def encode_auth_fail(reason: str) -> bytes:
    """Serializa o frame AUTH_FAIL com um dos motivos padronizados."""
    if reason not in AUTH_FAIL_REASONS:
        raise ValueError(f"Motivo de AUTH_FAIL não reconhecido: {reason!r}")
    reason_bytes = reason.encode("utf-8")
    payload = bytes([AUTH_STATUS_FAIL]) + len(reason_bytes).to_bytes(4, "big") + reason_bytes
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Payload AUTH_FAIL excede o limite de {MAX_AUTH_PAYLOAD} bytes")
    return payload


def decode_auth_result(payload: bytes) -> tuple[bool, str]:
    """Decodifica AUTH_OK ou AUTH_FAIL retornando (ok, email_ou_reason)."""
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Payload de resposta AUTH excede {MAX_AUTH_PAYLOAD} bytes")
    if len(payload) < 6:
        raise ValueError("Frame de resposta AUTH muito curto")

    status = payload[0]
    if status not in (AUTH_STATUS_OK, AUTH_STATUS_FAIL):
        raise ValueError(f"Status AUTH desconhecido: 0x{status:02x}")

    field_len = int.from_bytes(payload[1:5], "big")
    if field_len == 0 or len(payload) != 5 + field_len:
        raise ValueError("Tamanho do campo na resposta AUTH inconsistente")

    try:
        value = payload[5:].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Texto UTF-8 inválido na resposta AUTH") from exc

    return (status == AUTH_STATUS_OK), value


async def send_auth_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    """Envia um frame de autenticação respeitando MAX_AUTH_PAYLOAD (8 KiB)."""
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Frame AUTH excede o limite máximo de {MAX_AUTH_PAYLOAD} bytes")
    writer.write(len(payload).to_bytes(4, "big") + payload)
    await writer.drain()


async def recv_auth_frame(reader: asyncio.StreamReader) -> bytes:
    """Recebe um frame de autenticação respeitando MAX_AUTH_PAYLOAD (8 KiB)."""
    length_bytes = await reader.readexactly(4)
    length = int.from_bytes(length_bytes, "big")
    if length > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Frame AUTH recebido excede o limite máximo de {MAX_AUTH_PAYLOAD} bytes")
    return await reader.readexactly(length)
