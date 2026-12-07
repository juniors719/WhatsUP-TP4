"""Codecs e framing do protocolo de autenticação OIDC (AUTH / AUTH_OK / AUTH_FAIL / MSG_AUTH).

Wire format (prefixado por 4 bytes big-endian com o tamanho do payload):
- AUTH      (C -> S): token_len(4B) || id_token(UTF-8) || nonce(43B ASCII) [|| access_len(4B) || access_token(UTF-8)]
- AUTH_OK   (S -> C): status(1B=0x01) || email_len(4B) || email(UTF-8)
- AUTH_FAIL (S -> C): status(1B=0x00) || reason_len(4B) || reason(UTF-8)
- MSG_AUTH  (C -> S): b"WUM1"(4B) || token_len(4B) || id_token(UTF-8) || frame_len(4B) || e2e_frame
- REFRESH   (C -> S): b"WUR1"(4B) || access_len(4B) || access_token(UTF-8) || id_len(4B) || id_token(UTF-8)
"""

from __future__ import annotations

import asyncio

from protocol.constants import (
    AUTH_FAIL_REASONS,
    AUTH_NONCE_LENGTH,
    AUTH_STATUS_FAIL,
    AUTH_STATUS_OK,
    MAX_AUTH_MESSAGE_PAYLOAD,
    MAX_AUTH_PAYLOAD,
    MAX_FRAME_SIZE,
    MIN_E2E_FRAME_SIZE,
    MSG_AUTH_MAGIC,
    MSG_REFRESH_MAGIC,
)


def encode_auth(id_token: str, nonce: str, access_token: str = "") -> bytes:
    """Serializa um frame AUTH com id_token, nonce (43B) e access_token OAuth opcional."""
    if not isinstance(id_token, str) or not id_token:
        raise ValueError("id_token deve ser uma string não vazia")
    if not isinstance(nonce, str):
        raise ValueError("nonce deve ser uma string")
    if not isinstance(access_token, str):
        raise ValueError("access_token deve ser uma string")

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
    if access_token:
        access_bytes = access_token.encode("utf-8")
        payload += len(access_bytes).to_bytes(4, "big") + access_bytes

    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(
            f"Payload AUTH excede o limite de {MAX_AUTH_PAYLOAD} bytes ({len(payload)} bytes)"
        )
    return payload


def decode_auth_bundle(payload: bytes) -> tuple[str, str, str]:
    """Decodifica um frame AUTH retornando (id_token, nonce, access_token)."""
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Payload AUTH excede o limite de {MAX_AUTH_PAYLOAD} bytes")
    if len(payload) < 4 + 1 + AUTH_NONCE_LENGTH:
        raise ValueError("Payload AUTH muito curto ou malformado")

    token_len = int.from_bytes(payload[:4], "big")
    base_len = 4 + token_len + AUTH_NONCE_LENGTH
    if token_len == 0 or len(payload) < base_len:
        raise ValueError("Tamanho do frame AUTH inconsistente com token_len e nonce")

    token_bytes = payload[4 : 4 + token_len]
    nonce_bytes = payload[4 + token_len : base_len]

    access_token = ""
    if len(payload) > base_len:
        if len(payload) < base_len + 4:
            raise ValueError("Frame AUTH truncado ao ler access_token")
        access_len = int.from_bytes(payload[base_len : base_len + 4], "big")
        if access_len == 0 or len(payload) != base_len + 4 + access_len:
            raise ValueError("Tamanho do access_token no frame AUTH inconsistente")
        access_bytes = payload[base_len + 4 :]
        try:
            access_token = access_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("access_token UTF-8 inválido no frame AUTH") from exc

    try:
        id_token = token_bytes.decode("utf-8")
        nonce = nonce_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Codificação inválida no frame AUTH") from exc

    return id_token, nonce, access_token


def decode_auth(payload: bytes) -> tuple[str, str]:
    """Decodifica um frame AUTH retornando (id_token, nonce)."""
    id_token, nonce, _access_token = decode_auth_bundle(payload)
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


def encode_authenticated_message(id_token: str, e2e_frame: bytes) -> bytes:
    """Empacota uma mensagem E2E junto com o ID Token OIDC para validação por mensagem."""
    if not isinstance(id_token, str) or not id_token:
        raise ValueError("id_token deve ser uma string não vazia")
    if not isinstance(e2e_frame, (bytes, bytearray)):
        raise ValueError("e2e_frame deve ser bytes")
    frame_bytes = bytes(e2e_frame)
    if len(frame_bytes) < MIN_E2E_FRAME_SIZE or len(frame_bytes) > MAX_FRAME_SIZE:
        raise ValueError(
            f"e2e_frame deve ter entre {MIN_E2E_FRAME_SIZE} e {MAX_FRAME_SIZE} bytes"
        )

    token_bytes = id_token.encode("utf-8")
    if len(token_bytes) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"id_token excede o limite de {MAX_AUTH_PAYLOAD} bytes")

    payload = (
        MSG_AUTH_MAGIC
        + len(token_bytes).to_bytes(4, "big")
        + token_bytes
        + len(frame_bytes).to_bytes(4, "big")
        + frame_bytes
    )
    if len(payload) > MAX_AUTH_MESSAGE_PAYLOAD:
        raise ValueError(
            f"Mensagem autenticada excede o limite de {MAX_AUTH_MESSAGE_PAYLOAD} bytes"
        )
    return payload


def decode_authenticated_message(payload: bytes) -> tuple[str, bytes]:
    """Extrai (id_token, e2e_frame) de um envelope MSG_AUTH validando limites e formato."""
    if len(payload) > MAX_AUTH_MESSAGE_PAYLOAD:
        raise ValueError(
            f"Envelope de mensagem excede o limite de {MAX_AUTH_MESSAGE_PAYLOAD} bytes"
        )
    min_len = len(MSG_AUTH_MAGIC) + 4 + 1 + 4 + MIN_E2E_FRAME_SIZE
    if len(payload) < min_len or not payload.startswith(MSG_AUTH_MAGIC):
        raise ValueError("Envelope de mensagem sem cabeçalho MSG_AUTH válido")

    offset = len(MSG_AUTH_MAGIC)
    token_len = int.from_bytes(payload[offset : offset + 4], "big")
    offset += 4
    if token_len == 0 or token_len > MAX_AUTH_PAYLOAD:
        raise ValueError("Tamanho de id_token inválido no envelope de mensagem")
    if len(payload) < offset + token_len + 4 + MIN_E2E_FRAME_SIZE:
        raise ValueError("Envelope de mensagem truncado no id_token")

    token_bytes = payload[offset : offset + token_len]
    offset += token_len

    frame_len = int.from_bytes(payload[offset : offset + 4], "big")
    offset += 4
    if frame_len < MIN_E2E_FRAME_SIZE or frame_len > MAX_FRAME_SIZE:
        raise ValueError("Tamanho de frame E2E inválido no envelope de mensagem")
    if len(payload) != offset + frame_len:
        raise ValueError("Comprimento do envelope de mensagem inconsistente")

    try:
        id_token = token_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("id_token UTF-8 inválido no envelope de mensagem") from exc

    return id_token, payload[offset:]


def encode_token_refresh(access_token: str, id_token: str = "") -> bytes:
    """Serializa um frame WUR1 para enviar tokens renovados via refresh_token ao servidor."""
    if not isinstance(access_token, str) or not access_token:
        raise ValueError("access_token deve ser uma string não vazia")
    if not isinstance(id_token, str):
        raise ValueError("id_token deve ser uma string")

    access_bytes = access_token.encode("utf-8")
    id_bytes = id_token.encode("utf-8")
    payload = (
        MSG_REFRESH_MAGIC
        + len(access_bytes).to_bytes(4, "big")
        + access_bytes
        + len(id_bytes).to_bytes(4, "big")
        + id_bytes
    )
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Frame WUR1 excede o limite de {MAX_AUTH_PAYLOAD} bytes")
    return payload


def decode_token_refresh(payload: bytes) -> tuple[str, str]:
    """Decodifica um frame WUR1 retornando (new_access_token, new_id_token)."""
    if len(payload) > MAX_AUTH_PAYLOAD:
        raise ValueError(f"Frame WUR1 excede o limite de {MAX_AUTH_PAYLOAD} bytes")
    min_len = len(MSG_REFRESH_MAGIC) + 4 + 1 + 4
    if len(payload) < min_len or not payload.startswith(MSG_REFRESH_MAGIC):
        raise ValueError("Frame WUR1 inválido ou muito curto")

    offset = len(MSG_REFRESH_MAGIC)
    access_len = int.from_bytes(payload[offset : offset + 4], "big")
    offset += 4
    if access_len == 0 or len(payload) < offset + access_len + 4:
        raise ValueError("Tamanho de access_token inválido no frame WUR1")

    access_bytes = payload[offset : offset + access_len]
    offset += access_len

    id_len = int.from_bytes(payload[offset : offset + 4], "big")
    offset += 4
    if len(payload) != offset + id_len:
        raise ValueError("Comprimento do frame WUR1 inconsistente")

    id_bytes = payload[offset:]
    try:
        access_token = access_bytes.decode("utf-8")
        id_token = id_bytes.decode("utf-8") if id_bytes else ""
    except UnicodeDecodeError as exc:
        raise ValueError("Codificação UTF-8 inválida no frame WUR1") from exc

    return access_token, id_token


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


async def send_authenticated_message_frame(
    writer: asyncio.StreamWriter, payload: bytes
) -> None:
    """Envia um envelope MSG_AUTH respeitando MAX_AUTH_MESSAGE_PAYLOAD (16 KiB)."""
    if len(payload) > MAX_AUTH_MESSAGE_PAYLOAD:
        raise ValueError(
            f"Envelope MSG_AUTH excede o limite máximo de {MAX_AUTH_MESSAGE_PAYLOAD} bytes"
        )
    writer.write(len(payload).to_bytes(4, "big") + payload)
    await writer.drain()


async def recv_relay_frame(reader: asyncio.StreamReader) -> bytes:
    """Recebe um frame pós-registro no servidor (até MAX_AUTH_MESSAGE_PAYLOAD)."""
    length_bytes = await reader.readexactly(4)
    length = int.from_bytes(length_bytes, "big")
    if length > MAX_AUTH_MESSAGE_PAYLOAD:
        raise ValueError(
            f"Frame recebido no relay excede o limite máximo de {MAX_AUTH_MESSAGE_PAYLOAD} bytes"
        )
    return await reader.readexactly(length)
