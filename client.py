import asyncio
import socket
import ssl
import uuid
from typing import TypedDict
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from client_terminal import MessageEntry, terminal_chat
from config import Config, load_config
from protocol.admin import (
    ADMIN_JOIN,
    ADMIN_LEAVE,
    ADMIN_MAGIC,
    verify_admin_frame,
)
from protocol.auth import LoginError, run_login
from protocol.auth_frames import (
    decode_auth_result,
    encode_auth,
    encode_authenticated_message,
    recv_auth_frame,
    send_auth_frame,
    send_authenticated_message_frame,
)
from protocol.constants import (
    AUTH_FAIL_BAD_AUDIENCE,
    AUTH_FAIL_BAD_ISSUER,
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_DOMAIN_NOT_ALLOWED,
    AUTH_FAIL_EMAIL_NOT_VERIFIED,
    AUTH_FAIL_EXPIRED_TOKEN,
    AUTH_FAIL_INVALID_TOKEN,
    AUTH_FAIL_JWKS_UNAVAILABLE,
    AUTH_FAIL_MALFORMED,
    AUTH_FAIL_NONCE_MISMATCH,
    AUTH_FAIL_SESSION_LIMIT,
    AUTH_FAIL_USER_BLOCKED,
    AUTH_STATUS_FAIL,
    CLIENT_AUTH_TIMEOUT_SECONDS,
    MIN_E2E_FRAME_SIZE,
)
from protocol.crypto import (
    derive_e2e_keys,
    deserialize_public_key,
    encrypt_e2e_message,
    validate_and_decrypt_frame,
)
from protocol.framing import recv_frame, send_frame
from protocol.handshake import verify_server_handshake_response
from protocol.keys import generate_key_pair, serialize_public_key
from protocol.tls import client_context, format_tls_error

AUTH_ERROR_MESSAGES: dict[str, str] = {
    AUTH_FAIL_INVALID_TOKEN: "Token de autenticação inválido — faça login novamente.",
    AUTH_FAIL_EXPIRED_TOKEN: "Login expirado — faça login novamente.",
    AUTH_FAIL_BAD_SIGNATURE: "Token com assinatura inválida.",
    AUTH_FAIL_BAD_AUDIENCE: "Aplicação Google OAuth não autorizada para este servidor (aud inválido).",
    AUTH_FAIL_BAD_ISSUER: "Emissor do token inválido.",
    AUTH_FAIL_NONCE_MISMATCH: "Falha de segurança: nonce da sessão não confere.",
    AUTH_FAIL_EMAIL_NOT_VERIFIED: "E-mail Google não verificado.",
    AUTH_FAIL_DOMAIN_NOT_ALLOWED: "Seu domínio de e-mail não é permitido neste servidor.",
    AUTH_FAIL_USER_BLOCKED: "Sua conta está bloqueada neste servidor.",
    AUTH_FAIL_SESSION_LIMIT: "Limite de conexões simultâneas deste usuário atingido.",
    AUTH_FAIL_JWKS_UNAVAILABLE: "Servidor não pôde validar o login agora — tente novamente.",
    AUTH_FAIL_MALFORMED: "Falha de protocolo na autenticação (frame AUTH malformado).",
}


class ServerAuthRejectedError(Exception):
    """Exceção levantada quando o servidor responde AUTH_FAIL."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(format_auth_failure(reason))


def format_auth_failure(reason: str) -> str:
    """Traduz códigos padronizados de AUTH_FAIL para mensagens amigáveis em PT-BR."""
    return AUTH_ERROR_MESSAGES.get(
        reason,
        f"Autenticação rejeitada pelo servidor ({reason}).",
    )


class PeerData(TypedDict):
    public_key_b: X25519PublicKey
    email: str
    key_send: bytes
    key_recv: bytes
    seq_send: int
    seq_recv: int
    IV_base_send: bytes
    IV_base_recv: bytes | None


peers: dict[str, PeerData] = {}

# Histórico de mensagens por peer.
history: dict[str, list[MessageEntry]] = {}

# Identidade OIDC em memória
auth: dict[str, str] = {}

# Última sequência administrativa aceita na conexão atual com o servidor.
last_admin_sequence_received = -1

client_lock = asyncio.Lock()

# --------------------------------------------------------------------------------------------

async def main(runtime_cfg: Config | None = None):
    """Orquestra login Google (com PKCE), TLS 1.3, AUTH, registro TP3, handshake e chat."""
    global peers, history, last_admin_sequence_received, auth

    # Carrega configuração do .env
    active_cfg = runtime_cfg if runtime_cfg is not None else load_config()
    # Resetando o estado global do cliente
    async with client_lock:
        peers.clear()
        history.clear()
        auth.clear()
        last_admin_sequence_received = -1

    # FASE 1: login Google (com PKCE) -----------------
    try:
        login_result = await asyncio.to_thread(
                run_login,
                active_cfg.google_client_id, # id da aplicação registrada no Google
                active_cfg.google_client_secret,  # secret da aplicação registrada no Google
            )
    except LoginError as err:
        print(f"ERRO NO LOGIN GOOGLE: {err}")
        return
    
    auth = {
        "access_token": login_result["access_token"],
        "id_token": login_result["id_token"],
        "email": login_result["email"],
        "google_sub": login_result["google_sub"],
    }
    nonce = login_result["nonce"]
    print(
        f"Login Google concluído ({auth['email']}) — "
        "ID Token e Access Token obtidos."
    )

    # FASE 2: estabelecer o túnel TLS 1.3 --------
    try:
        reader, writer = await connect_tls(active_cfg.domain, active_cfg.port)
    except ConnectionError as err:
        print(f"ERRO DE CONEXÃO TLS: {err}")
        return
    tls_socket = writer.get_extra_info("ssl_object")
    tls_server_certificate = (tls_socket.getpeercert(binary_form=True) if tls_socket is not None else None)
    if not tls_server_certificate:
        print("ERRO DE CONEXÃO TLS: certificado validado do servidor indisponível.")
        writer.close()
        await writer.wait_closed()
        return

    # FASE 3: enviar AUTH no túnel TLS e aguardar a validação OIDC/OAuth2 do servidor.
    try:
        verified_email = await authenticate_with_server(
            reader,
            writer,
            auth["id_token"],
            nonce,
            access_token=auth["access_token"],
        )
        auth["email"] = verified_email
        print(f"Autenticado no servidor como {verified_email} (TLS 1.3 ativo).")
    except (ServerAuthRejectedError, TimeoutError, ConnectionError, ValueError) as err:
        print(f"AUTENTICAÇÃO RECUSADA: {err}")
        writer.close()
        await writer.wait_closed()
        return

    # FASE 4: gerar o ID e o par X25519 e enviar o frame de registro.
    id_a = uuid.uuid4().bytes
    sk_a, pk_a = generate_key_pair()
    pk_bytes = serialize_public_key(pk_a)

    registration_frame = id_a + pk_bytes
    await send_frame(writer, registration_frame)

    try:
        # recebe a resposta de handshake enviada após o registro.
        handshake_response = await recv_frame(reader)

        # FASE 6: valida o certificado e a assinatura RSA-PSS do handshake.
        verify_server_handshake_response(
            handshake_response, tls_server_certificate, pk_bytes, id_a
        )

        # FASE 7: recebe os anúncios dos peers enviados pelo servidor.
        num_peers_bytes = await recv_frame(reader)
        num_peers = int.from_bytes(num_peers_bytes, "big")
        print(f"Recebendo {num_peers} peer(s) inicial(is)...")

        for _ in range(num_peers):
            peer_frame = await recv_frame(reader)
            announcement = await apply_admin_frame(
                peer_frame,
                id_a,
                sk_a,
                server_certificate=tls_server_certificate,
            )
            if announcement.announcement_type == ADMIN_JOIN:
                peer_label = announcement.email or str(uuid.UUID(bytes=announcement.announced_id))
                print(f"Peer online: {peer_label}")

    except Exception as e:
        print(f"ERRO DE HANDSHAKE / DERIVAÇÃO DE CHAVES: {e}")
        writer.close()
        await writer.wait_closed()
        return

    async def _send_authenticated_from_session(
        chat_writer: asyncio.StreamWriter,
        sender_id_bytes: bytes,
        recipient_id_str: str,
        message_text: str,
    ) -> None:
        await send_chat_message(
            chat_writer,
            sender_id_bytes,
            recipient_id_str,
            message_text,
            id_token=auth["id_token"],
        )

    receiver = asyncio.create_task(
        receive_messages(reader, id_a, sk_a, server_certificate=tls_server_certificate)
    )
    try:
        await terminal_chat(
            writer,
            id_a,
            peers,
            history,
            client_lock,
            _send_authenticated_from_session,
            user_email=verified_email,
        )
    except KeyboardInterrupt:
        pass
    finally:
        receiver.cancel()
        try:
            await receiver
        except asyncio.CancelledError:
            pass
        writer.close()
        await writer.wait_closed()


async def connect_tls(
    domain: str,
    port: int,
    *,
    host: str | None = None,
    cafile: str | None = None,
    timeout: float = CLIENT_AUTH_TIMEOUT_SECONDS,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Abre conexão TCP protegida por TLS 1.3 validando cadeia de AC e hostname."""
    target_host = host or domain 
    tls_ctx = client_context(cafile=cafile)
    try:
        return await asyncio.wait_for(
            asyncio.open_connection(
                target_host,
                port,
                ssl=tls_ctx,
                server_hostname=domain,
            ),
            timeout=timeout,
        )
    except (
        ssl.SSLCertVerificationError,
        ssl.SSLError,
        ConnectionRefusedError,
        socket.gaierror,
        TimeoutError,
        OSError,
    ) as exc:
        raise ConnectionError(format_tls_error(exc, domain, port)) from exc


async def authenticate_with_server(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    id_token: str,
    nonce: str,
    *,
    access_token: str = "",
    timeout: float = CLIENT_AUTH_TIMEOUT_SECONDS,
) -> str:
    await send_auth_frame(writer, encode_auth(id_token, nonce, access_token=access_token))
    try:
        raw_reply = await asyncio.wait_for(recv_auth_frame(reader), timeout=timeout)
    except asyncio.TimeoutError as exc:
        raise TimeoutError(
            "Tempo esgotado aguardando confirmação de autenticação do servidor (30 s)."
        ) from exc
    except asyncio.IncompleteReadError as exc:
        raise ConnectionError(
            "Servidor encerrou a conexão antes de confirmar a autenticação."
        ) from exc

    ok, value = decode_auth_result(raw_reply)
    if not ok:
        raise ServerAuthRejectedError(value)
    return value

# FASE 7: validar anúncios administrativos recebidos do servidor.
async def apply_admin_frame(
    frame: bytes,
    client_id: bytes,
    sk_a: X25519PrivateKey,
    server_certificate: bytes | str,
):
    """Valida um anúncio do servidor (assinado com e-mail) e atualiza o estado dos peers."""
    global last_admin_sequence_received

    announcement = verify_admin_frame(
        frame,
        server_certificate,
        client_id,
        None,
    )
    if announcement.seq_admin != last_admin_sequence_received + 1:
        raise ValueError("replay rejected: anúncio administrativo repetido")

    peer_id_str = str(uuid.UUID(bytes=announcement.announced_id))
    if announcement.announcement_type == ADMIN_LEAVE:
        async with client_lock:
            removed = peers.pop(peer_id_str, None)
            label = announcement.email or (removed["email"] if removed and removed.get("email") else peer_id_str)
            history.setdefault("*", []).append(
                {"sender": "*", "message": f"{label} saiu."}
            )
    else:
        await add_peer(
            peer_id_str,
            announcement.announced_id,
            announcement.public_key,
            client_id,
            sk_a,
            announcement.salt_srv,
            email=announcement.email,
        )
    last_admin_sequence_received = announcement.seq_admin
    return announcement


# FASE 8: derivar as chaves E2E quando um peer é anunciado.
async def add_peer(
    peer_id_str: str,
    peer_id_bytes: bytes,
    peer_pk_bytes: bytes,
    client_id: bytes,
    sk_a: X25519PrivateKey,
    salt_srv: bytes,
    email: str = "",
) -> None:
    """Adiciona um peer usando o salt autenticado do handshake e armazena seu e-mail."""
    if len(salt_srv) != 16:
        raise ValueError("salt_srv deve ter exatamente 16 bytes")

    key_send, key_recv, iv_base_send = derive_e2e_keys(
        sk_a, peer_pk_bytes, client_id, peer_id_bytes, salt_srv
    )
    public_key_b = deserialize_public_key(peer_pk_bytes)

    async with client_lock:
        existing_peer = peers.get(peer_id_str)
        if existing_peer is not None:
            existing_public_key_bytes = serialize_public_key(existing_peer["public_key_b"])
            if existing_public_key_bytes == peer_pk_bytes:
                if email:
                    existing_peer["email"] = email
                return

        peers[peer_id_str] = {
            "public_key_b": public_key_b,
            "email": email,
            "key_send": key_send,
            "key_recv": key_recv,
            "seq_send": 0,
            "seq_recv": -1,
            "IV_base_send": iv_base_send,
            "IV_base_recv": None,
        }


# FASE 9: cifrar e enviar uma mensagem E2E autenticada com o ID Token OIDC.
async def send_chat_message(
    writer: asyncio.StreamWriter,
    sender_id: bytes,
    recipient_id: str,
    message_text: str,
    *,
    id_token: str | None = None,
) -> None:
    """Cifra uma mensagem E2E e envia ao servidor acompanhada do ID Token OIDC."""
    sender_id_bytes = sender_id
    recipient_id_bytes = UUID(recipient_id).bytes
    recipient_id_str = str(uuid.UUID(bytes=recipient_id_bytes))

    async with client_lock:
        peer = peers.get(recipient_id_str)
        if peer is None:
            raise ValueError(f"{recipient_id_str} não está mais online")

        frame, next_seq = encrypt_e2e_message(
            sender_id=sender_id_bytes,
            recipient_id=recipient_id_bytes,
            plaintext=message_text.encode("utf-8"),
            key_send=peer["key_send"],
            iv_base_send=peer["IV_base_send"],
            seq_send=peer["seq_send"],
        )

        token = id_token if id_token is not None else auth.get("id_token", "")
        if token:
            envelope = encode_authenticated_message(token, frame)
            await send_authenticated_message_frame(writer, envelope)
        else:
            await send_frame(writer, frame)
        peer["seq_send"] = next_seq
        history.setdefault(recipient_id_str, []).append({
            "sender": str(uuid.UUID(bytes=sender_id_bytes)),
            "message": message_text,
        })


# FASES 10: processar anúncios de peers e validar/decifrar mensagens recebidas.
async def receive_messages(
    reader: asyncio.StreamReader,
    id_a: bytes,
    sk_a: X25519PrivateKey,
    server_certificate: bytes | str,
) -> None:
    """Recebe frames do servidor e atualiza peers e histórico de mensagens."""
    while True:
        try:
            payload = await recv_frame(reader)
        except asyncio.IncompleteReadError:
            async with client_lock:
                history.setdefault("*", []).append(
                    {"sender": "*", "message": "Conexão encerrada pelo servidor."}
                )
            return

        if payload.startswith(ADMIN_MAGIC):
            try:
                await apply_admin_frame(payload, id_a, sk_a, server_certificate)
            except (ValueError, InvalidSignature) as e:
                async with client_lock:
                    history.setdefault("*", []).append(
                        {
                            "sender": "*",
                            "message": f"Anúncio administrativo inválido: {e}",
                        }
                    )

        elif len(payload) < MIN_E2E_FRAME_SIZE:
            if payload[:1] == bytes([AUTH_STATUS_FAIL]):
                try:
                    ok, reason = decode_auth_result(payload)
                    if not ok:
                        async with client_lock:
                            history.setdefault("*", []).append(
                                {
                                    "sender": "*",
                                    "message": f"Envio rejeitado pelo servidor: {format_auth_failure(reason)}",
                                }
                            )
                        return
                except ValueError:
                    pass
            async with client_lock:
                history.setdefault("*", []).append(
                    {"sender": "*", "message": f"Frame inesperado recebido ({len(payload)} bytes)."}
                )

        else:
            try:
                async with client_lock:
                    (id_b, plaintext) = validate_and_decrypt_frame(payload, id_a, peers)
                    message = plaintext.decode("utf-8", errors="replace")
                    history.setdefault(id_b, []).append({"sender": id_b, "message": message})
            except ValueError as e:
                async with client_lock:
                    history.setdefault("*", []).append(
                        {"sender": "*", "message": f"Mensagem recebida inválida: {e}"}
                    )


if __name__ == "__main__":
    asyncio.run(main())
