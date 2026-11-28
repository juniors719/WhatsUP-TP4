import asyncio
import uuid
from typing import Any, TypedDict

from cryptography.hazmat.primitives.asymmetric import rsa as rsa_types
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from config import Config, load_config
from protocol.admin import (
    ADMIN_JOIN,
    ADMIN_LEAVE,
    create_admin_frame,
)
from protocol.auth_frames import (
    decode_auth,
    encode_auth_fail,
    encode_auth_ok,
    recv_auth_frame,
    send_auth_frame,
)
from protocol.constants import (
    AUTH_FAIL_MALFORMED,
    AUTH_FAIL_SESSION_LIMIT,
    AUTH_TIMEOUT_SECONDS,
    CLIENT_ID_SIZE,
    MIN_E2E_FRAME_SIZE,
    NONCE_SIZE,
    REGISTRATION_FRAME_SIZE,
    X25519_KEY_SIZE,
)
from protocol.framing import recv_frame, send_frame
from protocol.handshake import create_server_handshake_response
from protocol.jwt_validation import AuthError, authorize_user, validate_id_token
from protocol.keys import deserialize_public_key
from protocol.tls import server_context
from tools.generate_certificate import generate_server_credentials


class SessionData(TypedDict):
    writer: asyncio.StreamWriter
    public_key: X25519PublicKey
    client_id_bytes: bytes
    pk_bytes: bytes
    google_sub: str
    email: str
    seq_send: int
    seq_recv: int
    salt: bytes


sessions_lock = asyncio.Lock()  # garante concorrência segura na tabela de sessões
sessions: dict[str, SessionData] = {}  # client_id UUID -> SessionData

SERVER_PRIV_KEY: rsa_types.RSAPrivateKey | None = None
SERVER_CERT_BYTES: bytes | None = None


def count_user_sessions(google_sub: str) -> int:
    """Conta sessões ativas de um mesmo usuário Google (chamar sob sessions_lock)."""
    if not google_sub:
        return 0
    return sum(1 for data in sessions.values() if data.get("google_sub") == google_sub)


# ---------------------------------------------------------------------------------
# Fase AUTH (TP4): AWAIT_AUTH -> validação OIDC/JWKS + políticas -> AUTH_OK / AUTH_FAIL
# ---------------------------------------------------------------------------------

async def authenticate_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    runtime_cfg: Config,
    *,
    jwks: Any | None = None,
    auth_timeout: float = AUTH_TIMEOUT_SECONDS,
) -> tuple[str, str]:
    """Executa o estado AWAIT_AUTH logo após o handshake TLS 1.3.

    Retorna ``(google_sub, email)`` em caso de sucesso. Em caso de falha, envia
    ``AUTH_FAIL(reason)`` e levanta ``AuthError`` para que a conexão seja fechada.
    """
    peername = writer.get_extra_info("peername")

    try:
        raw_auth = await asyncio.wait_for(recv_auth_frame(reader), timeout=auth_timeout)
        raw_jwt, nonce = decode_auth(raw_auth)
    except asyncio.TimeoutError:
        print(f"[AUTH] Timeout aguardando frame AUTH de {peername}.")
        raise
    except asyncio.IncompleteReadError:
        raise
    except ValueError:
        print(f"[AUTH] Frame inicial inválido/fora de ordem recebido de {peername}: {AUTH_FAIL_MALFORMED}")
        await send_auth_frame(writer, encode_auth_fail(AUTH_FAIL_MALFORMED))
        raise AuthError(AUTH_FAIL_MALFORMED, "Frame AUTH malformado ou fora de ordem")

    google_sub = ""
    email = ""
    try:
        # PyJWKClient realiza HTTP bloqueante: executar fora do event loop (D11).
        claims = await asyncio.to_thread(
            validate_id_token,
            raw_jwt,
            nonce,
            runtime_cfg.google_client_id,
            jwks=jwks,
        )
        google_sub = str(claims["sub"])
        email = str(claims["email"])

        async with sessions_lock:
            active_count = count_user_sessions(google_sub)
            authorize_user(
                claims,
                active_user_sessions=active_count,
                allowed_domains=runtime_cfg.allowed_email_domains,
                blocked_subs=runtime_cfg.blocked_google_subs,
                max_sessions_per_user=runtime_cfg.max_sessions_per_user,
            )
    except AuthError as err:
        identity_info = f"sub={google_sub}, email={email}" if email else f"peer={peername}"
        print(f"[AUTH] Autenticação rejeitada ({identity_info}): {err.reason}")
        await send_auth_frame(writer, encode_auth_fail(err.reason))
        raise

    domain = email.rsplit("@", 1)[1].lower()
    print(f"[AUTH] Usuário autenticado: sub={google_sub}, email={email}, dominio={domain}")
    await send_auth_frame(writer, encode_auth_ok(email))
    return google_sub, email


# ---------------------------------------------------------------------------------

async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    runtime_cfg: Config | None = None,
    *,
    jwks: Any | None = None,
    auth_timeout: float = AUTH_TIMEOUT_SECONDS,
):
    """Atende uma conexão TLS 1.3: AWAIT_AUTH -> AWAIT_REGISTRATION -> relay E2E."""
    active_cfg = runtime_cfg if runtime_cfg is not None else load_config()
    peername = writer.get_extra_info("peername")

    client_id_str = None
    client_id_bytes = None
    user_email = ""

    try:
        # Estado 1: AWAIT_AUTH (obrigatório antes do registro TP3)
        google_sub, user_email = await authenticate_connection(
            reader,
            writer,
            active_cfg,
            jwks=jwks,
            auth_timeout=auth_timeout,
        )

        # Estado 2: AWAIT_REGISTRATION (handshake ECDHE + RSA-PSS do TP3 dentro do TLS)
        (client_id_str, client_id_bytes, _pk_c_bytes) = await registration(
            reader,
            writer,
            google_sub=google_sub,
            email=user_email,
            max_sessions_per_user=active_cfg.max_sessions_per_user,
        )

        # Estado 3: Relay E2E inalterado (servidor não decifra mensagens)
        while True:
            payload = await recv_frame(reader)

            if len(payload) >= MIN_E2E_FRAME_SIZE:
                recipient_id_bytes = payload[
                    NONCE_SIZE + CLIENT_ID_SIZE : NONCE_SIZE + 2 * CLIENT_ID_SIZE
                ]
                recipient_id_str = str(uuid.UUID(bytes=recipient_id_bytes))

                async with sessions_lock:
                    if recipient_id_str in sessions:
                        recipient_writer = sessions[recipient_id_str]["writer"]
                        await send_frame(recipient_writer, payload)
                        print(
                            f"[Relay] Frame E2E encaminhado de {client_id_str} "
                            f"para {recipient_id_str} ({len(payload)} bytes)"
                        )
                    else:
                        print(f"[Relay] Destinatário {recipient_id_str} não encontrado.")

    except AuthError:
        pass
    except asyncio.TimeoutError:
        pass
    except asyncio.IncompleteReadError:
        print(f"Conexão fechada pelo cliente {user_email or client_id_str or peername}.")
    except Exception as e:
        print(
            f"Erro de protocolo / exceção na sessão de "
            f"{user_email or client_id_str or peername}: {e}"
        )
    finally:
        if client_id_str and client_id_bytes:
            async with sessions_lock:
                current_session = sessions.get(client_id_str)
                if current_session is not None and current_session["writer"] is writer:
                    sessions.pop(client_id_str, None)

                    for other_data in sessions.values():
                        try:
                            leave_frame = create_admin_frame(
                                SERVER_PRIV_KEY,
                                ADMIN_LEAVE,
                                _next_admin_seq(other_data),
                                client_id_bytes,
                                other_data["client_id_bytes"],
                                b"\x00" * X25519_KEY_SIZE,
                                current_session["salt"],
                                email=current_session["email"],
                            )
                            await send_frame(other_data["writer"], leave_frame)
                        except (ConnectionError, asyncio.IncompleteReadError):
                            pass

                    print(
                        f"Cliente {client_id_str} ({current_session['email']}) "
                        "removido das sessões e peers notificados."
                    )

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# Fase 2: registro do cliente, handshake RSA-PSS e anúncio de peers com e-mail
async def registration(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    google_sub: str = "",
    email: str = "",
    max_sessions_per_user: int | None = None,
):
    """Executa as Fases 2 e 4: handshake TP3, anúncio de peers com e-mail e registro da sessão."""
    if SERVER_PRIV_KEY is None or SERVER_CERT_BYTES is None:
        raise RuntimeError("Credenciais do servidor não foram carregadas")

    # client_id (16B) + pk (32B)
    registration_frame = await recv_frame(reader)
    if len(registration_frame) != REGISTRATION_FRAME_SIZE:
        raise ValueError("Frame de registro inválido")

    client_id_bytes = registration_frame[:CLIENT_ID_SIZE]
    pk_c_bytes = registration_frame[CLIENT_ID_SIZE:]

    client_id_str = str(uuid.UUID(bytes=client_id_bytes))
    pk_c = deserialize_public_key(pk_c_bytes)

    (handshake_response, salt_srv) = create_server_handshake_response(
        SERVER_PRIV_KEY,
        SERVER_CERT_BYTES,
        pk_c_bytes,
        client_id_bytes,
    )

    async with sessions_lock:
        if client_id_str in sessions:
            raise ValueError(f"client_id já conectado: {client_id_str}")
        if (
            google_sub
            and max_sessions_per_user is not None
            and count_user_sessions(google_sub) >= max_sessions_per_user
        ):
            raise AuthError(AUTH_FAIL_SESSION_LIMIT, "Limite de sessões simultâneas atingido")

        await send_frame(writer, handshake_response)
        print(f"Handshake realizado com sucesso para o cliente {client_id_str}")

        num_peers = len(sessions)
        await send_frame(writer, num_peers.to_bytes(4, "big"))

        new_session: SessionData = {
            "writer": writer,
            "public_key": pk_c,
            "client_id_bytes": client_id_bytes,
            "pk_bytes": pk_c_bytes,
            "google_sub": google_sub,
            "email": email,
            "seq_send": 0,
            "seq_recv": -1,
            "salt": salt_srv,
        }

        for existing_data in sessions.values():
            peer_info = create_admin_frame(
                server_private_key=SERVER_PRIV_KEY,
                announcement_type=ADMIN_JOIN,
                seq_admin=_next_admin_seq(new_session),
                announced_id=existing_data["client_id_bytes"],
                recipient_id=client_id_bytes,
                public_key=existing_data["pk_bytes"],
                salt_srv=salt_srv,
                email=existing_data["email"],
            )
            await send_frame(writer, peer_info)

            new_client_info = create_admin_frame(
                server_private_key=SERVER_PRIV_KEY,
                announcement_type=ADMIN_JOIN,
                seq_admin=_next_admin_seq(existing_data),
                announced_id=client_id_bytes,
                recipient_id=existing_data["client_id_bytes"],
                public_key=pk_c_bytes,
                salt_srv=salt_srv,
                email=email,
            )
            await send_frame(existing_data["writer"], new_client_info)

        sessions[client_id_str] = new_session

    return client_id_str, client_id_bytes, pk_c_bytes


def _next_admin_seq(session: SessionData) -> int:
    seq_admin = session["seq_send"]
    session["seq_send"] += 1
    return seq_admin


async def main():
    """Fase 0 + TLS 1.3: gera credenciais RSA internas e inicia o listener TLS 1.3."""
    global SERVER_PRIV_KEY, SERVER_CERT_BYTES

    runtime_cfg = load_config()
    if not runtime_cfg.google_client_id:
        raise RuntimeError(
            "GOOGLE_CLIENT_ID não configurado. Defina no arquivo .env antes de iniciar o servidor."
        )

    # Certificado autoassinado interno (defesa em profundidade do TP3)
    SERVER_PRIV_KEY, SERVER_CERT_BYTES = generate_server_credentials()

    # Certificado X.509 Let's Encrypt para o túnel TLS 1.3 obrigatório (TP4)
    tls_ctx = server_context(runtime_cfg.cert_dir)
    srv = await asyncio.start_server(
        lambda r, w: handle_client(r, w, runtime_cfg=runtime_cfg),
        runtime_cfg.bind,
        runtime_cfg.port,
        ssl=tls_ctx,
    )
    print(
        f"TLS 1.3 ativo em {runtime_cfg.bind}:{runtime_cfg.port} "
        f"(domínio: {runtime_cfg.domain})"
    )

    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
