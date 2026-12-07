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
    decode_auth_bundle,
    decode_authenticated_message,
    decode_token_refresh,
    encode_auth_fail,
    encode_auth_ok,
    recv_auth_frame,
    recv_relay_frame,
    send_auth_frame,
)
from protocol.constants import (
    AUTH_FAIL_INVALID_TOKEN,
    AUTH_FAIL_MALFORMED,
    AUTH_FAIL_NONCE_MISMATCH,
    AUTH_FAIL_SESSION_LIMIT,
    AUTH_TIMEOUT_SECONDS,
    CLIENT_ID_SIZE,
    MIN_E2E_FRAME_SIZE,
    MSG_REFRESH_MAGIC,
    NONCE_SIZE,
    REGISTRATION_FRAME_SIZE,
    X25519_KEY_SIZE,
)
from protocol.framing import recv_frame, send_frame
from protocol.handshake import create_server_handshake_response
from protocol.jwt_validation import (
    AuthError,
    authorize_user,
    validate_id_token,
    verify_access_token,
)
from protocol.keys import deserialize_public_key
from protocol.tls import load_server_identity, server_context


class SessionData(TypedDict):
    writer: asyncio.StreamWriter
    public_key: X25519PublicKey
    client_id_bytes: bytes
    pk_bytes: bytes
    google_sub: str
    email: str
    nonce: str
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

async def authenticate_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    runtime_cfg: Config,
    *,
    jwks: Any | None = None,
    userinfo_fn: Any | None = None,
    auth_timeout: float = AUTH_TIMEOUT_SECONDS,
) -> tuple[str, str, str]:

    peername = writer.get_extra_info("peername")

    try:
        raw_auth = await asyncio.wait_for(recv_auth_frame(reader), timeout=auth_timeout)
        raw_jwt, nonce, access_token = decode_auth_bundle(raw_auth)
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
    access_verified = False
    try:
        claims = await asyncio.to_thread(
            validate_id_token,
            raw_jwt,
            nonce,
            runtime_cfg.google_client_id,
            jwks=jwks,
        )
        google_sub = str(claims["sub"])
        email = str(claims["email"])

        # Se o cliente enviou access_token (padrão OAuth2), valida contra o UserInfo
        # do Google (ou userinfo_fn injetado em testes).
        if access_token and (userinfo_fn is not None or jwks is None):
            await asyncio.to_thread(
                verify_access_token,
                access_token,
                google_sub,
                userinfo_fn=userinfo_fn,
            )
            access_verified = True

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
    token_mode = "ID Token + Access Token" if access_verified else "ID Token"
    print(f"[AUTH] Usuário autenticado ({token_mode}): sub={google_sub}, email={email}, dominio={domain}")
    await send_auth_frame(writer, encode_auth_ok(email))
    return google_sub, email, nonce


async def verify_message_authorization(
    id_token: str,
    expected_nonce: str,
    expected_sub: str,
    runtime_cfg: Config,
    *,
    jwks: Any | None = None,
) -> dict[str, Any]:
    """Valida o ID Token OIDC enviado junto a cada mensagem antes de encaminhá-la."""
    claims = await asyncio.to_thread(
        validate_id_token,
        id_token,
        expected_nonce,
        runtime_cfg.google_client_id,
        jwks=jwks,
        require_nonce=bool(expected_nonce),
    )
    if claims.get("sub") != expected_sub:
        raise AuthError(
            AUTH_FAIL_INVALID_TOKEN,
            "ID Token não corresponde ao usuário autenticado na sessão",
        )
    authorize_user(
        claims,
        active_user_sessions=0,
        allowed_domains=runtime_cfg.allowed_email_domains,
        blocked_subs=runtime_cfg.blocked_google_subs,
        max_sessions_per_user=runtime_cfg.max_sessions_per_user,
    )
    return claims


async def verify_token_refresh(
    new_access_token: str,
    new_id_token: str,
    current_nonce: str,
    expected_sub: str,
    runtime_cfg: Config,
    *,
    jwks: Any | None = None,
    userinfo_fn: Any | None = None,
) -> str:
    """Valida tokens renovados via refresh_token (novo access_token e opcional novo id_token)."""
    if userinfo_fn is not None or jwks is None:
        await asyncio.to_thread(
            verify_access_token,
            new_access_token,
            expected_sub,
            userinfo_fn=userinfo_fn,
        )

    next_nonce = current_nonce
    if new_id_token:
        claims = await asyncio.to_thread(
            validate_id_token,
            new_id_token,
            current_nonce,
            runtime_cfg.google_client_id,
            jwks=jwks,
            require_nonce=False,
        )
        if claims.get("sub") != expected_sub:
            raise AuthError(
                AUTH_FAIL_INVALID_TOKEN,
                "ID Token renovado pertence a outro usuário",
            )
        authorize_user(
            claims,
            active_user_sessions=0,
            allowed_domains=runtime_cfg.allowed_email_domains,
            blocked_subs=runtime_cfg.blocked_google_subs,
            max_sessions_per_user=runtime_cfg.max_sessions_per_user,
        )
        refreshed_nonce = claims.get("nonce")
        if refreshed_nonce:
            if current_nonce and refreshed_nonce != current_nonce:
                raise AuthError(AUTH_FAIL_NONCE_MISMATCH, "Nonce divergente na renovação")
            next_nonce = str(refreshed_nonce)
        else:
            # Em fluxos grant_type=refresh_token, o Google emite novo id_token sem nonce.
            next_nonce = ""

    return next_nonce


# ---------------------------------------------------------------------------------

async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    runtime_cfg: Config | None = None,
    *,
    jwks: Any | None = None,
    userinfo_fn: Any | None = None,
    auth_timeout: float = AUTH_TIMEOUT_SECONDS,
):
    active_cfg = runtime_cfg if runtime_cfg is not None else load_config()
    peername = writer.get_extra_info("peername")
    client_id_str = None
    client_id_bytes = None
    user_email = ""

    try:
        # FASE 3: exige AUTH e valida a identidade OIDC + OAuth2 antes de aceitar o registro.
        google_sub, user_email, session_nonce = await authenticate_connection(
            reader,
            writer,
            active_cfg,
            jwks=jwks,
            userinfo_fn=userinfo_fn,
            auth_timeout=auth_timeout,
        )

        # FASE 4: recebe registro, envia handshake e registra/anuncia peers.
        (client_id_str, client_id_bytes, _pk_c_bytes) = await registration(
            reader,
            writer,
            google_sub=google_sub,
            email=user_email,
            nonce=session_nonce,
            max_sessions_per_user=active_cfg.max_sessions_per_user,
        )

        # Depois do registro, exige o ID Token OIDC válido em cada mensagem enviada
        # (ou aceita renovação explícita via refresh_token com WUR1).
        while True:
            payload = await recv_relay_frame(reader)

            if payload.startswith(MSG_REFRESH_MAGIC):
                try:
                    new_access_token, new_id_token = decode_token_refresh(payload)
                except ValueError:
                    print(
                        f"[AUTH/REFRESH] Frame WUR1 malformado de "
                        f"{user_email or client_id_str or peername}"
                    )
                    await send_auth_frame(writer, encode_auth_fail(AUTH_FAIL_MALFORMED))
                    raise AuthError(AUTH_FAIL_MALFORMED, "Frame de renovação malformado")

                try:
                    session_nonce = await verify_token_refresh(
                        new_access_token,
                        new_id_token,
                        session_nonce,
                        google_sub,
                        active_cfg,
                        jwks=jwks,
                        userinfo_fn=userinfo_fn,
                    )
                except AuthError as err:
                    print(
                        f"[AUTH/REFRESH] Renovação rejeitada para "
                        f"sub={google_sub}, email={user_email}: {err.reason}"
                    )
                    await send_auth_frame(writer, encode_auth_fail(err.reason))
                    raise

                async with sessions_lock:
                    if client_id_str in sessions:
                        sessions[client_id_str]["nonce"] = session_nonce
                await send_auth_frame(writer, encode_auth_ok(user_email))
                print(
                    f"[AUTH/REFRESH] Novo access_token validado para "
                    f"sub={google_sub}, email={user_email}"
                )
                continue

            try:
                msg_token, e2e_frame = decode_authenticated_message(payload)
            except ValueError:
                print(
                    f"[Relay/AUTH] Mensagem sem envelope OIDC válido de "
                    f"{user_email or client_id_str or peername}: {AUTH_FAIL_MALFORMED}"
                )
                await send_auth_frame(writer, encode_auth_fail(AUTH_FAIL_MALFORMED))
                raise AuthError(
                    AUTH_FAIL_MALFORMED,
                    "Mensagem enviada sem token OIDC válido",
                )

            try:
                await verify_message_authorization(
                    msg_token,
                    session_nonce,
                    google_sub,
                    active_cfg,
                    jwks=jwks,
                )
            except AuthError as err:
                print(
                    f"[Relay/AUTH] Envio de mensagem rejeitado para "
                    f"sub={google_sub}, email={user_email}: {err.reason}"
                )
                await send_auth_frame(writer, encode_auth_fail(err.reason))
                raise

            if len(e2e_frame) >= MIN_E2E_FRAME_SIZE:
                recipient_id_bytes = e2e_frame[
                    NONCE_SIZE + CLIENT_ID_SIZE : NONCE_SIZE + 2 * CLIENT_ID_SIZE
                ]
                recipient_id_str = str(uuid.UUID(bytes=recipient_id_bytes))

                async with sessions_lock:
                    if recipient_id_str in sessions:
                        recipient_writer = sessions[recipient_id_str]["writer"]
                        await send_frame(recipient_writer, e2e_frame)
                        print(
                            f"[Relay] Token OIDC verificado ({user_email}); frame E2E "
                            f"encaminhado de {client_id_str} para {recipient_id_str} "
                            f"({len(e2e_frame)} bytes)"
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


# FASES 4, 5 e 7: receber o registro, enviar o handshake e anunciar peers v2.
async def registration(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    google_sub: str = "",
    email: str = "",
    max_sessions_per_user: int | None = None,
    nonce: str = "",
):
    """Recebe o registro (FASE 4), envia o handshake (FASE 5) e registra/anuncia peers (FASE 7)."""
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
            "nonce": nonce,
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

# ---------------------------------------------------------------------------------

async def main():
    global SERVER_PRIV_KEY, SERVER_CERT_BYTES

    runtime_cfg = load_config()
    if not runtime_cfg.google_client_id:
        raise RuntimeError(
            "GOOGLE_CLIENT_ID não configurado. Defina no arquivo .env antes de iniciar o servidor."
        )

    SERVER_PRIV_KEY, SERVER_CERT_BYTES = load_server_identity(runtime_cfg.cert_dir)
    tls_ctx = server_context(runtime_cfg.cert_dir)
    srv = await asyncio.start_server(
        lambda r, w: handle_client(r, w, runtime_cfg=runtime_cfg),
        runtime_cfg.bind,
        runtime_cfg.port,
        ssl=tls_ctx,
    )
    print(
        f"TLS 1.3 ativo em {runtime_cfg.bind}:{runtime_cfg.port} "
        f"domínio: {runtime_cfg.domain})"
    )

    async with srv:
        await srv.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
