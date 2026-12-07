from __future__ import annotations
import base64
import hashlib
import html
import http.server
import secrets
import threading
import urllib.parse
import webbrowser
from collections.abc import Callable
from typing import Any
import jwt
import requests

GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"
OAUTH_SCOPES = "openid email profile"

# Pages HTML de sucesso e erro para o callback do login Google.
PAGE_OK = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WhatsUp — Login concluído</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: flex; align-items: center;
      justify-content: center; padding: 1.5rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #e2e8f0;
    }
    .card {
      max-width: 440px; width: 100%; background: #1e293b; border-radius: 14px;
      padding: 2rem; text-align: center; box-shadow: 0 12px 32px rgba(0,0,0,.35);
      border: 1px solid #334155;
    }
    .badge {
      display: inline-block; width: 52px; height: 52px; line-height: 52px;
      border-radius: 50%; background: #16a34a; color: #fff; font-size: 1.6rem;
      margin-bottom: 1rem;
    }
    h1 { margin: 0 0 .6rem; font-size: 1.35rem; color: #f8fafc; }
    p { margin: 0; color: #cbd5e1; line-height: 1.5; }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">&#10003;</div>
    <h1>Login concluído com sucesso</h1>
    <p>Sua identidade Google foi recebida pelo WhatsUp. Você já pode fechar esta aba e voltar ao terminal.</p>
  </main>
</body>
</html>
"""

# Page HTML erro para o callback do login Google.
PAGE_ERR = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WhatsUp — Erro no login</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: flex; align-items: center;
      justify-content: center; padding: 1.5rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a; color: #e2e8f0;
    }
    .card {
      max-width: 440px; width: 100%; background: #1e293b; border-radius: 14px;
      padding: 2rem; text-align: center; box-shadow: 0 12px 32px rgba(0,0,0,.35);
      border: 1px solid #7f1d1d;
    }
    .badge {
      display: inline-block; width: 52px; height: 52px; line-height: 52px;
      border-radius: 50%; background: #dc2626; color: #fff; font-size: 1.6rem;
      margin-bottom: 1rem;
    }
    h1 { margin: 0 0 .6rem; font-size: 1.35rem; color: #f8fafc; }
    p { margin: 0; color: #cbd5e1; line-height: 1.5; }
    .reason {
      margin-top: 1rem; padding: .65rem .9rem; border-radius: 8px;
      background: #0f172a; color: #fca5a5; font-family: monospace; font-size: .9rem;
      word-break: break-word;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">&#10007;</div>
    <h1>Não foi possível concluir o login</h1>
    <p>Volte ao terminal do WhatsUp e tente novamente.</p>
    <div class="reason">{{REASON}}</div>
  </main>
</body>
</html>
"""

#---------------------------------------------------------------------------------

class LoginError(Exception):
    def __init__(self, reason: str, message: str = "") -> None:
        self.reason = reason
        super().__init__(message or reason)

def render_error_page(reason: str) -> str:
    return PAGE_ERR.replace("{{REASON}}", html.escape(reason))

def generate_pkce() -> tuple[str, str, str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    )
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(32)
    return verifier, challenge, state, nonce

def build_auth_url(
    client_id: str,
    redirect_uri: str,
    challenge: str,
    state: str,
    nonce: str,
    *,
    auth_endpoint: str = GOOGLE_AUTH_ENDPOINT,
) -> str:
    """Monta a URL de autorização OAuth 2.0 / OIDC com PKCE"""
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": OAUTH_SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",
        "prompt": "select_account consent",
    }
    return f"{auth_endpoint}?{urllib.parse.urlencode(params)}"

class LoopbackCallbackServer:
    """Servidor HTTP em 127.0.0.1:0 para receber o redirect OAuth."""

    def __init__(self, expected_state: str) -> None:
        self.expected_state = expected_state
        self._event = threading.Event()
        self._code: str | None = None
        self._error: str | None = None
        self._error_description: str = ""
        self._closed = False

        parent = self

        class CallbackHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_html(self, status_code: int, body: str) -> None:
                encoded = body.encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(encoded)

            # Executado quando o navegador volta do Google e faz um pedido GET para o endereço local. 
            # Executado automaticamente pelo python
            def do_GET(self) -> None: 
                parsed = urllib.parse.urlsplit(self.path)
                
                # Verifica se o caminho é /callback, caso contrário retorna 404
                if parsed.path != "/callback":
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                    return

                query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                
                # Verifica se o Google retornou um erro, caso sim, exibe a página de erro
                error = query.get("error", [""])[0]
                if error:
                    desc = query.get("error_description", [""])[0]
                    parent._error = error
                    parent._error_description = desc
                    detail = f"{error}: {desc}" if desc else error
                    self._send_html(400, render_error_page(detail))
                    parent._event.set()
                    return

                state = query.get("state", [""])[0]
                if not state or not secrets.compare_digest(state, parent.expected_state):
                    self._send_html(400, render_error_page("Parâmetro state inválido (possível CSRF)."))
                    return

                code = query.get("code", [""])[0]
                if not code:
                    self._send_html(400, render_error_page("Código de autorização ausente na resposta."))
                    return

                parent._code = code
                self._send_html(200, PAGE_OK)
                parent._event.set()

        self._httpd = http.server.HTTPServer(("127.0.0.1", 0), CallbackHandler)
        self.port: int = self._httpd.server_address[1]
        self.redirect_uri: str = f"http://127.0.0.1:{self.port}/callback"
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            daemon=True,
        )

    def start(self) -> None:
        self._thread.start()

    def wait_for_code(self, timeout: float = 300.0) -> str:
        if not self._event.wait(timeout=timeout):
            raise LoginError("timeout", "Tempo esgotado aguardando o login Google no navegador.")
        if self._error is not None:
            if self._error == "access_denied":
                raise LoginError("access_denied", "Login cancelado pelo usuário no navegador.")
            detail = (
                f"{self._error}: {self._error_description}"
                if self._error_description
                else self._error
            )
            raise LoginError(self._error, f"Google retornou erro no login: {detail}")
        if not self._code:
            raise LoginError("missing_code", "Nenhum código de autorização foi recebido.")
        return self._code

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def __enter__(self) -> LoopbackCallbackServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

def exchange_code_for_token(
    code: str,
    verifier: str,
    redirect_uri: str,
    client_id: str,
    client_secret: str,
    *,
    token_endpoint: str = GOOGLE_TOKEN_ENDPOINT,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Troca o authorization code + code_verifier (PKCE) pelos tokens OAuth/OIDC (access_token e id_token)."""

    # Faz a requisição POST para o endpoint de token do Google
    try:
        response = requests.post(
            token_endpoint,
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
                "code_verifier": verifier,
            },
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise LoginError(
            "token_exchange_network_error",
            f"Falha de rede ao trocar código OAuth pelos tokens: {exc}",
        ) from exc

    # Tenta decodificar a resposta JSON do Google
    try:
        body = response.json()
    except ValueError as exc:
        raise LoginError(
            "invalid_token_response",
            f"Resposta inválida do endpoint de token (HTTP {response.status_code}).",
        ) from exc

    # Em caso de erro
    if response.status_code != 200:
        err_code = str(body.get("error", "token_exchange_failed"))
        err_desc = str(body.get("error_description", ""))
        detail = f"{err_code}: {err_desc}" if err_desc else err_code
        raise LoginError(err_code, f"Falha na troca do código OAuth ({detail}).")

    access_token = body.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise LoginError("missing_access_token", "Resposta do provedor OAuth não contém access_token.")

    id_token = body.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise LoginError("missing_id_token", "Resposta do provedor OIDC não contém id_token.")

    raw_refresh = body.get("refresh_token", "")
    refresh_token = raw_refresh if isinstance(raw_refresh, str) else ""

    raw_expires = body.get("expires_in", 3600)
    try:
        expires_in = int(raw_expires)
    except (TypeError, ValueError):
        expires_in = 3600

    return {
        "access_token": access_token,
        "id_token": id_token,
        "refresh_token": refresh_token,
        "token_type": str(body.get("token_type", "Bearer")),
        "expires_in": expires_in,
    }


def refresh_access_token(
    refresh_token: str,
    client_id: str,
    client_secret: str,
    *,
    token_endpoint: str = GOOGLE_TOKEN_ENDPOINT,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Usa o refresh_token OAuth 2.0 para gerar um novo access_token (e novo id_token se emitido)."""
    if not isinstance(refresh_token, str) or not refresh_token:
        raise LoginError("missing_refresh_token", "refresh_token ausente para renovação.")
    if not client_id or not client_secret:
        raise LoginError(
            "missing_credentials",
            "GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET são necessários para renovar o token.",
        )

    try:
        response = requests.post(
            token_endpoint,
            data={
                "refresh_token": refresh_token,
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "refresh_token",
            },
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise LoginError(
            "token_refresh_network_error",
            f"Falha de rede ao renovar access_token via refresh_token: {exc}",
        ) from exc

    try:
        body = response.json()
    except ValueError as exc:
        raise LoginError(
            "invalid_token_response",
            f"Resposta inválida ao renovar token (HTTP {response.status_code}).",
        ) from exc

    if response.status_code != 200:
        err_code = str(body.get("error", "token_refresh_failed"))
        err_desc = str(body.get("error_description", ""))
        detail = f"{err_code}: {err_desc}" if err_desc else err_code
        raise LoginError(err_code, f"Falha na renovação via refresh_token ({detail}).")

    new_access_token = body.get("access_token")
    if not isinstance(new_access_token, str) or not new_access_token:
        raise LoginError(
            "missing_access_token",
            "Resposta de refresh_token não contém novo access_token.",
        )

    raw_id_token = body.get("id_token", "")
    new_id_token = raw_id_token if isinstance(raw_id_token, str) else ""

    raw_rotated_refresh = body.get("refresh_token", "")
    next_refresh = (
        raw_rotated_refresh
        if isinstance(raw_rotated_refresh, str) and raw_rotated_refresh
        else refresh_token
    )

    raw_expires = body.get("expires_in", 3600)
    try:
        expires_in = int(raw_expires)
    except (TypeError, ValueError):
        expires_in = 3600

    return {
        "access_token": new_access_token,
        "id_token": new_id_token,
        "refresh_token": next_refresh,
        "token_type": str(body.get("token_type", "Bearer")),
        "expires_in": expires_in,
    }


def fetch_userinfo(
    access_token: str,
    *,
    userinfo_endpoint: str = GOOGLE_USERINFO_ENDPOINT,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Consulta o endpoint UserInfo usando o access_token (Bearer OAuth 2.0)."""
    if not isinstance(access_token, str) or not access_token:
        raise LoginError("missing_access_token", "access_token ausente para consulta ao UserInfo.")

    try:
        response = requests.get(
            userinfo_endpoint,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise LoginError(
            "userinfo_network_error",
            f"Falha de rede ao consultar UserInfo com access_token: {exc}",
        ) from exc

    if response.status_code != 200:
        raise LoginError(
            "invalid_access_token",
            f"UserInfo rejeitou o access_token (HTTP {response.status_code}).",
        )

    try:
        profile = response.json()
    except ValueError as exc:
        raise LoginError("invalid_userinfo_response", "Resposta UserInfo inválida.") from exc

    if not isinstance(profile, dict):
        raise LoginError("invalid_userinfo_response", "Resposta UserInfo malformada.")
    return profile


def extract_unverified_claims(id_token: str, expected_nonce: str) -> dict[str, Any]:
    """Lê claims localmente para conferência de nonce e exibição na UI."""
    try:
        payload = jwt.decode(
            id_token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except jwt.DecodeError as exc:
        raise LoginError("invalid_token", "ID Token recebido não é um JWT válido.") from exc

    if payload.get("nonce") != expected_nonce:
        raise LoginError("nonce_mismatch", "Nonce do ID Token não confere com o enviado no login.")
    return payload


_SENTINEL_ENDPOINT = object()


def run_login(
    client_id: str,
    client_secret: str,
    *,
    timeout: float = 300.0,
    open_browser: Callable[[str], Any] = webbrowser.open,
    token_endpoint: str = GOOGLE_TOKEN_ENDPOINT,
    auth_endpoint: str = GOOGLE_AUTH_ENDPOINT,
    userinfo_endpoint: Any = _SENTINEL_ENDPOINT,
) -> dict[str, str]:
    """Executa Authorization Code + PKCE, captura access_token + id_token e consulta UserInfo."""

    # Valida se as credenciais do Google estão configuradas
    if not client_id or not client_secret:
        raise LoginError(
            "missing_credentials",
            "GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET devem estar configurados no arquivo .env.",
        )

    verifier, challenge, state, nonce = generate_pkce()

    # LoopbackCallbackServer é usado para receber o redirect do Google com o código de autorização.
    with LoopbackCallbackServer(expected_state=state) as callback_server:
        auth_url = build_auth_url(
            client_id=client_id,
            redirect_uri=callback_server.redirect_uri,
            challenge=challenge,
            state=state,
            nonce=nonce,
            auth_endpoint=auth_endpoint,
        )
        open_browser(auth_url)
        code = callback_server.wait_for_code(timeout=timeout)
        redirect_uri = callback_server.redirect_uri

    tokens = exchange_code_for_token(
        code=code,
        verifier=verifier,
        redirect_uri=redirect_uri,
        client_id=client_id,
        client_secret=client_secret,
        token_endpoint=token_endpoint,
    )
    access_token = tokens["access_token"]
    id_token = tokens["id_token"]
    claims = extract_unverified_claims(id_token, expected_nonce=nonce)

    # Usa o access_token no endpoint /userinfo do Google (ou endpoint injetado em testes).
    if userinfo_endpoint is _SENTINEL_ENDPOINT:
        resolved_userinfo = (
            GOOGLE_USERINFO_ENDPOINT if token_endpoint == GOOGLE_TOKEN_ENDPOINT else None
        )
    else:
        resolved_userinfo = userinfo_endpoint

    email = str(claims.get("email", ""))
    google_sub = str(claims.get("sub", ""))
    name = str(claims.get("name", ""))

    if resolved_userinfo:
        userinfo = fetch_userinfo(access_token, userinfo_endpoint=resolved_userinfo)
        if userinfo.get("sub") != google_sub:
            raise LoginError(
                "userinfo_mismatch",
                "Identidade do access_token (UserInfo) não corresponde ao ID Token.",
            )
        email = str(userinfo.get("email") or email)
        name = str(userinfo.get("name") or name)

    return {
        "access_token": access_token,
        "refresh_token": str(tokens.get("refresh_token", "")),
        "id_token": id_token,
        "email": email,
        "google_sub": google_sub,
        "name": name,
        "nonce": nonce,
        "expires_in": str(tokens.get("expires_in", 3600)),
    }