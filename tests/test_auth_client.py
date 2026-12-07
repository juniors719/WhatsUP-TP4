"""Testes unitários offline do cliente OAuth 2.0 + PKCE (protocol/auth.py)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from protocol.auth import (
    LoopbackCallbackServer,
    LoginError,
    build_auth_url,
    exchange_code_for_token,
    extract_unverified_claims,
    fetch_userinfo,
    generate_pkce,
    refresh_access_token,
    run_login,
)
from protocol.constants import AUTH_NONCE_LENGTH


class MockTokenServer:
    """Servidor HTTP local que simula /token e /userinfo do Google."""

    def __init__(self, handler_fn, userinfo_handler_fn=None):
        self.received_forms: list[dict[str, str]] = []
        self.userinfo_auth_headers: list[str] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _write_json(self, status: int, payload: dict):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
                parent.received_forms.append(form)
                status, payload = handler_fn(form)
                self._write_json(status, payload)

            def do_GET(self):  # noqa: N802
                auth_header = self.headers.get("Authorization", "")
                parent.userinfo_auth_headers.append(auth_header)
                if userinfo_handler_fn is not None:
                    status, payload = userinfo_handler_fn(auth_header)
                else:
                    status, payload = 200, {
                        "sub": "sub-999",
                        "email": "bob@example.com",
                        "email_verified": True,
                        "name": "Bob",
                    }
                self._write_json(status, payload)

        self._httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{port}/token"
        self.userinfo_url = f"http://127.0.0.1:{port}/userinfo"
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


class TestOAuthClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_generate_pkce_conforms_to_rfc7636_and_uniqueness(self):
        v1, c1, s1, n1 = generate_pkce()
        v2, c2, s2, n2 = generate_pkce()

        self.assertGreaterEqual(len(v1), 43)
        self.assertLessEqual(len(v1), 128)
        expected_c1 = (
            base64.urlsafe_b64encode(hashlib.sha256(v1.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        self.assertEqual(c1, expected_c1)
        self.assertNotIn("=", c1)
        self.assertEqual(len(n1), AUTH_NONCE_LENGTH)
        self.assertNotEqual(v1, v2)
        self.assertNotEqual(s1, s2)
        self.assertNotEqual(n1, n2)

    def test_build_auth_url_contains_required_oidc_and_pkce_params(self):
        url = build_auth_url(
            client_id="cid-123",
            redirect_uri="http://127.0.0.1:54321/callback",
            challenge="chal-abc",
            state="st-1",
            nonce="nn-1",
        )
        parsed = urllib.parse.urlsplit(url)
        params = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "accounts.google.com")
        self.assertEqual(params["response_type"], ["code"])
        self.assertEqual(params["client_id"], ["cid-123"])
        self.assertEqual(params["redirect_uri"], ["http://127.0.0.1:54321/callback"])
        self.assertEqual(params["scope"], ["openid email profile"])
        self.assertEqual(params["state"], ["st-1"])
        self.assertEqual(params["nonce"], ["nn-1"])
        self.assertEqual(params["code_challenge"], ["chal-abc"])
        self.assertEqual(params["code_challenge_method"], ["S256"])
        self.assertEqual(params["access_type"], ["offline"])
        self.assertEqual(params["prompt"], ["select_account consent"])

    def test_loopback_callback_server_validates_state_and_serves_html(self):
        with LoopbackCallbackServer(expected_state="estado-correto") as srv:
            # 1) Rota desconhecida retorna 404
            with self.assertRaises(urllib.error.HTTPError) as not_found:
                urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/outro")
            self.assertEqual(not_found.exception.code, 404)
            not_found.exception.close()

            # 2) state incorreto retorna 400 HTML de erro e NÃO conclui o fluxo
            with self.assertRaises(urllib.error.HTTPError) as bad_state:
                urllib.request.urlopen(f"{srv.redirect_uri}?code=abc&state=errado")
            self.assertEqual(bad_state.exception.code, 400)
            err_html = bad_state.exception.read().decode("utf-8")
            bad_state.exception.close()
            self.assertIn("state", err_html.lower())

            # 3) state correto retorna 200 HTML de sucesso e entrega o code
            with urllib.request.urlopen(f"{srv.redirect_uri}?code=codigo-ok&state=estado-correto") as resp:
                self.assertEqual(resp.status, 200)
                ok_html = resp.read().decode("utf-8")
                self.assertIn("Login concluído", ok_html)

            self.assertEqual(srv.wait_for_code(timeout=2.0), "codigo-ok")

    def test_loopback_callback_handles_access_denied_and_timeout(self):
        with LoopbackCallbackServer(expected_state="st") as srv:
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(f"{srv.redirect_uri}?error=access_denied")
            self.assertEqual(denied.exception.code, 400)
            denied.exception.close()
            with self.assertRaises(LoginError) as ctx:
                srv.wait_for_code(timeout=1.0)
            self.assertEqual(ctx.exception.reason, "access_denied")

        with LoopbackCallbackServer(expected_state="st") as srv_timeout:
            with self.assertRaises(LoginError) as ctx:
                srv_timeout.wait_for_code(timeout=0.05)
            self.assertEqual(ctx.exception.reason, "timeout")

    def test_run_login_full_offline_flow_and_nonce_check(self):
        captured_nonce: dict[str, str] = {}

        def fake_browser(auth_url: str) -> None:
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(auth_url).query)
            redirect_uri = params["redirect_uri"][0]
            state = params["state"][0]
            captured_nonce["nonce"] = params["nonce"][0]

            def hit_callback():
                urllib.request.urlopen(f"{redirect_uri}?code=auth-code-99&state={state}").read()

            threading.Thread(target=hit_callback, daemon=True).start()

        def token_handler(form: dict[str, str]):
            now = int(time.time())
            id_token = jwt.encode(
                {
                    "iss": "https://accounts.google.com",
                    "aud": "cid-demo",
                    "sub": "sub-999",
                    "email": "bob@example.com",
                    "email_verified": True,
                    "name": "Bob",
                    "nonce": captured_nonce["nonce"],
                    "iat": now,
                    "exp": now + 3600,
                },
                self.priv_key,
                algorithm="RS256",
                headers={"kid": "k1"},
            )
            return 200, {
                "access_token": "ya29.mock-access-bob",
                "refresh_token": "1//mock-refresh-bob",
                "id_token": id_token,
                "token_type": "Bearer",
                "expires_in": 3600,
            }

        with MockTokenServer(token_handler) as mock_google:
            auth = run_login(
                client_id="cid-demo",
                client_secret="secret-demo",
                timeout=5.0,
                open_browser=fake_browser,
                token_endpoint=mock_google.url,
                userinfo_endpoint=mock_google.userinfo_url,
            )
            self.assertEqual(auth["access_token"], "ya29.mock-access-bob")
            self.assertEqual(auth["refresh_token"], "1//mock-refresh-bob")
            self.assertEqual(auth["email"], "bob@example.com")
            self.assertEqual(auth["google_sub"], "sub-999")
            self.assertEqual(auth["nonce"], captured_nonce["nonce"])
            self.assertEqual(mock_google.received_forms[0]["code"], "auth-code-99")
            self.assertEqual(mock_google.received_forms[0]["grant_type"], "authorization_code")
            self.assertEqual(mock_google.userinfo_auth_headers, ["Bearer ya29.mock-access-bob"])

    def test_refresh_access_token_generates_new_tokens_and_rejects_errors(self):
        now = int(time.time())
        refreshed_id = jwt.encode(
            {
                "iss": "https://accounts.google.com",
                "aud": "cid-demo",
                "sub": "sub-999",
                "email": "bob@example.com",
                "email_verified": True,
                "iat": now,
                "exp": now + 3600,
            },
            self.priv_key,
            algorithm="RS256",
            headers={"kid": "k1"},
        )

        def refresh_handler(form: dict[str, str]):
            if form.get("grant_type") != "refresh_token" or form.get("refresh_token") != "1//valid":
                return 400, {"error": "invalid_grant"}
            return 200, {
                "access_token": "ya29.novo-access-token",
                "id_token": refreshed_id,
                "expires_in": 3600,
                "token_type": "Bearer",
            }

        with MockTokenServer(refresh_handler) as srv:
            out = refresh_access_token(
                "1//valid",
                "cid-demo",
                "secret-demo",
                token_endpoint=srv.url,
            )
            self.assertEqual(out["access_token"], "ya29.novo-access-token")
            self.assertEqual(out["id_token"], refreshed_id)
            self.assertEqual(out["refresh_token"], "1//valid")
            self.assertEqual(srv.received_forms[0]["grant_type"], "refresh_token")

            with self.assertRaises(LoginError) as err:
                refresh_access_token("1//revoked", "cid-demo", "secret-demo", token_endpoint=srv.url)
            self.assertEqual(err.exception.reason, "invalid_grant")

    def test_extract_unverified_claims_rejects_nonce_mismatch_and_exchange_errors(self):
        now = int(time.time())
        token = jwt.encode(
            {"sub": "1", "email": "a@b.com", "nonce": "outro", "iat": now, "exp": now + 60},
            self.priv_key,
            algorithm="RS256",
        )
        with self.assertRaises(LoginError) as ctx:
            extract_unverified_claims(token, expected_nonce="esperado")
        self.assertEqual(ctx.exception.reason, "nonce_mismatch")

        with MockTokenServer(lambda _f: (400, {"error": "invalid_grant"})) as err_srv:
            with self.assertRaises(LoginError) as err_ctx:
                exchange_code_for_token(
                    "bad", "ver", "http://127.0.0.1:1/callback", "cid", "csec",
                    token_endpoint=err_srv.url,
                )
            self.assertEqual(err_ctx.exception.reason, "invalid_grant")

        with MockTokenServer(lambda _f: (200, {"id_token": token})) as no_access_srv:
            with self.assertRaises(LoginError) as miss_ctx:
                exchange_code_for_token(
                    "ok", "ver", "http://127.0.0.1:1/callback", "cid", "csec",
                    token_endpoint=no_access_srv.url,
                )
            self.assertEqual(miss_ctx.exception.reason, "missing_access_token")

        with MockTokenServer(
            lambda _f: (200, {}),
            userinfo_handler_fn=lambda _hdr: (401, {"error": "invalid_token"}),
        ) as bad_userinfo_srv:
            with self.assertRaises(LoginError) as ui_ctx:
                fetch_userinfo("ya29.revoked", userinfo_endpoint=bad_userinfo_srv.userinfo_url)
            self.assertEqual(ui_ctx.exception.reason, "invalid_access_token")


if __name__ == "__main__":
    unittest.main()
