"""Testes unitários offline da validação de ID Token OIDC (protocol/jwt_validation.py)."""

from __future__ import annotations

import secrets
import time
import unittest
from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClientConnectionError, PyJWKClientError

from protocol.constants import (
    AUTH_FAIL_BAD_AUDIENCE,
    AUTH_FAIL_BAD_ISSUER,
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_EMAIL_NOT_VERIFIED,
    AUTH_FAIL_EXPIRED_TOKEN,
    AUTH_FAIL_INVALID_TOKEN,
    AUTH_FAIL_JWKS_UNAVAILABLE,
    AUTH_FAIL_NONCE_MISMATCH,
)
from protocol.jwt_validation import AuthError, validate_id_token, verify_access_token

TEST_AUDIENCE = "test-app-1234.apps.googleusercontent.com"


@dataclass
class FakeSigningKey:
    key: object


class FakeJWKS:
    """Double offline do PyJWKClient que resolve chaves por kid."""

    def __init__(self, keys_by_kid: dict[str, object], *, raise_exc: Exception | None = None):
        self.keys_by_kid = keys_by_kid
        self.raise_exc = raise_exc

    def get_signing_key_from_jwt(self, token: str) -> FakeSigningKey:
        if self.raise_exc is not None:
            raise self.raise_exc
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if kid not in self.keys_by_kid:
            raise PyJWKClientError(f"Unable to find a signing key that matches: {kid}")
        return FakeSigningKey(key=self.keys_by_kid[kid])


class TestJWTValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pub_key = cls.priv_key.public_key()
        cls.other_priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwks = FakeJWKS({"t1": cls.pub_key})

    def setUp(self):
        self.nonce = secrets.token_urlsafe(32)
        self.now = int(time.time())

    def _mint(self, overrides: dict | None = None, *, key=None, kid: str = "t1", alg: str = "RS256"):
        claims = {
            "iss": "https://accounts.google.com",
            "aud": TEST_AUDIENCE,
            "sub": "google-sub-123456",
            "email": "alice@example.com",
            "email_verified": True,
            "name": "Alice Teste",
            "nonce": self.nonce,
            "iat": self.now - 10,
            "exp": self.now + 3600,
        }
        if overrides:
            claims.update(overrides)
        return jwt.encode(
            claims,
            key or self.priv_key,
            algorithm=alg,
            headers={"kid": kid},
        )

    def test_valid_token_with_https_and_bare_google_issuer(self):
        for issuer in ("https://accounts.google.com", "accounts.google.com"):
            with self.subTest(issuer=issuer):
                token = self._mint({"iss": issuer})
                claims = validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
                self.assertEqual(claims["sub"], "google-sub-123456")
                self.assertEqual(claims["email"], "alice@example.com")
                self.assertTrue(claims["email_verified"])

    def test_expired_token_is_rejected(self):
        token = self._mint({"iat": self.now - 7200, "exp": self.now - 120})
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_EXPIRED_TOKEN)

    def test_future_iat_beyond_leeway_is_rejected(self):
        token = self._mint({"iat": self.now + 300, "exp": self.now + 3600})
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_INVALID_TOKEN)

    def test_too_old_iat_is_rejected(self):
        token = self._mint({"iat": self.now - 5000, "exp": self.now + 3600})
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks, max_token_age=3600)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_EXPIRED_TOKEN)

    def test_wrong_audience_is_rejected(self):
        token = self._mint({"aud": "outro-app.apps.googleusercontent.com"})
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_BAD_AUDIENCE)

    def test_wrong_issuer_is_rejected(self):
        token = self._mint({"iss": "https://evil.example.com"})
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_BAD_ISSUER)

    def test_mismatched_nonce_is_rejected(self):
        token = self._mint({"nonce": secrets.token_urlsafe(32)})
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_NONCE_MISMATCH)

    def test_unverified_email_is_rejected(self):
        for value in (False, "true", None):
            with self.subTest(email_verified=value):
                token = self._mint({"email_verified": value})
                with self.assertRaises(AuthError) as ctx:
                    validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
                self.assertEqual(ctx.exception.reason, AUTH_FAIL_EMAIL_NOT_VERIFIED)

    def test_wrong_signing_key_or_unknown_kid_is_rejected(self):
        bad_sig_token = self._mint(key=self.other_priv_key, kid="t1")
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(bad_sig_token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_BAD_SIGNATURE)

        unknown_kid_token = self._mint(kid="kid-desconhecido")
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(unknown_kid_token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_BAD_SIGNATURE)

    def test_non_rs256_algorithm_is_rejected(self):
        hs_token = self._mint(key="segredo-simetrico-32-bytes-123456", alg="HS256")
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(hs_token, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_BAD_SIGNATURE)

    def test_malformed_token_is_rejected(self):
        for bad in ("nao-eh-jwt", "apenas.duas", "a.b.c", ""):
            with self.subTest(token=bad):
                with self.assertRaises(AuthError) as ctx:
                    validate_id_token(bad, self.nonce, TEST_AUDIENCE, jwks=self.jwks)
                self.assertEqual(ctx.exception.reason, AUTH_FAIL_INVALID_TOKEN)

    def test_jwks_connection_error_maps_to_jwks_unavailable(self):
        failing_jwks = FakeJWKS({}, raise_exc=PyJWKClientConnectionError("network down"))
        token = self._mint()
        with self.assertRaises(AuthError) as ctx:
            validate_id_token(token, self.nonce, TEST_AUDIENCE, jwks=failing_jwks)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_JWKS_UNAVAILABLE)

    def test_verify_access_token_validates_userinfo_sub_and_email_verified(self):
        profile = verify_access_token(
            "ya29.valid-token",
            "google-sub-123456",
            userinfo_fn=lambda _tok: {
                "sub": "google-sub-123456",
                "email": "alice@example.com",
                "email_verified": True,
            },
        )
        self.assertEqual(profile["sub"], "google-sub-123456")

        with self.assertRaises(AuthError) as ctx_sub:
            verify_access_token(
                "ya29.other-user",
                "google-sub-123456",
                userinfo_fn=lambda _tok: {"sub": "outro-sub", "email_verified": True},
            )
        self.assertEqual(ctx_sub.exception.reason, AUTH_FAIL_INVALID_TOKEN)

        with self.assertRaises(AuthError) as ctx_unverified:
            verify_access_token(
                "ya29.unverified",
                "google-sub-123456",
                userinfo_fn=lambda _tok: {"sub": "google-sub-123456", "email_verified": False},
            )
        self.assertEqual(ctx_unverified.exception.reason, AUTH_FAIL_EMAIL_NOT_VERIFIED)


if __name__ == "__main__":
    unittest.main()
