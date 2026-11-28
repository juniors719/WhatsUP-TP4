"""Testes unitários das políticas de autorização (protocol/jwt_validation.py)."""

from __future__ import annotations

import unittest

from protocol.constants import (
    AUTH_FAIL_DOMAIN_NOT_ALLOWED,
    AUTH_FAIL_INVALID_TOKEN,
    AUTH_FAIL_SESSION_LIMIT,
    AUTH_FAIL_USER_BLOCKED,
)
from protocol.jwt_validation import AuthError, authorize_user


class TestAuthorizationPolicies(unittest.TestCase):
    def setUp(self):
        self.claims = {
            "sub": "sub-alice-001",
            "email": "alice@ufc.br",
            "email_verified": True,
        }

    def test_allows_any_domain_when_allowlist_empty(self):
        authorize_user(
            self.claims,
            active_user_sessions=0,
            allowed_domains=(),
            blocked_subs=(),
            max_sessions_per_user=2,
        )

    def test_allows_matching_domain_case_insensitive(self):
        authorize_user(
            {"sub": "sub-1", "email": "Alice@UFC.BR"},
            allowed_domains=("ufc.br", "alu.ufc.br"),
        )

    def test_rejects_disallowed_domain(self):
        with self.assertRaises(AuthError) as ctx:
            authorize_user(
                self.claims,
                allowed_domains=("gmail.com",),
            )
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_DOMAIN_NOT_ALLOWED)

    def test_rejects_blocked_google_sub(self):
        with self.assertRaises(AuthError) as ctx:
            authorize_user(
                self.claims,
                blocked_subs=("sub-alice-001",),
            )
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_USER_BLOCKED)

    def test_rejects_when_session_limit_reached(self):
        authorize_user(self.claims, active_user_sessions=1, max_sessions_per_user=2)
        with self.assertRaises(AuthError) as ctx:
            authorize_user(self.claims, active_user_sessions=2, max_sessions_per_user=2)
        self.assertEqual(ctx.exception.reason, AUTH_FAIL_SESSION_LIMIT)

    def test_rejects_malformed_email_defensively(self):
        for bad_email in ("sem-arroba", "@dominio.com", "usuario@", "", None):
            with self.subTest(email=bad_email):
                with self.assertRaises(AuthError) as ctx:
                    authorize_user({"sub": "sub-1", "email": bad_email})
                self.assertEqual(ctx.exception.reason, AUTH_FAIL_INVALID_TOKEN)


if __name__ == "__main__":
    unittest.main()
