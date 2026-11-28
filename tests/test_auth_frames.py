"""Testes unitários para codecs e framing AUTH (protocol/auth_frames.py)."""

from __future__ import annotations

import asyncio
import secrets
import unittest

from protocol.auth_frames import (
    decode_auth,
    decode_auth_result,
    encode_auth,
    encode_auth_fail,
    encode_auth_ok,
    recv_auth_frame,
    send_auth_frame,
)
from protocol.constants import (
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_REASONS,
    AUTH_NONCE_LENGTH,
    MAX_AUTH_PAYLOAD,
)


class MemoryWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        pass


class TestAuthFrames(unittest.TestCase):
    def setUp(self):
        self.nonce = secrets.token_urlsafe(32)
        self.assertEqual(len(self.nonce), AUTH_NONCE_LENGTH)

    def test_auth_roundtrip(self):
        token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"
        payload = encode_auth(token, self.nonce)
        decoded_token, decoded_nonce = decode_auth(payload)
        self.assertEqual(decoded_token, token)
        self.assertEqual(decoded_nonce, self.nonce)

    def test_auth_ok_and_fail_roundtrip(self):
        ok_payload = encode_auth_ok("alice@example.com")
        ok, email = decode_auth_result(ok_payload)
        self.assertTrue(ok)
        self.assertEqual(email, "alice@example.com")

        for reason in sorted(AUTH_FAIL_REASONS):
            fail_payload = encode_auth_fail(reason)
            ok, parsed_reason = decode_auth_result(fail_payload)
            self.assertFalse(ok)
            self.assertEqual(parsed_reason, reason)

    def test_auth_rejects_wrong_nonce_length_or_non_ascii(self):
        with self.assertRaises(ValueError):
            encode_auth("a.b.c", "curto")
        with self.assertRaises(ValueError):
            encode_auth("a.b.c", "a" * (AUTH_NONCE_LENGTH + 1))
        with self.assertRaises(ValueError):
            encode_auth("a.b.c", "á" * AUTH_NONCE_LENGTH)

    def test_auth_rejects_oversized_payload(self):
        huge_token = "x" * (MAX_AUTH_PAYLOAD - AUTH_NONCE_LENGTH - 3)
        with self.assertRaises(ValueError):
            encode_auth(huge_token, self.nonce)

        with self.assertRaises(ValueError):
            decode_auth(b"\x00" * (MAX_AUTH_PAYLOAD + 1))

    def test_decode_auth_rejects_truncated_and_corrupted_payloads(self):
        valid = encode_auth("header.payload.sig", self.nonce)
        with self.assertRaises(ValueError):
            decode_auth(valid[:-1])
        with self.assertRaises(ValueError):
            decode_auth(valid + b"extra")
        with self.assertRaises(ValueError):
            decode_auth(b"short")
        # Frame de registro TP3 (48 bytes) não pode passar como AUTH válido
        with self.assertRaises(ValueError):
            decode_auth(b"\x11" * 16 + b"\x22" * 32)

    def test_decode_auth_result_rejects_invalid_status_and_lengths(self):
        with self.assertRaises(ValueError):
            decode_auth_result(b"\x02\x00\x00\x00\x02ok")
        with self.assertRaises(ValueError):
            decode_auth_result(b"\x01\x00\x00\x00\x05abc")
        with self.assertRaises(ValueError):
            decode_auth_result(b"\x01\x00\x00")
        with self.assertRaises(ValueError):
            encode_auth_fail("motivo_inventado")

    def test_send_and_recv_auth_frame_allows_up_to_8kib_and_rejects_above(self):
        # Token de 5000 bytes (acima de MAX_FRAME_SIZE=4200 do TP3, mas <= MAX_AUTH_PAYLOAD=8192)
        large_token = "a" * 5000
        payload = encode_auth(large_token, self.nonce)
        writer = MemoryWriter()

        async def roundtrip():
            await send_auth_frame(writer, payload)
            reader = asyncio.StreamReader()
            reader.feed_data(bytes(writer.data))
            reader.feed_eof()
            received = await recv_auth_frame(reader)
            return decode_auth(received)

        token_out, nonce_out = asyncio.run(roundtrip())
        self.assertEqual(token_out, large_token)
        self.assertEqual(nonce_out, self.nonce)

        async def recv_oversized():
            reader = asyncio.StreamReader()
            reader.feed_data((MAX_AUTH_PAYLOAD + 1).to_bytes(4, "big"))
            reader.feed_eof()
            await recv_auth_frame(reader)

        with self.assertRaises(ValueError):
            asyncio.run(recv_oversized())

        # Também testa envio de AUTH_FAIL via send_auth_frame
        fail_writer = MemoryWriter()
        asyncio.run(send_auth_frame(fail_writer, encode_auth_fail(AUTH_FAIL_BAD_SIGNATURE)))
        self.assertEqual(int.from_bytes(fail_writer.data[:4], "big"), len(fail_writer.data) - 4)


if __name__ == "__main__":
    unittest.main()
