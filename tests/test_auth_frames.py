"""Testes unitários para codecs e framing AUTH (protocol/auth_frames.py)."""

from __future__ import annotations

import asyncio
import secrets
import unittest

from protocol.auth_frames import (
    decode_auth,
    decode_auth_bundle,
    decode_auth_result,
    decode_authenticated_message,
    decode_token_refresh,
    encode_auth,
    encode_auth_fail,
    encode_auth_ok,
    encode_authenticated_message,
    encode_token_refresh,
    recv_auth_frame,
    recv_relay_frame,
    send_auth_frame,
    send_authenticated_message_frame,
)
from protocol.constants import (
    AUTH_FAIL_BAD_SIGNATURE,
    AUTH_FAIL_REASONS,
    AUTH_NONCE_LENGTH,
    MAX_AUTH_MESSAGE_PAYLOAD,
    MAX_AUTH_PAYLOAD,
    MAX_FRAME_SIZE,
    MIN_E2E_FRAME_SIZE,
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

        payload_with_access = encode_auth(token, self.nonce, access_token="ya29.abc-xyz")
        tok2, nonce2, access2 = decode_auth_bundle(payload_with_access)
        self.assertEqual(tok2, token)
        self.assertEqual(nonce2, self.nonce)
        self.assertEqual(access2, "ya29.abc-xyz")

        # access_token truncado no frame AUTH deve ser rejeitado
        with self.assertRaises(ValueError):
            decode_auth_bundle(payload_with_access[:-2])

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

    def test_authenticated_message_envelope_roundtrip_and_validation(self):
        token = "header.payload.signature-" + ("x" * 1000)
        e2e_frame = b"\xAB" * MIN_E2E_FRAME_SIZE
        envelope = encode_authenticated_message(token, e2e_frame)
        decoded_token, decoded_frame = decode_authenticated_message(envelope)
        self.assertEqual(decoded_token, token)
        self.assertEqual(decoded_frame, e2e_frame)

        # Roundtrip em stream com envelope maior que MAX_FRAME_SIZE (4200B), usando frame E2E máximo
        max_e2e = b"\xCD" * MAX_FRAME_SIZE
        large_env = encode_authenticated_message(token, max_e2e)
        self.assertGreater(len(large_env), MAX_FRAME_SIZE)
        writer = MemoryWriter()

        async def relay_roundtrip():
            await send_authenticated_message_frame(writer, large_env)
            reader = asyncio.StreamReader()
            reader.feed_data(bytes(writer.data))
            reader.feed_eof()
            received = await recv_relay_frame(reader)
            return decode_authenticated_message(received)

        tok_out, e2e_out = asyncio.run(relay_roundtrip())
        self.assertEqual(tok_out, token)
        self.assertEqual(e2e_out, max_e2e)

        # Frame E2E cru (sem cabeçalho WUM1) e envelopes inválidos devem falhar
        with self.assertRaises(ValueError):
            decode_authenticated_message(e2e_frame)
        with self.assertRaises(ValueError):
            decode_authenticated_message(envelope[:-1])
        with self.assertRaises(ValueError):
            encode_authenticated_message("", e2e_frame)
        with self.assertRaises(ValueError):
            encode_authenticated_message(token, b"\x00" * (MIN_E2E_FRAME_SIZE - 1))
        with self.assertRaises(ValueError):
            encode_authenticated_message(token, b"\x00" * (MAX_FRAME_SIZE + 1))

        async def recv_oversized_relay():
            reader = asyncio.StreamReader()
            reader.feed_data((MAX_AUTH_MESSAGE_PAYLOAD + 1).to_bytes(4, "big"))
            reader.feed_eof()
            await recv_relay_frame(reader)

        with self.assertRaises(ValueError):
            asyncio.run(recv_oversized_relay())

    def test_token_refresh_frame_roundtrip_and_validation(self):
        frame = encode_token_refresh("ya29.new-access", "new.id.jwt")
        acc, idt = decode_token_refresh(frame)
        self.assertEqual(acc, "ya29.new-access")
        self.assertEqual(idt, "new.id.jwt")

        frame_only_access = encode_token_refresh("ya29.only-access")
        acc2, idt2 = decode_token_refresh(frame_only_access)
        self.assertEqual(acc2, "ya29.only-access")
        self.assertEqual(idt2, "")

        with self.assertRaises(ValueError):
            encode_token_refresh("")
        with self.assertRaises(ValueError):
            decode_token_refresh(frame[:-1])
        with self.assertRaises(ValueError):
            decode_token_refresh(b"XXXX\x00\x00\x00\x04test\x00\x00\x00\x00")


if __name__ == "__main__":
    unittest.main()
