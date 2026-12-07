import asyncio
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

import client
from client import apply_admin_frame
from protocol.admin import (
    ADMIN_JOIN,
    ADMIN_LEAVE,
    create_admin_frame,
    verify_admin_frame,
)
from protocol.constants import (
    ADMIN_EMAIL_LENGTH_SIZE,
    ADMIN_HEADER_FORMAT,
    ADMIN_HEADER_SIZE,
    ADMIN_MIN_FRAME_SIZE,
    ADMIN_SIGNATURE_LENGTH_SIZE,
    RSA_SIGNATURE_SIZE,
)
from protocol.keys import generate_key_pair, serialize_public_key
from tools.generate_certificate import generate_server_credentials


class TestAdministrativeFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.cert_dir = Path(cls.temp_dir.name)
        cls.private_key, cls.cert_bytes = generate_server_credentials(cls.cert_dir)
        cls.cert_path = str(cls.cert_dir / "server.crt")

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def setUp(self):
        client.last_admin_sequence_received = -1
        self.announced_id = uuid.uuid4().bytes
        self.recipient_id = uuid.uuid4().bytes
        self.salt_srv = b"S" * 16
        _, peer_public_key = generate_key_pair()
        self.peer_public_key = serialize_public_key(peer_public_key)

    def frame(self, announcement_type=ADMIN_JOIN, seq_admin=0, email=""):
        public_key = (
            b"\x00" * 32
            if announcement_type == ADMIN_LEAVE
            else self.peer_public_key
        )
        return create_admin_frame(
            self.private_key,
            announcement_type,
            seq_admin,
            self.announced_id,
            self.recipient_id,
            public_key,
            self.salt_srv,
            email=email,
        )

    def test_admin_frame_size_constants_match_generated_rsa_signature(self):
        frame = self.frame()
        sig_len_offset = ADMIN_HEADER_SIZE + ADMIN_EMAIL_LENGTH_SIZE
        signature_size = int.from_bytes(
            frame[
                sig_len_offset:
                sig_len_offset + ADMIN_SIGNATURE_LENGTH_SIZE
            ],
            "big",
        )

        self.assertEqual(ADMIN_HEADER_SIZE, 94)
        self.assertEqual(signature_size, RSA_SIGNATURE_SIZE)
        expected_frame_size = (
            ADMIN_HEADER_SIZE
            + ADMIN_EMAIL_LENGTH_SIZE
            + ADMIN_SIGNATURE_LENGTH_SIZE
            + RSA_SIGNATURE_SIZE
        )
        self.assertEqual(len(frame), expected_frame_size)
        self.assertGreaterEqual(len(frame), ADMIN_MIN_FRAME_SIZE)

    def test_admin_frame_carries_signed_email_and_rejects_email_tampering(self):
        email = "alice@example.com"
        join_frame = self.frame(ADMIN_JOIN, 0, email=email)
        leave_frame = self.frame(ADMIN_LEAVE, 1, email=email)

        join = verify_admin_frame(
            join_frame, self.cert_path, self.recipient_id, self.salt_srv
        )
        leave = verify_admin_frame(
            leave_frame, self.cert_path, self.recipient_id, self.salt_srv
        )
        self.assertEqual(join.email, email)
        self.assertEqual(leave.email, email)

        # Adulterar 1 byte dentro do e-mail deve invalidar a assinatura RSA-PSS
        tampered = bytearray(join_frame)
        email_offset = ADMIN_HEADER_SIZE + ADMIN_EMAIL_LENGTH_SIZE
        tampered[email_offset] ^= 0x01
        with self.assertRaises((ValueError, InvalidSignature)):
            verify_admin_frame(
                bytes(tampered), self.cert_path, self.recipient_id, self.salt_srv
            )

    def test_legacy_v1_admin_frame_is_rejected(self):
        import struct
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
        from protocol.admin import ADMIN_MAGIC

        v1_material = struct.pack(
            ADMIN_HEADER_FORMAT,
            ADMIN_MAGIC,
            1,  # versão 1 legada (TP3 sem e-mail)
            ADMIN_JOIN,
            0,
            self.announced_id,
            self.recipient_id,
            self.peer_public_key,
            self.salt_srv,
        )
        digest = hashes.Hash(hashes.SHA256())
        digest.update(v1_material)
        sig = self.private_key.sign(
            digest.finalize(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            Prehashed(hashes.SHA256()),
        )
        v1_frame = v1_material + len(sig).to_bytes(2, "big") + sig
        with self.assertRaisesRegex(ValueError, "versão válida|muito curto"):
            verify_admin_frame(
                v1_frame, self.cert_path, self.recipient_id, self.salt_srv
            )

    def test_valid_join_and_leave(self):
        join = verify_admin_frame(
            self.frame(ADMIN_JOIN, 0),
            self.cert_path,
            self.recipient_id,
            self.salt_srv,
        )
        leave = verify_admin_frame(
            self.frame(ADMIN_LEAVE, 1),
            self.cert_path,
            self.recipient_id,
            self.salt_srv,
        )
        self.assertEqual(join.announcement_type, ADMIN_JOIN)
        self.assertEqual(leave.announcement_type, ADMIN_LEAVE)

    def test_unsupported_announcement_type_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Tipo de anúncio"):
            self.frame(announcement_type=2)

    def test_each_recipient_gets_a_distinct_signed_frame(self):
        other_recipient = uuid.uuid4().bytes
        first = self.frame(ADMIN_JOIN, 0)
        second = create_admin_frame(
            self.private_key,
            ADMIN_JOIN,
            1,
            self.announced_id,
            other_recipient,
            self.peer_public_key,
            self.salt_srv,
        )
        self.assertNotEqual(first, second)
        verify_admin_frame(
            first,
            self.cert_path,
            self.recipient_id,
            self.salt_srv,
        )
        verify_admin_frame(
            second,
            self.cert_path,
            other_recipient,
            self.salt_srv,
        )

    def test_tampering_each_signed_field_is_rejected(self):
        frame = self.frame(ADMIN_JOIN, 1)
        old_frame = self.frame(ADMIN_JOIN, 0)
        offsets = (
            0,  # magic
            4,  # version
            5,  # type
            6,  # sequence
            ADMIN_HEADER_SIZE - 64,  # announced_id
            ADMIN_HEADER_SIZE - 48,  # recipient_id
            ADMIN_HEADER_SIZE - 32,  # public key
            ADMIN_HEADER_SIZE - 16,  # salt
            len(frame) - 1,  # signature
        )
        for offset in offsets:
            with self.subTest(offset=offset):
                tampered = bytearray(frame)
                tampered[offset] ^= 0x01
                with self.assertRaises((ValueError, InvalidSignature)):
                    verify_admin_frame(
                        bytes(tampered),
                        self.cert_path,
                        self.recipient_id,
                        self.salt_srv,
                    )

    def test_wrong_recipient_and_salt_are_rejected(self):
        frame = self.frame()
        with self.assertRaisesRegex(ValueError, "Destinatário"):
            verify_admin_frame(
                frame,
                self.cert_path,
                uuid.uuid4().bytes,
                self.salt_srv,
            )
        with self.assertRaisesRegex(ValueError, "Salt"):
            verify_admin_frame(
                frame,
                self.cert_path,
                self.recipient_id,
                b"T" * 16,
            )

    def test_legacy_unsigned_frame_is_rejected(self):
        with self.assertRaises(ValueError):
            verify_admin_frame(
                self.announced_id + self.peer_public_key,
                self.cert_path,
                self.recipient_id,
                self.salt_srv,
            )

    def test_replay_is_rejected_across_two_client_connections(self):
        client_private_key, _ = generate_key_pair()
        first_frame = self.frame(ADMIN_JOIN, 0)
        second_frame = self.frame(ADMIN_JOIN, 1)
        peer_id_str = str(uuid.UUID(bytes=self.announced_id))
        peers = {}

        async def receive_initial():
            await apply_admin_frame(
                first_frame,
                self.recipient_id,
                client_private_key,
                self.cert_path,
            )
            await apply_admin_frame(
                second_frame,
                self.recipient_id,
                client_private_key,
                self.cert_path,
            )

        with (
            patch("client.peers", peers),
            patch("client.history", {}),
        ):
            asyncio.run(receive_initial())
            peers.clear()
            with self.assertRaisesRegex(ValueError, "replay rejected"):
                asyncio.run(
                    apply_admin_frame(
                        first_frame,
                        self.recipient_id,
                        client_private_key,
                        self.cert_path,
                    )
                )

        self.assertNotIn(peer_id_str, peers)

    def test_admin_sequence_replay_is_rejected_across_announced_peers(self):
        client_private_key, _ = generate_key_pair()
        first_frame = self.frame(ADMIN_JOIN, 0)
        other_peer_id = uuid.uuid4().bytes
        second_frame = create_admin_frame(
            self.private_key,
            ADMIN_JOIN,
            0,
            other_peer_id,
            self.recipient_id,
            self.peer_public_key,
            b"T" * 16,
        )

        async def receive(frame):
            await apply_admin_frame(
                frame,
                self.recipient_id,
                client_private_key,
                self.cert_path,
            )

        with (
            patch("client.peers", {}),
            patch("client.history", {}),
        ):
            asyncio.run(receive(first_frame))
            with self.assertRaisesRegex(ValueError, "replay rejected"):
                asyncio.run(receive(second_frame))

    def test_forged_leave_does_not_remove_peer(self):
        client_private_key, _ = generate_key_pair()
        peer_id_str = str(uuid.UUID(bytes=self.announced_id))
        peers = {
            peer_id_str: {
                "public_key_b": generate_key_pair()[1],
                "key_send": b"A" * 16,
                "key_recv": b"B" * 16,
                "seq_send": 0,
                "seq_recv": -1,
                "IV_base_send": b"I" * 4,
                "IV_base_recv": None,
            }
        }
        forged = bytearray(self.frame(ADMIN_LEAVE, 0))
        forged[-1] ^= 0x01

        async def receive_forged():
            await apply_admin_frame(
                bytes(forged),
                self.recipient_id,
                client_private_key,
                self.cert_path,
            )

        with (
            patch("client.peers", peers),
            patch("client.history", {}),
        ):
            with self.assertRaises((ValueError, InvalidSignature)):
                asyncio.run(receive_forged())
            self.assertIn(peer_id_str, peers)
