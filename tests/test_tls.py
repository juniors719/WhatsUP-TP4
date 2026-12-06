"""Testes unitários e de integração da camada TLS 1.3 (protocol/tls.py)."""

from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from protocol.tls import client_context, format_tls_error, server_context


def generate_test_tls_pki(target_dir: Path, hostname: str = "localhost") -> tuple[Path, Path]:
    """Gera uma AC descartável e um certificado folha RFC 5280 para ``hostname`` apenas para testes."""
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WhatsUp Test CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_subject)
        .issuer_name(ca_subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    leaf_key_pem = leaf_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_dir = target_dir / "tls"
    cert_dir.mkdir(parents=True, exist_ok=True)
    (cert_dir / "fullchain.pem").write_bytes(leaf_pem + ca_pem)
    (cert_dir / "privkey.pem").write_bytes(leaf_key_pem)
    ca_path = target_dir / "ca.pem"
    ca_path.write_bytes(ca_pem)
    return cert_dir, ca_path


class TestTLSContexts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.cert_dir, cls.ca_path = generate_test_tls_pki(Path(cls.temp_dir.name), "localhost")

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def test_server_context_requires_tls_1_3_and_loads_chain(self):
        ctx = server_context(self.cert_dir)
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(ctx.protocol, ssl.PROTOCOL_TLS_SERVER)
        tls13_ciphers = [
            cipher["name"]
            for cipher in ctx.get_ciphers()
            if cipher["protocol"] == "TLSv1.3"
        ]
        self.assertEqual(tls13_ciphers, ["TLS_AES_128_GCM_SHA256"])

    def test_server_context_raises_clear_error_when_files_missing(self):
        with tempfile.TemporaryDirectory() as empty_dir:
            with self.assertRaisesRegex(FileNotFoundError, "fullchain.pem"):
                server_context(empty_dir)

    def test_client_context_enforces_tls_1_3_hostname_and_cert_verification(self):
        ctx = client_context()
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        tls13_ciphers = [
            cipher["name"]
            for cipher in ctx.get_ciphers()
            if cipher["protocol"] == "TLSv1.3"
        ]
        self.assertEqual(tls13_ciphers, ["TLS_AES_128_GCM_SHA256"])

    def test_tls_1_3_handshake_succeeds_and_rejects_invalid_peers(self):
        async def run_scenarios():
            srv_ctx = server_context(self.cert_dir)

            async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
                try:
                    data = await reader.read(64)
                    if data:
                        writer.write(data)
                        await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(echo, "127.0.0.1", 0, ssl=srv_ctx)
            port = srv.sockets[0].getsockname()[1]

            async with srv:
                # 1) Conexão válida com TLS 1.3 + hostname correto
                cli_ctx = client_context(cafile=self.ca_path)
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=cli_ctx, server_hostname="localhost"
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                self.assertEqual(ssl_obj.version(), "TLSv1.3")
                cipher_name = ssl_obj.cipher()[0]
                self.assertEqual(cipher_name, "TLS_AES_128_GCM_SHA256")
                writer.write(b"ping")
                await writer.drain()
                self.assertEqual(await reader.read(4), b"ping")
                writer.close()
                await writer.wait_closed()

                # 2) Hostname divergente deve falhar na verificação do certificado
                with self.assertRaises(ssl.SSLCertVerificationError):
                    await asyncio.open_connection(
                        "127.0.0.1",
                        port,
                        ssl=client_context(cafile=self.ca_path),
                        server_hostname="outro.dominio",
                    )

                # 3) Cliente limitado a TLS 1.2 deve ser rejeitado pelo servidor TLS 1.3
                tls12_ctx = ssl.create_default_context(cafile=str(self.ca_path))
                tls12_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                tls12_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
                    await asyncio.open_connection(
                        "127.0.0.1", port, ssl=tls12_ctx, server_hostname="localhost"
                    )

                # 4) Cliente TCP plano (sem TLS) não completa comunicação e tem conexão encerrada
                plain_reader, plain_writer = await asyncio.open_connection("127.0.0.1", port)
                plain_writer.write(b"HELLO PLAIN TCP\r\n")
                await plain_writer.drain()
                try:
                    response = await asyncio.wait_for(plain_reader.read(64), timeout=2.0)
                    self.assertNotEqual(response, b"HELLO PLAIN TCP\r\n")
                except ConnectionError:
                    pass
                plain_writer.close()
                await plain_writer.wait_closed()

        asyncio.run(run_scenarios())

    def test_format_tls_error_produces_friendly_messages(self):
        self.assertIn(
            "hostname",
            format_tls_error(ssl.SSLCertVerificationError("hostname mismatch"), "a.org", 8443),
        )
        self.assertIn(
            "inacessível",
            format_tls_error(ConnectionRefusedError(), "a.org", 8443),
        )
        self.assertIn(
            "DNS",
            format_tls_error(socket.gaierror("not found"), "a.org", 8443),
        )


if __name__ == "__main__":
    unittest.main()
