import struct
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from protocol.constants import (
    ADMIN_EMAIL_LENGTH_SIZE,
    ADMIN_HEADER_FORMAT,
    ADMIN_HEADER_SIZE,
    ADMIN_MAX_EMAIL_BYTES,
    ADMIN_MAX_FRAME_SIZE,
    ADMIN_MIN_FRAME_SIZE,
    ADMIN_SIGNATURE_LENGTH_SIZE,
    CLIENT_ID_SIZE,
    SALT_SIZE,
    X25519_KEY_SIZE,
)

ADMIN_MAGIC = b"WUA1"  # Identifica um frame do protocolo de anúncios administrativos.
ADMIN_VERSION = 2  # Versão 2 (TP4): inclui email_len(4B) || email(UTF-8) no payload assinado.
ADMIN_JOIN = 1  # Anúncio de que um cliente entrou.
ADMIN_LEAVE = 3  # Anúncio de que um cliente saiu.
ADMIN_TYPES = frozenset((ADMIN_JOIN, ADMIN_LEAVE))  # Tipos aceitos.


@dataclass(frozen=True)
class AdminAnnouncement:
    """Campos de um anúncio administrativo já extraídos do frame."""

    announcement_type: int
    seq_admin: int
    announced_id: bytes
    recipient_id: bytes
    public_key: bytes
    salt_srv: bytes
    email: str = ""


def _validate_fields(
    announcement_type: int,
    seq_admin: int,
    announced_id: bytes,
    recipient_id: bytes,
    public_key: bytes,
    salt_srv: bytes,
    email: str = "",
) -> bytes:
    """Valida os campos comuns antes de serializar ou aceitar um anúncio."""
    if announcement_type not in ADMIN_TYPES:
        raise ValueError("Tipo de anúncio administrativo inválido")
    if seq_admin < 0:
        raise ValueError("seq_admin não pode ser negativo")
    if len(announced_id) != CLIENT_ID_SIZE:
        raise ValueError("announced_id deve ter 16 bytes")
    if len(recipient_id) != CLIENT_ID_SIZE:
        raise ValueError("recipient_id deve ter 16 bytes")
    if len(public_key) != X25519_KEY_SIZE:
        raise ValueError("public_key deve ter 32 bytes")
    if len(salt_srv) != SALT_SIZE:
        raise ValueError("salt_srv deve ter 16 bytes")
    if not isinstance(email, str):
        raise ValueError("email do anúncio administrativo deve ser string")
    email_bytes = email.encode("utf-8")
    if len(email_bytes) > ADMIN_MAX_EMAIL_BYTES:
        raise ValueError("email do anúncio administrativo excede o limite")
    # Saídas não precisam divulgar uma chave; os outros tipos sempre precisam.
    if announcement_type == ADMIN_LEAVE and public_key != b"\x00" * X25519_KEY_SIZE:
        raise ValueError("Anúncio de saída deve usar chave sentinela")
    if announcement_type == ADMIN_JOIN and public_key == b"\x00" * X25519_KEY_SIZE:
        raise ValueError("Anúncio de entrada exige chave pública")
    return email_bytes


def _signed_material(
    announcement_type: int,
    seq_admin: int,
    announced_id: bytes,
    recipient_id: bytes,
    public_key: bytes,
    salt_srv: bytes,
    email: str = "",
) -> bytes:
    """Serializa cabeçalho + email_len(4B) + email(UTF-8) cobertos pela assinatura RSA."""
    header = struct.pack(
        ADMIN_HEADER_FORMAT,
        ADMIN_MAGIC,
        ADMIN_VERSION,
        announcement_type,
        seq_admin,
        announced_id,
        recipient_id,
        public_key,
        salt_srv,
    )
    email_bytes = email.encode("utf-8")
    return header + len(email_bytes).to_bytes(ADMIN_EMAIL_LENGTH_SIZE, "big") + email_bytes


def create_admin_frame(
    server_private_key: rsa.RSAPrivateKey,
    announcement_type: int,
    seq_admin: int,
    announced_id: bytes,
    recipient_id: bytes,
    public_key: bytes,
    salt_srv: bytes,
    email: str = "",
) -> bytes:
    """Cria um frame administrativo v2 com cabeçalho, e-mail e assinatura RSA-PSS."""
    _validate_fields(
        announcement_type,
        seq_admin,
        announced_id,
        recipient_id,
        public_key,
        salt_srv,
        email,
    )
    material = _signed_material(
        announcement_type,
        seq_admin,
        announced_id,
        recipient_id,
        public_key,
        salt_srv,
        email,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(material)
    material_hash = digest.finalize()
    # A assinatura autentica todos os campos serializados, incluindo o e-mail do peer.
    signature = server_private_key.sign(
        material_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        Prehashed(hashes.SHA256()),
    )
    if len(signature) > 0xFFFF:
        raise ValueError("Assinatura administrativa excede o limite")
    return material + len(signature).to_bytes(ADMIN_SIGNATURE_LENGTH_SIZE, "big") + signature


def parse_admin_frame(frame: bytes) -> AdminAnnouncement:
    """Extrai e valida a estrutura do frame v2, sem verificar sua assinatura."""
    if len(frame) < ADMIN_MIN_FRAME_SIZE:
        raise ValueError("Frame administrativo muito curto")
    if len(frame) > ADMIN_MAX_FRAME_SIZE:
        raise ValueError("Frame administrativo excede o limite")

    fields = struct.unpack(
        ADMIN_HEADER_FORMAT,
        frame[:ADMIN_HEADER_SIZE],
    )
    (
        magic,
        version,
        announcement_type,
        seq_admin,
        announced_id,
        recipient_id,
        public_key,
        salt_srv,
    ) = fields
    if magic != ADMIN_MAGIC or version != ADMIN_VERSION:
        raise ValueError("Frame administrativo sem versão válida")

    email_len_start = ADMIN_HEADER_SIZE
    email_len_end = email_len_start + ADMIN_EMAIL_LENGTH_SIZE
    email_len = int.from_bytes(frame[email_len_start:email_len_end], "big")
    if email_len > ADMIN_MAX_EMAIL_BYTES:
        raise ValueError("Tamanho do e-mail no frame administrativo excede o limite")

    email_end = email_len_end + email_len
    if len(frame) < email_end + ADMIN_SIGNATURE_LENGTH_SIZE:
        raise ValueError("Frame administrativo truncado no campo de e-mail")

    try:
        email = frame[email_len_end:email_end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("E-mail UTF-8 inválido no frame administrativo") from exc

    _validate_fields(
        announcement_type,
        seq_admin,
        announced_id,
        recipient_id,
        public_key,
        salt_srv,
        email,
    )

    signature_length_start = email_end
    signature_length = int.from_bytes(
        frame[signature_length_start : signature_length_start + ADMIN_SIGNATURE_LENGTH_SIZE],
        "big",
    )
    signature_start = signature_length_start + ADMIN_SIGNATURE_LENGTH_SIZE
    if signature_length == 0 or len(frame) != signature_start + signature_length:
        raise ValueError("Tamanho da assinatura administrativa inválido")

    return AdminAnnouncement(
        announcement_type=announcement_type,
        seq_admin=seq_admin,
        announced_id=announced_id,
        recipient_id=recipient_id,
        public_key=public_key,
        salt_srv=salt_srv,
        email=email,
    )


def verify_admin_frame(
    frame: bytes,
    server_certificate: bytes | str | x509.Certificate,
    expected_recipient_id: bytes,
    expected_salt_srv: bytes | None,
) -> AdminAnnouncement:
    """Valida destinatário, salt, e-mail e assinatura usando a identidade TLS."""
    announcement = parse_admin_frame(frame)
    if announcement.recipient_id != expected_recipient_id:
        raise ValueError("Destinatário do anúncio administrativo não confere")
    if expected_salt_srv is not None and announcement.salt_srv != expected_salt_srv:
        raise ValueError("Salt do anúncio administrativo não confere")

    if isinstance(server_certificate, x509.Certificate):
        server_cert = server_certificate
    elif isinstance(server_certificate, bytes):
        try:
            server_cert = x509.load_der_x509_certificate(server_certificate)
        except ValueError:
            server_cert = x509.load_pem_x509_certificate(server_certificate)
    else:
        with open(server_certificate, "rb") as certificate_file:
            server_cert = x509.load_pem_x509_certificate(certificate_file.read())
    server_pub_key = server_cert.public_key()

    material = _signed_material(
        announcement.announcement_type,
        announcement.seq_admin,
        announcement.announced_id,
        announcement.recipient_id,
        announcement.public_key,
        announcement.salt_srv,
        announcement.email,
    )
    signature_start = len(material) + ADMIN_SIGNATURE_LENGTH_SIZE
    signature = frame[signature_start:]

    digest = hashes.Hash(hashes.SHA256())
    digest.update(material)
    material_hash = digest.finalize()

    try:
        server_pub_key.verify(
            signature,
            material_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            Prehashed(hashes.SHA256()),
        )
    except InvalidSignature as error:
        raise InvalidSignature(
            "Assinatura do anúncio administrativo inválida"
        ) from error
    return announcement
