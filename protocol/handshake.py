import secrets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature
from protocol.constants import SALT_SIZE

# RSA-PSS(SHA-256) algoritmo de criptografia assimétrica para assinatura

def load_server_private_key(key_path: str = "certs/tls/privkey.pem") -> rsa.RSAPrivateKey:
    with open(key_path, "rb") as f: # rb: read binary
        return serialization.load_pem_private_key( 
            f.read(),
            password=None
        )

def load_server_certificate(cert_path: str = "certs/tls/fullchain.pem") -> x509.Certificate:
    with open(cert_path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())

def get_server_pubkey_bytes(cert: x509.Certificate) -> bytes:
    pub_key = cert.public_key()
    return pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def create_server_handshake_response(
    server_priv_key: rsa.RSAPrivateKey,
    server_cert_bytes: bytes,
    pk_c_bytes: bytes,
    client_id_bytes: bytes,
    salt_srv: bytes | None = None,
) -> tuple[bytes, bytes]:
    """
    1 - Gera o salt_srv
    2 - monta (pk_S || pk_C || client_id || salt_srv),
    3 - assina com RSA-PSS(SHA-256) - criptografia assimétrica
    4 - empacota a resposta: [cert_len (4B)] + [cert_bytes] + [sig_len (4B)] + [signature] + [salt_srv (16B)]
    5 - Retorna (response_payload, salt_srv).
    """
    
    cert = x509.load_pem_x509_certificate(server_cert_bytes)
    pk_s_bytes = get_server_pubkey_bytes(cert)
    
    # Cria salt aleatório de 16 bytes para o handshake
    if salt_srv is None:
        salt_srv = secrets.token_bytes(SALT_SIZE)
    elif len(salt_srv) != SALT_SIZE:
        raise ValueError(f"salt_srv deve ter exatamente {SALT_SIZE} bytes")
    
    material = pk_s_bytes + pk_c_bytes + client_id_bytes + salt_srv
    
    # Assinatura RSA-PSS(SHA-256) do material
    digest = hashes.Hash(hashes.SHA256())
    digest.update(material)
    material_hash = digest.finalize()
    signature = server_priv_key.sign(
        material_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        Prehashed(hashes.SHA256())
    )
    
    cert_len = len(server_cert_bytes)
    sig_len = len(signature)
    
    response_payload = (
        cert_len.to_bytes(4, 'big') +
        server_cert_bytes +
        sig_len.to_bytes(4, 'big') +
        signature +
        salt_srv
    )
    
    return (response_payload, salt_srv)

def verify_server_handshake_response(
    response_payload: bytes,
    server_certificate: bytes | str | x509.Certificate,
    pk_c_bytes: bytes,
    client_id_bytes: bytes
) -> bytes:
    """Valida a identidade TLS da conexão e a assinatura da resposta de handshake.

    ``server_certificate`` deve ser o certificado peer recebido da conexão TLS
    já validada. Caminhos são aceitos para compatibilidade com ferramentas offline.
    """
    if len(response_payload) < 8:
        raise ValueError("Payload de handshake muito curto (menor que o cabeçalho mínimo)")

    # A resposta contém: tamanho do certificado, certificado,
    # tamanho da assinatura, assinatura e salt.
    cert_len = int.from_bytes(response_payload[:4], "big")
    cert_start = 4
    cert_end = cert_start + cert_len
    if len(response_payload) < cert_end + 4:
        raise ValueError("Payload truncado ao ler o certificado do servidor")

    received_cert_bytes = response_payload[cert_start:cert_end]

    sig_len_start = cert_end
    sig_len = int.from_bytes(response_payload[sig_len_start:sig_len_start + 4], "big")
    signature_start = sig_len_start + 4
    signature_end = signature_start + sig_len
    salt_end = signature_end + SALT_SIZE
    if len(response_payload) < salt_end:
        raise ValueError("Payload truncado ao ler a assinatura ou o salt do servidor")

    signature = response_payload[signature_start:signature_end]
    salt_srv = response_payload[signature_end:salt_end]

    received_cert = x509.load_pem_x509_certificate(received_cert_bytes)
    if isinstance(server_certificate, x509.Certificate):
        tls_cert = server_certificate
    elif isinstance(server_certificate, bytes):
        try:
            tls_cert = x509.load_der_x509_certificate(server_certificate)
        except ValueError:
            tls_cert = x509.load_pem_x509_certificate(server_certificate)
    else:
        with open(server_certificate, "rb") as f:
            tls_cert = x509.load_pem_x509_certificate(f.read())
    if received_cert.fingerprint(hashes.SHA256()) != tls_cert.fingerprint(hashes.SHA256()):
        raise ValueError("O certificado do handshake não corresponde ao certificado validado pelo TLS")

    # Reconstrói os dados exatos que o servidor assinou.
    server_cert = received_cert
    pk_s_bytes = get_server_pubkey_bytes(server_cert)
    server_pub_key = server_cert.public_key()
    material = pk_s_bytes + pk_c_bytes + client_id_bytes + salt_srv
    
    digest = hashes.Hash(hashes.SHA256())
    digest.update(material)
    material_hash = digest.finalize()

    # A chave pública verifica se a assinatura corresponde a esses dados.
    try:
        server_pub_key.verify(
            signature,
            material_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            Prehashed(hashes.SHA256())
        )
    except InvalidSignature as e:
        raise InvalidSignature("Assinatura do servidor inválida (RSA-PSS falhou)") from e

    return salt_srv
