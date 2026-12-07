from __future__ import annotations

import ctypes
import ctypes.util
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

TLS13_CIPHERSUITES = "TLS_AES_128_GCM_SHA256"


def _load_ssl_cdll() -> ctypes.CDLL:
    """Localiza e carrega a biblioteca OpenSSL compartilhada (Windows e POSIX)."""
    candidates: list[str] = []
    found = ctypes.util.find_library("ssl")
    if found:
        candidates.append(found)

    # No Windows, ctypes.util.find_library("ssl") retorna None porque o Python
    # embute a libssl-*.dll no mesmo diretório do módulo nativo _ssl.pyd.
    ssl_ext = getattr(ssl, "_ssl", None)
    ssl_file = getattr(ssl_ext, "__file__", None)
    if ssl_file:
        dll_dir = Path(ssl_file).resolve().parent
        for dll_path in sorted(dll_dir.glob("libssl*.dll")):
            candidates.append(str(dll_path))

    candidates.extend(("libssl-3-x64.dll", "libssl-3.dll", "libssl-1_1-x64.dll"))

    for candidate in candidates:
        try:
            lib = ctypes.CDLL(candidate)
            if hasattr(lib, "SSL_CTX_set_ciphersuites"):
                return lib
        except OSError:
            continue

    raise RuntimeError(
        "Não foi possível localizar a biblioteca OpenSSL (SSL_CTX_set_ciphersuites) "
        "para configurar a cipher suite TLS 1.3."
    )


def set_tls13_ciphersuites(ctx: ssl.SSLContext) -> ssl.SSLContext:
    """Restringe as cipher suites TLS 1.3 negociáveis no SSLContext."""
    if hasattr(ctx, "set_ciphersuites"):
        ctx.set_ciphersuites(TLS13_CIPHERSUITES)
        return ctx

    class PySSLContext(ctypes.Structure):
        _fields_ = [
            ("ob_refcnt", ctypes.c_ssize_t),
            ("ob_type", ctypes.c_void_p),
            ("ssl_ctx", ctypes.c_void_p),
        ]

    ssl_library = _load_ssl_cdll()
    set_ciphersuites = ssl_library.SSL_CTX_set_ciphersuites
    set_ciphersuites.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    set_ciphersuites.restype = ctypes.c_int
    python_context = ctypes.cast(id(ctx), ctypes.POINTER(PySSLContext)).contents
    result = set_ciphersuites(
        python_context.ssl_ctx,
        TLS13_CIPHERSUITES.encode("ascii"),
    )
    if result != 1:
        raise ssl.SSLError(f"Falha ao configurar cipher suite TLS 1.3 ({TLS13_CIPHERSUITES})")
    return ctx


def server_context(cert_dir: str | Path = "certs/tls") -> ssl.SSLContext:
    base_dir = Path(cert_dir)
    fullchain_path = base_dir / "fullchain.pem"
    privkey_path = base_dir / "privkey.pem"

    if not fullchain_path.is_file() or not privkey_path.is_file():
        raise FileNotFoundError(
            f"Certificado TLS não encontrado em '{base_dir}'. "
            "Coloque 'fullchain.pem' e 'privkey.pem' (emitidos pelo Let's Encrypt) "
            "nesse diretório ou ajuste CERT_DIR no arquivo .env."
        )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx = set_tls13_ciphersuites(ctx)
    ctx.load_cert_chain(certfile=str(fullchain_path), keyfile=str(privkey_path)) 
    return ctx


def load_server_identity(cert_dir: str | Path = "certs/tls") -> tuple[rsa.RSAPrivateKey, bytes]:
    base_dir = Path(cert_dir)
    fullchain_path = base_dir / "fullchain.pem"
    privkey_path = base_dir / "privkey.pem"
    if not fullchain_path.is_file() or not privkey_path.is_file():
        raise FileNotFoundError(
            f"Certificado TLS não encontrado em '{base_dir}'. "
            "São necessários fullchain.pem e privkey.pem do Let's Encrypt."
        )
        
    cert_bytes = fullchain_path.read_bytes()
    certificate = x509.load_pem_x509_certificate(cert_bytes)
    private_key = serialization.load_pem_private_key(privkey_path.read_bytes(), password=None)
    public_key = certificate.public_key()
    if not isinstance(private_key, rsa.RSAPrivateKey) or not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError(
            "O certificado Let's Encrypt precisa usar uma chave RSA para assinar "
            "o handshake interno e os anúncios administrativos."
        )
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        raise ValueError("privkey.pem não corresponde ao certificado leaf de fullchain.pem")
    return private_key, certificate.public_bytes(serialization.Encoding.PEM)


def client_context(cafile: str | Path | None = None) -> ssl.SSLContext:
    """cria as regras que o cliente usará:
    1. Confia em autoridades certificadoras do sistema
    2. Exige certificado válido (CERT_REQUIRED).
    3. Confere se o nome do servidor corresponde ao certificado (check_hostname).
    4. Define TLS 1.3 como versão mínima."""
    
    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=str(cafile) if cafile is not None else None,
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx = set_tls13_ciphersuites(ctx)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx

def format_tls_error(exc: BaseException, domain: str, port: int) -> str:
    """Converte erros comuns de TLS/rede em mensagens amigáveis em PT-BR."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        detail = getattr(exc, "verify_message", None) or str(exc)
        return (
            f"Certificado ou hostname TLS inválido para '{domain}' — "
            "confira WHTS_DOMAIN e se o certificado Let's Encrypt é válido "
            f"({detail})."
        )
    if isinstance(exc, ssl.SSLError):
        return (
            f"Falha no handshake TLS 1.3 com {domain}:{port} — "
            f"verifique se o servidor está usando TLS 1.3 ({exc})."
        )
    if isinstance(exc, ConnectionRefusedError):
        return (
            f"Servidor inacessível em {domain}:{port} (conexão recusada) — "
            "verifique se server.py está em execução e se a porta está aberta."
        )
    if isinstance(exc, socket.gaierror):
        return (
            f"Falha na resolução DNS para '{domain}' — "
            "confira WHTS_DOMAIN e sua conexão de rede."
        )
    if isinstance(exc, TimeoutError):
        return f"Tempo esgotado ao conectar em {domain}:{port}."
    return f"Erro de conexão com {domain}:{port}: {exc}"
