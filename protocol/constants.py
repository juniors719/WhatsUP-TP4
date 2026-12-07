import struct

MAX_PLAINTEXT_SIZE = 4096 # limite de mensagem
MAX_FRAME_SIZE = 4200 # limite de frame 

CLIENT_ID_SIZE = 16         # UUID
X25519_KEY_SIZE = 32        # Chave pública/privada X25519
SALT_SIZE = 16              # Salt aleatório
NONCE_SIZE = 12             # iv_base 4B + seq_no 8B
SEQUENCE_SIZE = 8           # Contador de sequência
TAG_SIZE = 16               # Tag de autenticação do AES-GCM

RSA_KEY_SIZE_BITS = 3072
RSA_SIGNATURE_SIZE = RSA_KEY_SIZE_BITS // 8

# Tamanhos de Frames específicos
REGISTRATION_FRAME_SIZE = CLIENT_ID_SIZE + X25519_KEY_SIZE  # 48 bytes
MIN_E2E_FRAME_SIZE = NONCE_SIZE + CLIENT_ID_SIZE + CLIENT_ID_SIZE + SEQUENCE_SIZE + TAG_SIZE  # 68 bytes
ADMIN_HEADER_FORMAT = "!4sBBQ16s16s32s16s"
ADMIN_HEADER_SIZE = struct.calcsize(ADMIN_HEADER_FORMAT)
ADMIN_EMAIL_LENGTH_SIZE = 4
ADMIN_MAX_EMAIL_BYTES = 320
ADMIN_SIGNATURE_LENGTH_SIZE = 2
# Certificados Let's Encrypt RSA usam com frequência chaves de 2048 bits.
# O tamanho da assinatura real continua sendo lido do frame; este é só o piso.
MIN_RSA_SIGNATURE_SIZE = 2048 // 8
ADMIN_MIN_FRAME_SIZE = (
    ADMIN_HEADER_SIZE
    + ADMIN_EMAIL_LENGTH_SIZE
    + ADMIN_SIGNATURE_LENGTH_SIZE
    + MIN_RSA_SIGNATURE_SIZE
)
ADMIN_MAX_FRAME_SIZE = MAX_FRAME_SIZE

# Constantes do protocolo de autenticação OIDC (TP4)
MAX_AUTH_PAYLOAD = 8192             # Limite máximo do frame AUTH (8 KiB)
MSG_AUTH_MAGIC = b"WUM1"            # Envelope autenticado de mensagem E2E (token + frame E2E)
MSG_REFRESH_MAGIC = b"WUR1"         # Frame de renovação de sessão via refresh_token
MAX_AUTH_MESSAGE_PAYLOAD = 16384    # Limite do envelope de mensagem autenticada (16 KiB)
AUTH_NONCE_LENGTH = 43              # secrets.token_urlsafe(32) -> 43 chars ASCII
AUTH_STATUS_FAIL = 0x00
AUTH_STATUS_OK = 0x01
AUTH_TIMEOUT_SECONDS = 180          # Prazo no servidor em AWAIT_AUTH
CLIENT_AUTH_TIMEOUT_SECONDS = 30    # Prazo no cliente aguardando AUTH_OK/AUTH_FAIL
MAX_TOKEN_AGE_SECONDS = 3600        # Idade máxima aceita para o claim iat (1h)

AUTH_FAIL_INVALID_TOKEN = "invalid_token"
AUTH_FAIL_EXPIRED_TOKEN = "expired_token"
AUTH_FAIL_BAD_SIGNATURE = "bad_signature"
AUTH_FAIL_BAD_AUDIENCE = "bad_audience"
AUTH_FAIL_BAD_ISSUER = "bad_issuer"
AUTH_FAIL_NONCE_MISMATCH = "nonce_mismatch"
AUTH_FAIL_EMAIL_NOT_VERIFIED = "email_not_verified"
AUTH_FAIL_DOMAIN_NOT_ALLOWED = "domain_not_allowed"
AUTH_FAIL_USER_BLOCKED = "user_blocked"
AUTH_FAIL_SESSION_LIMIT = "session_limit"
AUTH_FAIL_JWKS_UNAVAILABLE = "jwks_unavailable"
AUTH_FAIL_MALFORMED = "malformed"

AUTH_FAIL_REASONS = frozenset(
    {
        AUTH_FAIL_INVALID_TOKEN,
        AUTH_FAIL_EXPIRED_TOKEN,
        AUTH_FAIL_BAD_SIGNATURE,
        AUTH_FAIL_BAD_AUDIENCE,
        AUTH_FAIL_BAD_ISSUER,
        AUTH_FAIL_NONCE_MISMATCH,
        AUTH_FAIL_EMAIL_NOT_VERIFIED,
        AUTH_FAIL_DOMAIN_NOT_ALLOWED,
        AUTH_FAIL_USER_BLOCKED,
        AUTH_FAIL_SESSION_LIMIT,
        AUTH_FAIL_JWKS_UNAVAILABLE,
        AUTH_FAIL_MALFORMED,
    }
)


