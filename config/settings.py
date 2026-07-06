"""
Konfigurasi terpusat untuk seluruh sistem Secure File Transfer.
Semua path, port, dan parameter kriptografi didefinisikan di sini
agar mudah diubah tanpa mengedit banyak file.
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# ==== NETWORK ====
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
SOCKET_TIMEOUT = 60
BUFFER_SIZE = 4096

# ==== FOLDER PATH ====
CERT_DIR = BASE_DIR / "certificates"
ROOT_CA_DIR = CERT_DIR / "rootCA"
SENDER_CERT_DIR = CERT_DIR / "sender"
RECEIVER_CERT_DIR = CERT_DIR / "receiver"

KEYS_DIR = BASE_DIR / "keys"
SENDER_KEYS_DIR = KEYS_DIR / "sender"
RECEIVER_KEYS_DIR = KEYS_DIR / "receiver"

ENCRYPTED_DIR = BASE_DIR / "encrypted"
RECEIVED_DIR = BASE_DIR / "received"

# ==== CRYPTOGRAPHY PARAMETERS ====
RSA_KEY_SIZE = 4096
RSA_PUBLIC_EXPONENT = 65537

AES_KEY_SIZE = 32       # 256-bit
AES_NONCE_SIZE = 12     # standar untuk GCM

HASH_ALGORITHM = "SHA256"

# ==== CERTIFICATE PARAMETERS ====
CERT_VALID_DAYS = 365
CERT_COUNTRY = "ID"
CERT_STATE = "Jakarta"
CERT_LOCALITY = "Jakarta"
CERT_ORG_ROOT_CA = "SecureFileTransfer Root CA"
CERT_ORG_SENDER = "SecureFileTransfer Sender"
CERT_ORG_RECEIVER = "SecureFileTransfer Receiver"

# ==== LOGGING ====
LOG_LEVEL = "INFO"
LOG_FILE = BASE_DIR / "app.log"


def ensure_directories():
    """Pastikan semua folder yang dibutuhkan sistem sudah tersedia."""
    dirs = [
        ROOT_CA_DIR, SENDER_CERT_DIR, RECEIVER_CERT_DIR,
        SENDER_KEYS_DIR, RECEIVER_KEYS_DIR,
        ENCRYPTED_DIR, RECEIVED_DIR,
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
