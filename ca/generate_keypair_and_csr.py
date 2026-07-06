"""
ca/generate_keypair_and_csr.py

Membuat untuk satu pihak (sender/receiver):
1. RSA Key Pair (private_key.pem + public_key.pem)
2. Certificate Signing Request (CSR) yang akan diajukan ke Root CA

Penggunaan (dari root folder project):
    python -m ca.generate_keypair_and_csr sender
    python -m ca.generate_keypair_and_csr receiver
"""

import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from config import settings
from utils.logger import get_logger

logger = get_logger("KeyGen")

PARTY_CONFIG = {
    "sender": {
        "keys_dir": settings.SENDER_KEYS_DIR,
        "cert_dir": settings.SENDER_CERT_DIR,
        "org": settings.CERT_ORG_SENDER,
        "common_name": "sender.securefiletransfer.local",
    },
    "receiver": {
        "keys_dir": settings.RECEIVER_KEYS_DIR,
        "cert_dir": settings.RECEIVER_CERT_DIR,
        "org": settings.CERT_ORG_RECEIVER,
        "common_name": "receiver.securefiletransfer.local",
    },
}


def generate_keypair_and_csr(party: str):
    if party not in PARTY_CONFIG:
        raise ValueError("party harus 'sender' atau 'receiver'")

    settings.ensure_directories()
    cfg = PARTY_CONFIG[party]

    logger.info(f"Generating RSA key pair untuk {party} (4096-bit)...")
    private_key = rsa.generate_private_key(
        public_exponent=settings.RSA_PUBLIC_EXPONENT,
        key_size=settings.RSA_KEY_SIZE,
    )
    public_key = private_key.public_key()

    private_key_path = cfg["keys_dir"] / "private_key.pem"
    with open(private_key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    public_key_path = cfg["keys_dir"] / "public_key.pem"
    with open(public_key_path, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    logger.success(f"Key pair {party} disimpan di {cfg['keys_dir']}")

    logger.info(f"Membuat CSR untuk {party}...")
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, settings.CERT_COUNTRY),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, settings.CERT_STATE),
                x509.NameAttribute(NameOID.LOCALITY_NAME, settings.CERT_LOCALITY),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, cfg["org"]),
                x509.NameAttribute(NameOID.COMMON_NAME, cfg["common_name"]),
            ])
        )
        .sign(private_key, hashes.SHA256())
    )

    csr_path = cfg["cert_dir"] / f"{party}.csr"
    with open(csr_path, "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    logger.success(f"CSR {party} berhasil dibuat: {csr_path}")
    return private_key_path, public_key_path, csr_path


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in PARTY_CONFIG:
        print("Penggunaan: python -m ca.generate_keypair_and_csr [sender|receiver]")
        sys.exit(1)
    generate_keypair_and_csr(sys.argv[1])
