"""
ca/generate_root_ca.py

Membuat Root Certificate Authority (Root CA):
1. Generate RSA private key untuk Root CA (4096-bit).
2. Membuat sertifikat SELF-SIGNED dengan BasicConstraints(ca=True),
   yang menandakan sertifikat ini boleh dipakai untuk menandatangani
   sertifikat pihak lain (Sender & Receiver).

Jalankan SEKALI saja di awal, dari root folder project:
    python -m ca.generate_root_ca
"""

import datetime
from datetime import timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from config import settings
from utils.logger import get_logger

logger = get_logger("RootCA")


def generate_root_ca():
    settings.ensure_directories()

    logger.info("Generating RSA private key untuk Root CA (4096-bit)...")
    private_key = rsa.generate_private_key(
        public_exponent=settings.RSA_PUBLIC_EXPONENT,
        key_size=settings.RSA_KEY_SIZE,
    )

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, settings.CERT_COUNTRY),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, settings.CERT_STATE),
        x509.NameAttribute(NameOID.LOCALITY_NAME, settings.CERT_LOCALITY),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, settings.CERT_ORG_ROOT_CA),
        x509.NameAttribute(NameOID.COMMON_NAME, "SecureFileTransfer Root CA"),
    ])

    logger.info("Membuat sertifikat self-signed Root CA...")
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)  # issuer == subject -> self-signed
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(timezone.utc))
        .not_valid_after(
            datetime.datetime.now(timezone.utc) + datetime.timedelta(days=settings.CERT_VALID_DAYS * 5)
        )
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,   # boleh menandatangani sertifikat lain
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    key_path = settings.ROOT_CA_DIR / "rootCA.key"
    cert_path = settings.ROOT_CA_DIR / "rootCA.crt"

    with open(key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(cert_path, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))

    logger.success(f"Root CA berhasil dibuat: {cert_path}")
    return key_path, cert_path


if __name__ == "__main__":
    generate_root_ca()
