"""
ca/sign_certificate.py

Root CA membaca CSR dari Sender/Receiver, memverifikasi,
lalu menandatanganinya menjadi sertifikat resmi (.crt).

Penggunaan (dari root folder project):
    python -m ca.sign_certificate sender
    python -m ca.sign_certificate receiver
"""

import sys
import datetime
import ipaddress
from datetime import timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from config import settings
from utils.logger import get_logger

logger = get_logger("CA-Sign")

PARTY_CONFIG = {
    "sender": settings.SENDER_CERT_DIR,
    "receiver": settings.RECEIVER_CERT_DIR,
}


def load_root_ca():
    ca_key_path = settings.ROOT_CA_DIR / "rootCA.key"
    ca_cert_path = settings.ROOT_CA_DIR / "rootCA.crt"

    if not ca_key_path.exists() or not ca_cert_path.exists():
        raise FileNotFoundError(
            "Root CA belum dibuat. Jalankan dulu: python -m ca.generate_root_ca"
        )

    with open(ca_key_path, "rb") as f:
        ca_private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(ca_cert_path, "rb") as f:
        ca_certificate = x509.load_pem_x509_certificate(f.read())

    return ca_private_key, ca_certificate


def sign_certificate(party: str):
    if party not in PARTY_CONFIG:
        raise ValueError("party harus 'sender' atau 'receiver'")

    cert_dir = PARTY_CONFIG[party]
    csr_path = cert_dir / f"{party}.csr"

    if not csr_path.exists():
        raise FileNotFoundError(
            f"CSR {party} tidak ditemukan. "
            f"Jalankan dulu: python -m ca.generate_keypair_and_csr {party}"
        )

    logger.info("Memuat Root CA...")
    ca_private_key, ca_certificate = load_root_ca()

    logger.info(f"Membaca CSR {party} dari {csr_path}...")
    with open(csr_path, "rb") as f:
        csr = x509.load_pem_x509_csr(f.read())

    # Verifikasi bahwa CSR benar ditandatangani oleh private key pemiliknya
    if not csr.is_signature_valid:
        raise ValueError(f"CSR {party} tidak valid (signature check gagal)")

    logger.info(f"Root CA menandatangani sertifikat untuk {party}...")
    certificate = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_certificate.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(timezone.utc))
        .not_valid_after(
            datetime.datetime.now(timezone.utc) + datetime.timedelta(days=settings.CERT_VALID_DAYS)
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=True,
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
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .sign(ca_private_key, hashes.SHA256())
    )

    cert_path = cert_dir / f"{party}.crt"
    with open(cert_path, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))

    logger.success(f"Sertifikat {party} berhasil ditandatangani: {cert_path}")
    return cert_path


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in PARTY_CONFIG:
        print("Penggunaan: python -m ca.sign_certificate [sender|receiver]")
        sys.exit(1)
    sign_certificate(sys.argv[1])
