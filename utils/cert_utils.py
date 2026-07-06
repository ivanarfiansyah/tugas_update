"""
utils/cert_utils.py

Utilitas untuk membaca informasi sertifikat X.509 (untuk ditampilkan di GUI/log)
dan memeriksa masa berlaku sertifikat secara manual (di luar pengecekan TLS).
"""

import datetime
from cryptography import x509


def load_certificate(path: str) -> x509.Certificate:
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def get_certificate_info(cert: x509.Certificate) -> dict:
    """Mengambil informasi ringkas dari sertifikat untuk ditampilkan ke pengguna."""
    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = cert.not_valid_after_utc
    not_before = cert.not_valid_before_utc

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": cert.serial_number,
        "not_before": not_before.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "is_expired": now > not_after,
        "is_not_yet_valid": now < not_before,
    }


def is_certificate_valid_period(cert_path: str) -> tuple[bool, str]:
    """
    Memeriksa apakah sertifikat masih berada dalam masa berlaku (tanggal).
    Ini adalah pengecekan TAMBAHAN di luar validasi chain-of-trust yang
    sudah dilakukan otomatis oleh modul ssl saat TLS handshake.
    """
    try:
        cert = load_certificate(cert_path)
        info = get_certificate_info(cert)
        if info["is_expired"]:
            return False, f"Sertifikat sudah EXPIRED sejak {info['not_after']}"
        if info["is_not_yet_valid"]:
            return False, f"Sertifikat belum berlaku (mulai berlaku {info['not_before']})"
        return True, "Sertifikat valid (masa berlaku aktif)"
    except FileNotFoundError:
        return False, f"File sertifikat tidak ditemukan: {cert_path}"
    except Exception as e:
        return False, f"Gagal membaca sertifikat: {e}"
