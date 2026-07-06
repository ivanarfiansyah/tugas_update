"""
crypto/aes_engine.py

Wrapper untuk AES-256-GCM.

Kenapa GCM (Galois/Counter Mode), bukan CBC?
- GCM adalah mode operasi AEAD (Authenticated Encryption with Associated Data):
  selain memberikan KERAHASIAAN (encryption), GCM juga otomatis menghasilkan
  authentication tag yang memberikan INTEGRITAS & AUTENTIKASI pada level
  ciphertext (mendeteksi jika ciphertext diubah walau 1 bit).
- CBC tidak punya built-in integrity check -> rentan terhadap padding oracle
  attack jika tidak dikombinasikan dengan HMAC terpisah (Encrypt-then-MAC).
- GCM lebih modern dan menjadi standar de-facto pada TLS 1.3 dan banyak
  protokol keamanan modern lainnya.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config import settings


class AESError(Exception):
    """Dilempar ketika proses enkripsi/dekripsi AES gagal."""
    pass


def generate_aes_key() -> bytes:
    """Generate AES-256 key (32 byte) secara acak dan aman secara kriptografis."""
    return AESGCM.generate_key(bit_length=256)


def generate_nonce() -> bytes:
    """
    Generate nonce (IV) 12 byte untuk AES-GCM.
    PENTING: nonce harus UNIK setiap kali enkripsi dengan key yang sama.
    Di sistem ini, setiap sesi transfer file menggunakan AES key BARU,
    sehingga nonce baru untuk setiap file juga aman.
    """
    return os.urandom(settings.AES_NONCE_SIZE)


def aes_encrypt(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> tuple[bytes, bytes]:
    """
    Mengenkripsi data menggunakan AES-256-GCM.

    Mengembalikan tuple (nonce, ciphertext_with_tag).
    Authentication tag (16 byte) otomatis digabung di akhir ciphertext
    oleh library `cryptography` -> saat dekripsi, tag ini otomatis
    diverifikasi dan akan melempar exception jika data telah diubah.
    """
    try:
        aesgcm = AESGCM(key)
        nonce = generate_nonce()
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
        return nonce, ciphertext
    except Exception as e:
        raise AESError(f"Gagal melakukan enkripsi AES: {e}")


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes | None = None) -> bytes:
    """
    Mendekripsi data menggunakan AES-256-GCM.
    Jika ciphertext telah dimodifikasi (integritas rusak) atau key salah,
    akan melempar AESError -- ini adalah proteksi bawaan GCM.
    """
    try:
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, associated_data)
    except Exception as e:
        raise AESError(
            "Gagal mendekripsi file: kemungkinan AES key salah atau "
            f"data telah dimodifikasi (integrity check gagal). Detail: {e}"
        )
