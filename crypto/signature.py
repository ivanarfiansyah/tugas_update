"""
crypto/signature.py

Modul Digital Signature tingkat tinggi (wrapper di atas rsa_engine.py).

Alur:
- Sender  : hash file -> sign hash dengan private key sender -> signature
- Receiver: hash file yang diterima (setelah dekripsi) -> verify signature
            menggunakan public key sender

Signature membuktikan 3 hal sekaligus:
1. Autentikasi asal   -> hanya pemilik private key sender yang bisa membuat signature ini
2. Integritas         -> jika file diubah sedikit pun, hash berubah, signature invalid
3. Non-repudiation    -> sender tidak bisa menyangkal telah mengirim file ini
"""

from crypto import rsa_engine
from crypto.hashing import sha256_bytes


def sign_file_data(file_bytes: bytes, sender_private_key) -> bytes:
    """Menghasilkan digital signature dari isi file (bytes asli, sebelum enkripsi)."""
    file_hash = sha256_bytes(file_bytes)
    signature = rsa_engine.rsa_sign(sender_private_key, file_hash)
    return signature


def verify_file_signature(file_bytes: bytes, signature: bytes, sender_public_key) -> bool:
    """
    Memverifikasi signature terhadap file yang sudah didekripsi.
    Return True jika signature valid dan file tidak diubah.
    """
    file_hash = sha256_bytes(file_bytes)
    return rsa_engine.rsa_verify(sender_public_key, signature, file_hash)
