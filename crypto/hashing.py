"""
crypto/hashing.py

Utilitas hashing SHA-256 untuk menjaga integritas file.
Hash dihitung SEBELUM enkripsi (sisi sender) dan setelah dekripsi
(sisi receiver) untuk memastikan file tidak berubah sedikit pun.
"""

import hashlib


def sha256_bytes(data: bytes) -> bytes:
    """Menghitung SHA-256 dari data dalam bentuk bytes."""
    digest = hashlib.sha256()
    digest.update(data)
    return digest.digest()


def sha256_hexdigest(data: bytes) -> str:
    """Menghitung SHA-256 dan mengembalikan representasi hex (untuk log/tampilan)."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(file_path: str, chunk_size: int = 65536) -> bytes:
    """
    Menghitung SHA-256 dari sebuah file secara streaming (chunk-by-chunk),
    agar tidak perlu memuat seluruh file besar ke memori sekaligus.
    """
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            digest.update(chunk)
    return digest.digest()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """
    Membandingkan dua hash secara constant-time untuk mencegah timing attack
    (walaupun untuk hash SHA-256 biasa risikonya rendah, best practice tetap
    dipakai di sini karena berkaitan dengan verifikasi integritas keamanan).
    """
    import hmac
    return hmac.compare_digest(a, b)
