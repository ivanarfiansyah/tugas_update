"""
crypto/rsa_engine.py

Wrapper untuk operasi RSA:
- Load private/public key dari file PEM
- Enkripsi/dekripsi RSA-OAEP  -> dipakai untuk membungkus AES key (Tahap Hybrid)
- Sign/verify RSA-PSS         -> dipakai untuk digital signature (Tahap Signature)

Kenapa OAEP untuk enkripsi dan PSS untuk signature?
- OAEP (Optimal Asymmetric Encryption Padding) adalah skema padding modern
  untuk enkripsi RSA yang tahan terhadap chosen-ciphertext attack.
- PSS (Probabilistic Signature Scheme) adalah skema padding modern untuk
  signature RSA yang menambahkan random salt sehingga signature yang
  dihasilkan dari data yang sama akan selalu berbeda (mencegah replay
  pattern analysis), namun tetap dapat diverifikasi dengan benar.
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature


class RSAKeyError(Exception):
    """Dilempar ketika private/public key tidak valid atau tidak ditemukan."""
    pass


def load_private_key(path: str, password: bytes | None = None):
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=password)
    except FileNotFoundError:
        raise RSAKeyError(f"Private key tidak ditemukan di: {path}")
    except (ValueError, TypeError) as e:
        raise RSAKeyError(f"Gagal memuat private key (password salah / format rusak): {e}")


def load_public_key(path: str):
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_public_key(f.read())
    except FileNotFoundError:
        raise RSAKeyError(f"Public key tidak ditemukan di: {path}")
    except ValueError as e:
        raise RSAKeyError(f"Gagal memuat public key (format rusak): {e}")


def rsa_encrypt(public_key, plaintext: bytes) -> bytes:
    """
    Mengenkripsi data (biasanya AES key, 32 byte) menggunakan RSA-OAEP.
    Catatan: RSA TIDAK cocok untuk data besar -> hanya dipakai untuk
    membungkus AES key pada skema Hybrid Encryption.
    """
    return public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    """Mendekripsi AES key yang sebelumnya dibungkus dengan rsa_encrypt()."""
    try:
        return private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as e:
        raise RSAKeyError(f"Gagal mendekripsi AES key (private key salah / data korup): {e}")


def rsa_sign(private_key, data_hash: bytes) -> bytes:
    """
    Menandatangani hash file menggunakan RSA-PSS + SHA-256.
    Yang ditandatangani adalah HASH file, bukan seluruh isi file,
    agar signature tetap ringkas walau file besar.
    """
    return private_key.sign(
        data_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_verify(public_key, signature: bytes, data_hash: bytes) -> bool:
    """
    Memverifikasi signature terhadap hash file menggunakan public key sender.
    Mengembalikan True jika valid, False jika tidak valid (bukan exception),
    supaya mudah dipakai untuk validasi alur normal di caller.
    """
    try:
        public_key.verify(
            signature,
            data_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
