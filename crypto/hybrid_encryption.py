"""
crypto/hybrid_encryption.py

Modul inti Hybrid Encryption yang menggabungkan AES-256-GCM (untuk isi file)
dan RSA-OAEP (untuk membungkus AES key), ditambah Digital Signature (RSA-PSS)
dan Hash (SHA-256) untuk integritas.

============================================================
KENAPA HYBRID ENCRYPTION?
============================================================
RSA hanya bisa mengenkripsi data dengan ukuran terbatas (untuk RSA 4096-bit
dengan OAEP-SHA256, maksimal sekitar 446 byte) dan sangat lambat untuk data
besar karena operasi modular exponentiation pada bilangan ribuan bit.

Sebaliknya, AES adalah cipher simetris yang sangat cepat (bisa mengenkripsi
ratusan MB/detik) dan tidak punya batas ukuran data praktis.

Solusinya: gunakan AES untuk mengenkripsi FILE (data besar), lalu gunakan
RSA HANYA untuk mengenkripsi AES KEY (32 byte, sangat kecil). Ini disebut
skema Hybrid Encryption dan merupakan cara kerja standar di balik TLS,
PGP/GPG, dan S/MIME (email terenkripsi).

============================================================
PAKET DATA YANG DIHASILKAN (dikirim melalui jaringan)
============================================================
{
    "encrypted_aes_key": <RSA-OAEP(AES_key)>,
    "nonce":             <12 byte nonce AES-GCM>,
    "ciphertext":        <AES-GCM(file_asli)>,
    "signature":         <RSA-PSS(SHA256(file_asli))>,
    "file_hash":         <SHA256(file_asli), untuk verifikasi tambahan>,
    "filename":          <nama file asli>
}
"""

from crypto import aes_engine, rsa_engine, signature
from crypto.hashing import sha256_bytes, constant_time_compare


class HybridEncryptionError(Exception):
    pass


def encrypt_file_hybrid(file_bytes: bytes, receiver_public_key, sender_private_key) -> dict:
    """
    Proses lengkap di sisi SENDER:
    1. Generate AES-256 key acak (sekali pakai untuk sesi ini)
    2. Enkripsi file dengan AES-256-GCM
    3. Enkripsi AES key dengan RSA-OAEP menggunakan public key RECEIVER
    4. Hash file asli (SHA-256)
    5. Tanda tangani hash dengan private key SENDER (RSA-PSS)
    """
    # 1. Generate AES key baru untuk sesi transfer file ini
    aes_key = aes_engine.generate_aes_key()

    # 2. Enkripsi isi file dengan AES-256-GCM
    nonce, ciphertext = aes_engine.aes_encrypt(aes_key, file_bytes)

    # 3. Bungkus AES key dengan RSA-OAEP milik receiver
    #    -> hanya receiver (pemilik private key) yang bisa membuka AES key ini
    encrypted_aes_key = rsa_engine.rsa_encrypt(receiver_public_key, aes_key)

    # 4. Hash file ASLI (sebelum dienkripsi) untuk integritas
    file_hash = sha256_bytes(file_bytes)

    # 5. Digital signature atas hash, menggunakan private key sender
    file_signature = signature.sign_file_data(file_bytes, sender_private_key)

    return {
        "encrypted_aes_key": encrypted_aes_key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "signature": file_signature,
        "file_hash": file_hash,
    }


def decrypt_file_hybrid(package: dict, receiver_private_key, sender_public_key) -> bytes:
    """
    Proses lengkap di sisi RECEIVER:
    1. Dekripsi AES key menggunakan private key RECEIVER
    2. Dekripsi ciphertext (isi file) menggunakan AES key hasil langkah 1
    3. Hitung ulang hash file hasil dekripsi, bandingkan dengan file_hash yang dikirim
    4. Verifikasi digital signature menggunakan public key SENDER

    Jika salah satu dari langkah 3 atau 4 gagal, file dianggap TIDAK VALID
    dan HybridEncryptionError akan dilempar (proses dekripsi dibatalkan).
    """
    # 1. Buka AES key dengan private key receiver
    try:
        aes_key = rsa_engine.rsa_decrypt(receiver_private_key, package["encrypted_aes_key"])
    except rsa_engine.RSAKeyError as e:
        raise HybridEncryptionError(f"Gagal membuka AES key: {e}")

    # 2. Dekripsi isi file dengan AES key yang sudah dibuka
    try:
        file_bytes = aes_engine.aes_decrypt(
            aes_key, package["nonce"], package["ciphertext"]
        )
    except aes_engine.AESError as e:
        raise HybridEncryptionError(f"Gagal mendekripsi file (integritas ciphertext rusak): {e}")

    # 3. Verifikasi hash (integritas)
    recalculated_hash = sha256_bytes(file_bytes)
    if not constant_time_compare(recalculated_hash, package["file_hash"]):
        raise HybridEncryptionError(
            "HASH MISMATCH: file yang diterima tidak sama dengan file asli (kemungkinan rusak/dimodifikasi)"
        )

    # 4. Verifikasi digital signature (autentikasi & non-repudiation)
    is_valid_signature = signature.verify_file_signature(
        file_bytes, package["signature"], sender_public_key
    )
    if not is_valid_signature:
        raise HybridEncryptionError(
            "SIGNATURE INVALID: file tidak dapat diverifikasi berasal dari sender yang sah"
        )

    return file_bytes
