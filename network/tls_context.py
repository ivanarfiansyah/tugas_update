"""
network/tls_context.py

Membangun SSLContext untuk Mutual TLS (mTLS):
- SERVER (Receiver): memverifikasi certificate SENDER, dan menyajikan
  certificate-nya sendiri ke sender.
- CLIENT (Sender): memverifikasi certificate RECEIVER (seperti browser
  memverifikasi HTTPS), dan menyajikan certificate-nya sendiri ke receiver.

Kedua sisi menggunakan rootCA.crt yang SAMA sebagai "trust anchor" untuk
memverifikasi certificate lawan bicara -> inilah realisasi mTLS.

Jika salah satu certificate tidak valid / tidak ditandatangani oleh Root CA
yang sama / sudah kedaluwarsa, ssl module akan otomatis menolak handshake
dengan SSLError -> koneksi ditolak sebelum data apa pun dikirim.
"""

import ssl
from config import settings


def build_server_tls_context() -> ssl.SSLContext:
    """
    Membuat SSLContext untuk sisi RECEIVER (server).
    - certfile/keyfile: identitas receiver yang ditunjukkan ke sender.
    - cafile: rootCA.crt, dipakai untuk memverifikasi certificate SENDER.
    - verify_mode = CERT_REQUIRED -> mewajibkan client (sender) mengirim
      certificate yang valid (inilah mTLS, bukan TLS satu arah biasa).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    context.load_cert_chain(
        certfile=settings.RECEIVER_CERT_DIR / "receiver.crt",
        keyfile=settings.RECEIVER_KEYS_DIR / "private_key.pem",
    )

    context.load_verify_locations(cafile=settings.ROOT_CA_DIR / "rootCA.crt")

    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False  # verifikasi hostname manual dilakukan terpisah jika perlu

    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context


def build_client_tls_context() -> ssl.SSLContext:
    """
    Membuat SSLContext untuk sisi SENDER (client).
    - certfile/keyfile: identitas sender yang ditunjukkan ke receiver (mTLS).
    - cafile: rootCA.crt, dipakai untuk memverifikasi certificate RECEIVER.
    - check_hostname=True + server_hostname saat connect -> memverifikasi
      bahwa certificate receiver memang untuk host yang dituju (mencegah
      man-in-the-middle dengan certificate pihak lain yang sah tapi salah target).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    context.load_cert_chain(
        certfile=settings.SENDER_CERT_DIR / "sender.crt",
        keyfile=settings.SENDER_KEYS_DIR / "private_key.pem",
    )

    context.load_verify_locations(cafile=settings.ROOT_CA_DIR / "rootCA.crt")

    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True

    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context
