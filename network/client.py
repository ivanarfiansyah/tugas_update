"""
network/client.py

TCP + TLS Client (sisi SENDER).
Menggunakan protokol length-prefixed framing yang sama dengan server.py.
"""

import socket
import ssl

from utils.file_utils import pack_field
from utils.logger import get_logger
from network.server import FIELD_ORDER  # reuse urutan field yang sama

logger = get_logger("Client")


class ClientError(Exception):
    pass


def _build_packet_bytes(package: dict) -> bytes:
    """Menggabungkan seluruh field paket menjadi satu stream byte length-prefixed."""
    payload = b""
    for field_name in FIELD_ORDER:
        value = package[field_name]
        if field_name == "filename" and isinstance(value, str):
            value = value.encode("utf-8")
        payload += pack_field(value)
    return payload


def send_file_package(host: str, port: int, package: dict, on_log=None, progress_callback=None) -> bool:
    """
    Membuka koneksi TCP+TLS (mTLS) ke receiver dan mengirim paket file.

    Alur:
    1. Buat socket TCP biasa.
    2. Bungkus dengan SSLContext client (mTLS) -> handshake terjadi di sini.
       Jika certificate receiver tidak valid / bukan ditandatangani Root CA
       yang sama, ssl.SSLError akan muncul dan koneksi otomatis gagal.
    3. Kirim seluruh field paket secara berurutan.
    4. Tunggu balasan "OK" dari receiver sebagai konfirmasi.
    """
    from network.tls_context import build_client_tls_context

    log = on_log or (lambda msg, level="INFO": None)

    try:
        tls_context = build_client_tls_context()
    except FileNotFoundError as e:
        log(f"Gagal memuat sertifikat/key sender: {e}", "ERROR")
        raise ClientError(str(e))
    except ssl.SSLError as e:
        log(f"Gagal membangun TLS context: {e}", "ERROR")
        raise ClientError(str(e))

    raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_socket.settimeout(15)

    try:
        log(f"Menghubungkan ke {host}:{port}...", "INFO")
        raw_socket.connect((host, port))

        log("Memulai TLS handshake (mutual authentication)...", "INFO")
        tls_conn = tls_context.wrap_socket(raw_socket, server_hostname=host)

        peer_cert = tls_conn.getpeercert()
        log(f"TLS handshake berhasil. Certificate receiver terverifikasi: {peer_cert.get('subject')}", "SUCCESS")

        tls_conn.settimeout(60)

        packet_bytes = _build_packet_bytes(package)
        total = len(packet_bytes)
        sent = 0
        chunk_size = 8192

        log(f"Mengirim file ({total} byte)...", "INFO")
        while sent < total:
            end = min(sent + chunk_size, total)
            tls_conn.sendall(packet_bytes[sent:end])
            sent = end
            if progress_callback:
                progress_callback(sent, total)

        response = tls_conn.recv(16)
        if response != b"OK":
            raise ClientError(f"Receiver tidak mengonfirmasi penerimaan file (response: {response})")

        log("File berhasil dikirim dan dikonfirmasi oleh receiver.", "SUCCESS")
        tls_conn.close()
        return True

    except socket.timeout:
        log("Koneksi timeout (Connection Lost / receiver tidak merespons).", "ERROR")
        raise ClientError("Connection timeout")
    except ConnectionRefusedError:
        log(f"Koneksi ditolak. Pastikan receiver sudah menjalankan server di {host}:{port}.", "ERROR")
        raise ClientError("Connection refused")
    except ssl.SSLCertVerificationError as e:
        log(f"Verifikasi certificate receiver GAGAL, koneksi dibatalkan: {e}", "ERROR")
        raise ClientError(f"Certificate verification failed: {e}")
    except ssl.SSLError as e:
        log(f"TLS Handshake gagal: {e}", "ERROR")
        raise ClientError(f"TLS handshake failed: {e}")
    finally:
        try:
            raw_socket.close()
        except OSError:
            pass
