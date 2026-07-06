"""
network/server.py

TCP + TLS Server (sisi RECEIVER).

Protokol pengiriman data (setelah TLS handshake & mTLS berhasil):
Setiap "paket file" terdiri dari 6 field, masing-masing dikirim dengan
format length-prefixed (4 byte big-endian unsigned int = panjang field,
diikuti oleh isi field):

    [len][filename]
    [len][encrypted_aes_key]
    [len][nonce]
    [len][ciphertext]
    [len][signature]
    [len][file_hash]

Pendekatan length-prefixed framing ini dipakai (bukan pickle/json langsung
untuk data biner) supaya:
1. Aman dari kerentanan deserialisasi pickle.
2. TCP adalah stream protocol (tidak menjaga batas pesan) -> framing
   manual diperlukan agar penerima tahu persis kapan satu field berakhir.
"""

import socket
import ssl
import struct
import threading

from config import settings
from network.tls_context import build_server_tls_context
from utils.logger import get_logger

logger = get_logger("Server")

FIELD_ORDER = ["filename", "encrypted_aes_key", "nonce", "ciphertext", "signature", "file_hash"]


class ServerError(Exception):
    pass


def _recv_exact(conn: ssl.SSLSocket, n: int) -> bytes:
    """Membaca TEPAT n byte dari socket (karena TCP bisa mengirim data terpotong)."""
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(min(4096, n - len(buf)))
        if not chunk:
            raise ServerError("Koneksi terputus sebelum data lengkap diterima (Connection Lost)")
        buf.extend(chunk)
    return bytes(buf)


def _recv_field(conn: ssl.SSLSocket) -> bytes:
    """Membaca satu field length-prefixed: [4 byte panjang][data]."""
    length_bytes = _recv_exact(conn, 4)
    (length,) = struct.unpack(">I", length_bytes)
    return _recv_exact(conn, length)


def receive_package(conn: ssl.SSLSocket) -> dict:
    """Menerima seluruh paket file (6 field) dari koneksi TLS yang sudah terbuka."""
    package = {}
    for field_name in FIELD_ORDER:
        package[field_name] = _recv_field(conn)
    package["filename"] = package["filename"].decode("utf-8")
    return package


def get_peer_certificate_info(conn: ssl.SSLSocket) -> dict:
    """Mengambil informasi certificate milik peer (sender) yang sudah diverifikasi TLS."""
    cert = conn.getpeercert()
    return cert or {}


class SecureFileServer:
    """
    Server TLS dengan mutual authentication.
    Dipakai oleh GUI Receiver: start_server() dijalankan di background thread
    agar GUI tidak freeze saat menunggu koneksi (blocking accept()).
    """

    def __init__(self, host: str, port: int, on_package_received, on_log=None):
        self.host = host
        self.port = port
        self.on_package_received = on_package_received  # callback(package, peer_cert_info)
        self.on_log = on_log or (lambda msg, level="INFO": None)
        self._server_socket = None
        self._tls_context = None
        self._running = False
        self._thread = None

    def _log(self, msg, level="INFO"):
        getattr(logger, level.lower(), logger.info)(msg)
        self.on_log(msg, level)

    def start(self):
        """Memulai server di thread terpisah (non-blocking untuk GUI)."""
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            self._tls_context = build_server_tls_context()
        except FileNotFoundError as e:
            self._log(f"Gagal memuat sertifikat/key server: {e}", "ERROR")
            return
        except ssl.SSLError as e:
            self._log(f"Gagal membangun TLS context: {e}", "ERROR")
            return

        raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            raw_socket.bind((self.host, self.port))
            raw_socket.listen(5)
        except OSError as e:
            self._log(f"Gagal bind ke {self.host}:{self.port} - {e}", "ERROR")
            return

        self._server_socket = raw_socket
        self._log(f"Server berjalan di {self.host}:{self.port}, menunggu koneksi (mTLS)...", "INFO")

        while self._running:
            try:
                raw_socket.settimeout(1.0)
                try:
                    client_sock, addr = raw_socket.accept()
                except socket.timeout:
                    continue
            except OSError:
                break

            threading.Thread(
                target=self._handle_client, args=(client_sock, addr), daemon=True
            ).start()

        self._log("Server dihentikan.", "INFO")

    def _handle_client(self, client_sock, addr):
        self._log(f"Koneksi masuk dari {addr[0]}:{addr[1]}, memulai TLS handshake...", "INFO")
        tls_conn = None
        try:
            tls_conn = self._tls_context.wrap_socket(client_sock, server_side=True)
            self._log(f"TLS handshake berhasil dengan {addr[0]}:{addr[1]} (mTLS: certificate sender terverifikasi)", "SUCCESS")

            peer_cert = get_peer_certificate_info(tls_conn)
            self._log(f"Certificate sender terverifikasi oleh Root CA: {peer_cert.get('subject')}", "INFO")

            package = receive_package(tls_conn)
            self._log(f"File '{package['filename']}' diterima ({len(package['ciphertext'])} byte ciphertext)", "INFO")

            self.on_package_received(package, peer_cert)

            tls_conn.sendall(b"OK")

        except ssl.SSLCertVerificationError as e:
            self._log(f"TLS Certificate tidak valid, koneksi ditolak: {e}", "ERROR")
        except ssl.SSLError as e:
            self._log(f"TLS Handshake gagal: {e}", "ERROR")
        except ServerError as e:
            self._log(str(e), "ERROR")
        except Exception as e:
            self._log(f"Error tidak terduga saat menangani client: {e}", "ERROR")
        finally:
            try:
                if tls_conn:
                    tls_conn.close()
                else:
                    client_sock.close()
            except OSError:
                pass

    def stop(self):
        self._running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass
        self._log("Menghentikan server...", "INFO")
