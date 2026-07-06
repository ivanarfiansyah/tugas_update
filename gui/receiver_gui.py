"""
gui/receiver_gui.py

GUI Receiver menggunakan Tkinter.

Fitur:
- Generate Key Pair + CSR
- Sign certificate (memanggil Root CA lokal, untuk demo di satu laptop)
- Start/Stop TLS Server (mTLS)
- Menampilkan status koneksi & log real-time
- Otomatis: Verify Certificate -> Verify Signature -> Decrypt -> Save File
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading

from config import settings
from utils.logger import get_logger, GuiLogHandler
from utils.file_utils import write_file_bytes, human_readable_size, safe_filename
from utils.cert_utils import is_certificate_valid_period, load_certificate, get_certificate_info
from crypto import rsa_engine, hybrid_encryption
from network.server import SecureFileServer
from ca.generate_keypair_and_csr import generate_keypair_and_csr
from ca.sign_certificate import sign_certificate

logger = get_logger("ReceiverGUI")


class ReceiverApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Transfer - Receiver")
        self.root.geometry("720x640")
        self.root.resizable(False, False)

        self.server = None
        self.sender_public_key = None
        self.save_dir = str(settings.RECEIVED_DIR)

        settings.ensure_directories()
        self._build_ui()

        handler = GuiLogHandler(self._on_log_callback)
        logger.addHandler(handler)

    # ---------------- UI BUILD ----------------
    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        frame_identity = ttk.LabelFrame(self.root, text="1. Identitas & Sertifikat Receiver")
        frame_identity.pack(fill="x", **pad)

        ttk.Button(frame_identity, text="Generate Key Pair + CSR",
                   command=self.on_generate_keypair).grid(row=0, column=0, padx=5, pady=5)
        ttk.Button(frame_identity, text="Sign Certificate (via Root CA lokal)",
                   command=self.on_sign_certificate).grid(row=0, column=1, padx=5, pady=5)
        ttk.Button(frame_identity, text="Load Sender Public Key",
                   command=self.on_load_sender_public_key).grid(row=0, column=2, padx=5, pady=5)

        self.lbl_cert_status = ttk.Label(frame_identity, text="Status sertifikat: belum dicek", foreground="gray")
        self.lbl_cert_status.grid(row=1, column=0, columnspan=3, sticky="w", padx=5)

        frame_server = ttk.LabelFrame(self.root, text="2. TLS Server (mTLS)")
        frame_server.pack(fill="x", **pad)

        ttk.Label(frame_server, text="Host:").grid(row=0, column=0, padx=5, pady=5)
        self.entry_host = ttk.Entry(frame_server, width=15)
        self.entry_host.insert(0, settings.DEFAULT_HOST)
        self.entry_host.grid(row=0, column=1, padx=5)

        ttk.Label(frame_server, text="Port:").grid(row=0, column=2, padx=5)
        self.entry_port = ttk.Entry(frame_server, width=8)
        self.entry_port.insert(0, str(settings.DEFAULT_PORT))
        self.entry_port.grid(row=0, column=3, padx=5)

        self.btn_start_server = ttk.Button(frame_server, text="Start Server", command=self.on_start_server)
        self.btn_start_server.grid(row=0, column=4, padx=10)

        self.btn_stop_server = ttk.Button(frame_server, text="Stop Server", command=self.on_stop_server, state="disabled")
        self.btn_stop_server.grid(row=0, column=5, padx=5)

        self.lbl_server_status = ttk.Label(frame_server, text="Server: berhenti", foreground="red")
        self.lbl_server_status.grid(row=1, column=0, columnspan=6, sticky="w", padx=5, pady=5)

        frame_save = ttk.LabelFrame(self.root, text="3. Folder Penyimpanan File Diterima")
        frame_save.pack(fill="x", **pad)

        self.lbl_save_dir = ttk.Label(frame_save, text=self.save_dir)
        self.lbl_save_dir.pack(side="left", padx=5, pady=5)
        ttk.Button(frame_save, text="Pilih Folder", command=self.on_choose_save_dir).pack(side="right", padx=5, pady=5)

        frame_log = ttk.LabelFrame(self.root, text="Status Log")
        frame_log.pack(fill="both", expand=True, **pad)

        self.text_log = tk.Text(frame_log, height=18, state="disabled", bg="#111", fg="#0f0", font=("Consolas", 9))
        self.text_log.pack(fill="both", expand=True, padx=5, pady=5)

    # ---------------- LOG ----------------
    def _on_log_callback(self, message, level):
        self.root.after(0, self._append_log, message, level)

    def _append_log(self, message, level):
        colors = {"INFO": "#0ff", "SUCCESS": "#0f0", "ERROR": "#f55", "WARNING": "#ff0"}
        self.text_log.config(state="normal")
        self.text_log.insert("end", message + "\n")
        self.text_log.see("end")
        self.text_log.config(state="disabled")

    # ---------------- HANDLERS ----------------
    def on_generate_keypair(self):
        def task():
            try:
                generate_keypair_and_csr("receiver")
            except Exception as e:
                logger.error(f"Gagal generate key pair: {e}")
        threading.Thread(target=task, daemon=True).start()

    def on_sign_certificate(self):
        def task():
            try:
                sign_certificate("receiver")
                self._refresh_cert_status()
            except Exception as e:
                logger.error(f"Gagal sign certificate: {e}")
        threading.Thread(target=task, daemon=True).start()

    def _refresh_cert_status(self):
        cert_path = settings.RECEIVER_CERT_DIR / "receiver.crt"
        valid, msg = is_certificate_valid_period(str(cert_path))
        color = "green" if valid else "red"
        self.root.after(0, lambda: self.lbl_cert_status.config(text=f"Status sertifikat: {msg}", foreground=color))

    def on_load_sender_public_key(self):
        path = filedialog.askopenfilename(
            title="Pilih Public Key Sender",
            filetypes=[("PEM files", "*.pem")],
            initialdir=str(settings.SENDER_KEYS_DIR),
        )
        if not path:
            return
        try:
            self.sender_public_key = rsa_engine.load_public_key(path)
            logger.success(f"Public key sender berhasil dimuat dari {path}")
        except rsa_engine.RSAKeyError as e:
            logger.error(str(e))
            messagebox.showerror("Error", str(e))

    def on_choose_save_dir(self):
        path = filedialog.askdirectory(initialdir=self.save_dir)
        if path:
            self.save_dir = path
            self.lbl_save_dir.config(text=path)

    def on_start_server(self):
        if not self.sender_public_key:
            messagebox.showwarning("Peringatan", "Load Public Key Sender terlebih dahulu sebelum start server.")
            return

        host = self.entry_host.get().strip()
        try:
            port = int(self.entry_port.get().strip())
        except ValueError:
            messagebox.showerror("Error", "Port harus berupa angka.")
            return

        try:
            receiver_private_key = rsa_engine.load_private_key(
                settings.RECEIVER_KEYS_DIR / "private_key.pem"
            )
        except rsa_engine.RSAKeyError as e:
            messagebox.showerror("Error", f"Private key receiver tidak ditemukan.\n{e}")
            return

        self.server = SecureFileServer(
            host, port,
            on_package_received=lambda pkg, cert: self._process_received_package(pkg, cert, receiver_private_key),
            on_log=lambda msg, level="INFO": None,  # sudah ditangani via logger handler
        )
        self.server.start()
        self.lbl_server_status.config(text=f"Server: berjalan di {host}:{port}", foreground="green")
        self.btn_start_server.config(state="disabled")
        self.btn_stop_server.config(state="normal")

    def on_stop_server(self):
        if self.server:
            self.server.stop()
        self.lbl_server_status.config(text="Server: berhenti", foreground="red")
        self.btn_start_server.config(state="normal")
        self.btn_stop_server.config(state="disabled")

    def _process_received_package(self, package, peer_cert, receiver_private_key):
        try:
            logger.info("Memverifikasi signature & mendekripsi file...")
            file_bytes = hybrid_encryption.decrypt_file_hybrid(
                package, receiver_private_key, self.sender_public_key
            )
            filename = safe_filename(package["filename"])
            save_path = f"{self.save_dir}/{filename}"
            write_file_bytes(save_path, file_bytes)
            logger.success(
                f"File '{filename}' ({human_readable_size(len(file_bytes))}) berhasil didekripsi, "
                f"signature valid, dan disimpan di: {save_path}"
            )
        except hybrid_encryption.HybridEncryptionError as e:
            logger.error(f"GAGAL memproses file: {e}")
        except Exception as e:
            logger.error(f"Error tidak terduga saat memproses file: {e}")


def main():
    root = tk.Tk()
    app = ReceiverApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
