"""
gui/sender_gui.py

GUI Sender menggunakan Tkinter.

Fitur:
- Generate Key Pair + CSR
- Sign certificate (memanggil Root CA lokal, untuk demo di satu laptop)
- Browse File
- Load Public Key Receiver
- Encrypt + Sign File (hybrid encryption)
- Connect & Send File (TCP+mTLS)
- Progress Bar + Status Log
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading

from config import settings
from utils.logger import get_logger, GuiLogHandler
from utils.file_utils import read_file_bytes, human_readable_size
from utils.cert_utils import is_certificate_valid_period
from crypto import rsa_engine, hybrid_encryption
from network.client import send_file_package, ClientError
from ca.generate_keypair_and_csr import generate_keypair_and_csr
from ca.sign_certificate import sign_certificate

logger = get_logger("SenderGUI")


class SenderApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Transfer - Sender")
        self.root.geometry("720x680")
        self.root.resizable(False, False)

        self.receiver_public_key = None
        self.selected_file_path = None
        self.encrypted_package = None

        settings.ensure_directories()
        self._build_ui()

        handler = GuiLogHandler(self._on_log_callback)
        logger.addHandler(handler)

    # ---------------- UI BUILD ----------------
    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        frame_identity = ttk.LabelFrame(self.root, text="1. Identitas & Sertifikat Sender")
        frame_identity.pack(fill="x", **pad)

        ttk.Button(frame_identity, text="Generate Key Pair + CSR",
                   command=self.on_generate_keypair).grid(row=0, column=0, padx=5, pady=5)
        ttk.Button(frame_identity, text="Sign Certificate (via Root CA lokal)",
                   command=self.on_sign_certificate).grid(row=0, column=1, padx=5, pady=5)
        ttk.Button(frame_identity, text="Load Receiver Public Key",
                   command=self.on_load_receiver_public_key).grid(row=0, column=2, padx=5, pady=5)

        self.lbl_cert_status = ttk.Label(frame_identity, text="Status sertifikat: belum dicek", foreground="gray")
        self.lbl_cert_status.grid(row=1, column=0, columnspan=3, sticky="w", padx=5)

        frame_file = ttk.LabelFrame(self.root, text="2. Pilih & Enkripsi File")
        frame_file.pack(fill="x", **pad)

        ttk.Button(frame_file, text="Browse File", command=self.on_browse_file).grid(row=0, column=0, padx=5, pady=5)
        self.lbl_file = ttk.Label(frame_file, text="Belum ada file dipilih")
        self.lbl_file.grid(row=0, column=1, columnspan=3, sticky="w", padx=5)

        ttk.Button(frame_file, text="Encrypt + Sign File", command=self.on_encrypt_file).grid(row=1, column=0, padx=5, pady=5)
        self.lbl_encrypt_status = ttk.Label(frame_file, text="Status: belum dienkripsi", foreground="gray")
        self.lbl_encrypt_status.grid(row=1, column=1, columnspan=3, sticky="w", padx=5)

        frame_conn = ttk.LabelFrame(self.root, text="3. Koneksi & Kirim File (TCP + mTLS)")
        frame_conn.pack(fill="x", **pad)

        ttk.Label(frame_conn, text="Host:").grid(row=0, column=0, padx=5, pady=5)
        self.entry_host = ttk.Entry(frame_conn, width=15)
        self.entry_host.insert(0, settings.DEFAULT_HOST)
        self.entry_host.grid(row=0, column=1, padx=5)

        ttk.Label(frame_conn, text="Port:").grid(row=0, column=2, padx=5)
        self.entry_port = ttk.Entry(frame_conn, width=8)
        self.entry_port.insert(0, str(settings.DEFAULT_PORT))
        self.entry_port.grid(row=0, column=3, padx=5)

        self.btn_send = ttk.Button(frame_conn, text="Send File", command=self.on_send_file)
        self.btn_send.grid(row=0, column=4, padx=10)

        self.progress = ttk.Progressbar(frame_conn, orient="horizontal", length=650, mode="determinate")
        self.progress.grid(row=1, column=0, columnspan=5, padx=5, pady=10)

        frame_log = ttk.LabelFrame(self.root, text="Status Log")
        frame_log.pack(fill="both", expand=True, **pad)

        self.text_log = tk.Text(frame_log, height=18, state="disabled", bg="#111", fg="#0f0", font=("Consolas", 9))
        self.text_log.pack(fill="both", expand=True, padx=5, pady=5)

    # ---------------- LOG ----------------
    def _on_log_callback(self, message, level):
        self.root.after(0, self._append_log, message, level)

    def _append_log(self, message, level):
        self.text_log.config(state="normal")
        self.text_log.insert("end", message + "\n")
        self.text_log.see("end")
        self.text_log.config(state="disabled")

    # ---------------- HANDLERS ----------------
    def on_generate_keypair(self):
        def task():
            try:
                generate_keypair_and_csr("sender")
            except Exception as e:
                logger.error(f"Gagal generate key pair: {e}")
        threading.Thread(target=task, daemon=True).start()

    def on_sign_certificate(self):
        def task():
            try:
                sign_certificate("sender")
                self._refresh_cert_status()
            except Exception as e:
                logger.error(f"Gagal sign certificate: {e}")
        threading.Thread(target=task, daemon=True).start()

    def _refresh_cert_status(self):
        cert_path = settings.SENDER_CERT_DIR / "sender.crt"
        valid, msg = is_certificate_valid_period(str(cert_path))
        color = "green" if valid else "red"
        self.root.after(0, lambda: self.lbl_cert_status.config(text=f"Status sertifikat: {msg}", foreground=color))

    def on_load_receiver_public_key(self):
        path = filedialog.askopenfilename(
            title="Pilih Public Key Receiver",
            filetypes=[("PEM files", "*.pem")],
            initialdir=str(settings.RECEIVER_KEYS_DIR),
        )
        if not path:
            return
        try:
            self.receiver_public_key = rsa_engine.load_public_key(path)
            logger.success(f"Public key receiver berhasil dimuat dari {path}")
        except rsa_engine.RSAKeyError as e:
            logger.error(str(e))
            messagebox.showerror("Error", str(e))

    def on_browse_file(self):
        path = filedialog.askopenfilename(title="Pilih File untuk Dikirim")
        if path:
            self.selected_file_path = path
            self.lbl_file.config(text=path)
            self.encrypted_package = None
            self.lbl_encrypt_status.config(text="Status: belum dienkripsi", foreground="gray")

    def on_encrypt_file(self):
        if not self.selected_file_path:
            messagebox.showwarning("Peringatan", "Pilih file terlebih dahulu (Browse File).")
            return
        if not self.receiver_public_key:
            messagebox.showwarning("Peringatan", "Load Public Key Receiver terlebih dahulu.")
            return

        def task():
            try:
                sender_private_key = rsa_engine.load_private_key(
                    settings.SENDER_KEYS_DIR / "private_key.pem"
                )
            except rsa_engine.RSAKeyError as e:
                logger.error(f"Private key sender tidak ditemukan: {e}")
                return

            try:
                logger.info(f"Membaca file: {self.selected_file_path}")
                file_bytes = read_file_bytes(self.selected_file_path)

                logger.info("Encrypting file dengan AES-256-GCM...")
                logger.info("Encrypting AES key dengan RSA-OAEP (public key receiver)...")
                logger.info("Menandatangani hash file (RSA-PSS, digital signature)...")

                package = hybrid_encryption.encrypt_file_hybrid(
                    file_bytes, self.receiver_public_key, sender_private_key
                )
                import os
                package["filename"] = os.path.basename(self.selected_file_path)
                self.encrypted_package = package

                size_str = human_readable_size(len(file_bytes))
                logger.success(f"File berhasil dienkripsi & ditandatangani ({size_str})")
                self.root.after(0, lambda: self.lbl_encrypt_status.config(
                    text=f"Status: siap dikirim ({size_str})", foreground="green"
                ))
            except Exception as e:
                logger.error(f"Gagal mengenkripsi file: {e}")

        threading.Thread(target=task, daemon=True).start()

    def on_send_file(self):
        if not self.encrypted_package:
            messagebox.showwarning("Peringatan", "Encrypt + Sign File terlebih dahulu sebelum mengirim.")
            return

        host = self.entry_host.get().strip()
        try:
            port = int(self.entry_port.get().strip())
        except ValueError:
            messagebox.showerror("Error", "Port harus berupa angka.")
            return

        self.btn_send.config(state="disabled")
        self.progress["value"] = 0

        def progress_cb(sent, total):
            percent = int((sent / total) * 100)
            self.root.after(0, lambda: self.progress.config(value=percent))

        def task():
            try:
                send_file_package(
                    host, port, self.encrypted_package,
                    on_log=lambda msg, level="INFO": None,  # sudah ditangani via logger handler
                    progress_callback=progress_cb,
                )
            except ClientError as e:
                logger.error(f"Pengiriman gagal: {e}")
            finally:
                self.root.after(0, lambda: self.btn_send.config(state="normal"))

        threading.Thread(target=task, daemon=True).start()


def main():
    root = tk.Tk()
    app = SenderApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
