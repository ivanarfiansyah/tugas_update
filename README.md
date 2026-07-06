# Secure File Transfer System

Simulasi pengiriman file secara aman antara dua pihak (Sender & Receiver) menggunakan **Hybrid Encryption (RSA-4096 + AES-256-GCM)**, **Digital Signature (RSA-PSS)**, **SHA-256 Hashing**, dan **Mutual TLS (mTLS)** dengan Root CA sederhana — dijalankan di atas **TCP Socket** murni (bukan HTTP).

Lihat juga:
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — diagram alur, struktur folder, pemilihan algoritma.
- [`docs/THEORY.md`](docs/THEORY.md) — penjelasan teori kriptografi lengkap.

---

## 1. Persyaratan

- **Python 3.12+** (Windows) — saat instalasi Python, pastikan opsi **"tcl/tk and IDLE"** dicentang agar `tkinter` tersedia (biasanya sudah default aktif di installer resmi python.org).
- Visual Studio Code (opsional, untuk editing/debugging).
- OpenSSL (opsional, hanya untuk verifikasi manual sertifikat — biasanya tersedia via Git Bash di Windows).

## 2. Instalasi

Buka terminal di folder project, lalu jalankan:

```bash
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

Isi `requirements.txt`:
```
cryptography>=42.0.0
```

`tkinter`, `socket`, `ssl`, `hashlib`, `threading`, `struct`, `os`, `pathlib`, `logging` adalah modul bawaan Python — tidak perlu diinstal terpisah.

## 3. Struktur Folder

Lihat penjelasan lengkap tiap folder di [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#4-struktur-folder). Ringkasnya:

| Folder | Isi |
|---|---|
| `ca/` | Script pembuatan Root CA & penandatanganan sertifikat |
| `certificates/` | Hasil sertifikat (Root CA, Sender, Receiver) |
| `keys/` | RSA key pair masing-masing pihak |
| `crypto/` | Modul AES, RSA, hashing, hybrid encryption, signature |
| `network/` | Modul TCP + TLS + mTLS (server & client) |
| `gui/` | Aplikasi GUI Tkinter (Sender & Receiver) |
| `utils/` | Logger, file helper, certificate helper |
| `encrypted/` | Staging output enkripsi (opsional) |
| `received/` | File hasil dekripsi otomatis disimpan di sini |
| `docs/` | Dokumentasi arsitektur & teori |

## 4. Cara Generate Certificate & Key Pair

Sertifikat **wajib dibuat sebelum transfer file pertama kali dilakukan**. Ada dua cara:

### Cara A — via terminal (direkomendasikan untuk setup awal)

Dari root folder project:

```bash
python -m ca.generate_root_ca
python -m ca.generate_keypair_and_csr sender
python -m ca.generate_keypair_and_csr receiver
python -m ca.sign_certificate sender
python -m ca.sign_certificate receiver
```

Verifikasi hasil (opsional, butuh OpenSSL):
```bash
openssl verify -CAfile certificates/rootCA/rootCA.crt certificates/sender/sender.crt
openssl verify -CAfile certificates/rootCA/rootCA.crt certificates/receiver/receiver.crt
```
Output `OK` pada keduanya menandakan chain of trust valid.

### Cara B — via tombol GUI

Setiap aplikasi (`main_sender.py` / `main_receiver.py`) memiliki tombol:
- **Generate Key Pair + CSR**
- **Sign Certificate (via Root CA lokal)**

Catatan: tombol "Sign Certificate" di GUI memanggil Root CA **secara lokal** (mengasumsikan `rootCA.key` tersedia di komputer yang sama — cocok untuk skenario demo satu laptop). Jika dijalankan di dua komputer berbeda, jalankan `python -m ca.generate_root_ca` **sekali saja** di salah satu komputer, lalu salin folder `certificates/rootCA/` ke komputer lainnya sebelum melakukan sign certificate.

## 5. Cara Menjalankan (Skenario Dua Terminal / Dua Laptop)

### Terminal 1 — Receiver

```bash
python main_receiver.py
```

Langkah di GUI Receiver:
1. **Generate Key Pair + CSR** (jika belum).
2. **Sign Certificate**.
3. **Load Sender Public Key** → pilih file `keys/sender/public_key.pem` (dari sender, salin manual jika beda komputer).
4. Isi **Host** (`127.0.0.1` untuk demo satu laptop, atau `0.0.0.0` untuk menerima dari komputer lain) dan **Port** (default `5000`).
5. Klik **Start Server** → status akan berubah menjadi hijau "Server: berjalan di ...".

### Terminal 2 — Sender

```bash
python main_sender.py
```

Langkah di GUI Sender:
1. **Generate Key Pair + CSR** (jika belum).
2. **Sign Certificate**.
3. **Load Receiver Public Key** → pilih file `keys/receiver/public_key.pem`.
4. **Browse File** → pilih file yang ingin dikirim.
5. **Encrypt + Sign File** → tunggu status berubah menjadi hijau "siap dikirim".
6. Isi **Host** & **Port** sesuai Receiver, lalu klik **Send File**.
7. Progress bar akan berjalan hingga 100% dan log akan menampilkan konfirmasi.

### Hasil

File akan tersimpan otomatis di folder `received/` milik Receiver dengan nama file asli, setelah signature dan hash diverifikasi valid.

## 6. Menjalankan di Dua Komputer Berbeda

Struktur program sudah dirancang portable. Yang perlu dilakukan:

1. Jalankan `python -m ca.generate_root_ca` di **satu** komputer saja.
2. Salin folder `certificates/rootCA/` ke komputer lainnya (rootCA.crt **wajib** sama di kedua sisi; `rootCA.key` sebaiknya hanya disimpan di satu tempat yang dipercaya untuk signing).
3. Di masing-masing komputer, jalankan `generate_keypair_and_csr` untuk pihaknya sendiri, lalu `sign_certificate` (membutuhkan `rootCA.key` — jika Anda memisahkan proses signing, jalankan `sign_certificate` di komputer yang memegang `rootCA.key`, lalu salin hasil `.crt` kembali).
4. Sender & Receiver saling bertukar `public_key.pem` secara manual (flashdisk, email terenkripsi lain, dsb — dalam skenario nyata, pertukaran ini sendiri butuh saluran terpercaya).
5. Ganti nilai **Host** di GUI Sender menjadi alamat IP LAN/WAN komputer Receiver, dan pastikan port dibuka di firewall Receiver.

## 7. Contoh Log Aktivitas

```
[INFO] Generate RSA Key
[INFO] TLS Connected
[INFO] Certificate Verified
[INFO] Encrypting File
[INFO] Sending File
[INFO] Receiving File
[INFO] Verifying Signature
[SUCCESS] Transfer Completed
```

## 8. Troubleshooting

| Error | Penyebab | Solusi |
|---|---|---|
| `Certificate tidak ditemukan` | Belum generate/sign certificate | Jalankan langkah di Bagian 4 |
| `Certificate Expired` | Sertifikat lewat masa berlaku (`CERT_VALID_DAYS`) | Generate ulang CSR & sign ulang |
| `TLS Handshake gagal` / `SSLCertVerificationError` | rootCA.crt di kedua sisi berbeda, atau SAN sertifikat tidak cocok dengan host tujuan | Pastikan `rootCA.crt` identik di kedua sisi; pastikan connect ke `127.0.0.1` sesuai SAN sertifikat |
| `Connection refused` | Receiver belum menjalankan **Start Server**, atau port/host salah | Pastikan Receiver sudah start server sebelum Sender connect |
| `Connection Lost` (timeout) | Jaringan terputus / firewall memblokir port | Cek firewall, pastikan port sama di kedua sisi |
| `Wrong Signature` / `SIGNATURE INVALID` | Public key sender yang dimuat Receiver salah/tidak sesuai pasangan private key sender | Pastikan Receiver memuat public key milik Sender yang benar |
| `Hash Mismatch` | File rusak/dimodifikasi di jalur (seharusnya sangat jarang karena AES-GCM + TLS) | Kirim ulang file |
| `Private Key Not Found` | File `private_key.pem` belum di-generate atau path salah | Jalankan **Generate Key Pair + CSR** |
| `Wrong Public Key` | Salah memuat public key pihak lain (tertukar sender/receiver) | Periksa kembali file yang dimuat via dialog Load Public Key |

## 9. Penjelasan Modul Utama

- **`config/settings.py`** — semua path, port, dan parameter kriptografi terpusat.
- **`ca/generate_root_ca.py`** — membuat Root CA self-signed.
- **`ca/generate_keypair_and_csr.py`** — membuat RSA key pair + CSR untuk sender/receiver.
- **`ca/sign_certificate.py`** — Root CA menandatangani CSR menjadi sertifikat resmi.
- **`crypto/rsa_engine.py`** — operasi RSA-OAEP (enkripsi) & RSA-PSS (signature).
- **`crypto/aes_engine.py`** — operasi AES-256-GCM.
- **`crypto/hybrid_encryption.py`** — orkestrasi penuh: AES + RSA + hash + signature dalam satu paket.
- **`crypto/signature.py`** — wrapper sign/verify tingkat file.
- **`crypto/hashing.py`** — SHA-256 utilities.
- **`network/tls_context.py`** — membangun `SSLContext` mTLS untuk server & client.
- **`network/server.py`** — TCP+TLS server, menerima & memparsing paket file.
- **`network/client.py`** — TCP+TLS client, mengirim paket file.
- **`gui/sender_gui.py`** / **`gui/receiver_gui.py`** — antarmuka Tkinter.
- **`utils/logger.py`** — logging terformat `[INFO]/[SUCCESS]/[ERROR]`, juga menyalurkan log ke widget GUI.
- **`utils/file_utils.py`** — baca/tulis file & framing biner length-prefixed.
- **`utils/cert_utils.py`** — membaca info sertifikat & memeriksa masa berlaku.

## 10. Keamanan Referensi Teori

Penjelasan lengkap tentang Hybrid Encryption, AES, RSA, TLS, TCP, Digital Signature, Certificate, Root CA, Mutual TLS, integritas, autentikasi, dan kerahasiaan data — lihat [`docs/THEORY.md`](docs/THEORY.md).

## 11. Catatan Keamanan (Untuk Pembelajaran)

Project ini dibuat untuk tujuan edukasi. Beberapa penyederhanaan yang **tidak boleh** ditiru di lingkungan produksi nyata:
- Private key Root CA disimpan tanpa password/HSM.
- Tidak ada mekanisme Certificate Revocation List (CRL)/OCSP.
- Tidak ada rotasi kunci otomatis.

Untuk penggunaan produksi sungguhan, pertimbangkan menggunakan CA publik/enterprise PKI yang sudah teraudit dan mekanisme manajemen kunci yang lebih matang (mis. HSM, Vault).
