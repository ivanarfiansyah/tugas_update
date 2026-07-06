# Arsitektur Sistem — Secure File Transfer System

## 1. Diagram Alur Lengkap

```
   ROOT CA                    RECEIVER                      SENDER
      |                          |                              |
      |                    Generate RSA KeyPair                 |
      |                          |                              |
      |  <---- Generate CSR -----|                              |
      |                          |                              |
   Sign Certificate              |                        Generate RSA KeyPair
      |                          |                              |
      |----- Cert Receiver ----->|                              |
      |                          |                              |
      |  <---- Generate CSR -----|------------------------------|
      |                          |                              |
   Sign Certificate              |                              |
      |                          |                              |
      |--------------- Cert Sender ------------------------------->
      |                          |                              |
      |                    Start TLS Server                     |
      |                    (mTLS, port 5000)                    |
      |                          |                              |
      |                          |   <---- TLS Handshake --------|
      |                          |       (tukar certificate)     |
      |                          |                              |
      |                   Verify Cert Sender               Verify Cert Receiver
      |                     (against RootCA)                (against RootCA)
      |                          |                              |
      |                          |                     Pilih File -> Generate AES Key
      |                          |                     Encrypt File (AES-256-GCM)
      |                          |                     Encrypt AES Key (RSA-OAEP, PubKey Receiver)
      |                          |                     Hash File (SHA-256)
      |                          |                     Sign Hash (RSA-PSS, PrivKey Sender)
      |                          |                              |
      |                          |  <---- Send Package ----------|
      |                          |                              |
      |                   Verify Signature                      |
      |                   (PubKey Sender)                       |
      |                   Decrypt AES Key                       |
      |                   (PrivKey Receiver)                    |
      |                   Decrypt File (AES-GCM)                |
      |                   Verify Hash                           |
      |                   Save File                             |
      |                          |                              |
      |                     [SUCCESS]                            |
```

## 2. Diagram Hybrid Encryption (Sisi Sender)

```
File Asli
   |
   v
Generate AES-256 Key (sekali pakai/session)
   |
   v
AES-256-GCM Encrypt(File, AES_Key) -> Ciphertext + Tag
   |
   v
RSA-OAEP Encrypt(AES_Key, ReceiverPublicKey) -> EncryptedAESKey
   |
   v
SHA-256(File Asli) -> Hash
   |
   v
RSA-PSS Sign(Hash, SenderPrivateKey) -> Signature
   |
   v
Paket = { Ciphertext, EncryptedAESKey, Signature, Hash, Nonce, Filename }
```

## 3. Pemilihan Algoritma

**RSA 4096-bit** dipilih dibanding ECC (Curve25519/secp256r1) karena:
- Library `cryptography` mendukung penuh RSA untuk dua fungsi sekaligus (enkripsi OAEP + signature PSS) dengan API konsisten.
- Pembuatan sertifikat X.509 self-signed Root CA jauh lebih sederhana dengan RSA untuk kebutuhan pembelajaran.
- ECC murni (X25519) hanya mendukung key exchange, bukan enkripsi langsung; dan Ed25519 hanya untuk signature — sehingga versi ECC membutuhkan dua curve berbeda dan skema tambahan (ECIES), lebih kompleks untuk tujuan edukasi.

**AES-256-GCM** dipilih dibanding CBC karena GCM adalah mode AEAD yang otomatis menghasilkan authentication tag untuk mendeteksi tampering, sekaligus lebih cepat dan tidak membutuhkan padding manual.

**SHA-256** dipilih sebagai fungsi hash standar industri yang cepat dan tahan collision untuk ukuran project ini.

## 4. Struktur Folder

```
secure_file_transfer/
|
├── main_sender.py            # Entry point GUI Sender
├── main_receiver.py          # Entry point GUI Receiver
├── requirements.txt
├── README.md
|
├── config/
│   └── settings.py           # Konstanta terpusat (port, path, parameter kripto)
|
├── ca/                        # Tools Root CA (dijalankan manual/via GUI)
│   ├── generate_root_ca.py
│   ├── generate_keypair_and_csr.py
│   └── sign_certificate.py
|
├── certificates/
│   ├── rootCA/                # rootCA.key, rootCA.crt
│   ├── sender/                # sender.csr, sender.crt
│   └── receiver/              # receiver.csr, receiver.crt
|
├── keys/
│   ├── sender/                # private_key.pem, public_key.pem
│   └── receiver/              # private_key.pem, public_key.pem
|
├── crypto/
│   ├── rsa_engine.py          # RSA-OAEP (enkripsi) & RSA-PSS (signature)
│   ├── aes_engine.py          # AES-256-GCM
│   ├── hybrid_encryption.py   # Orkestrasi hybrid encryption penuh
│   ├── signature.py           # Wrapper sign/verify tingkat tinggi
│   └── hashing.py             # SHA-256 utilities
|
├── network/
│   ├── tls_context.py         # SSLContext untuk mTLS (server & client)
│   ├── server.py              # TCP+TLS server (receiver)
│   └── client.py              # TCP+TLS client (sender)
|
├── gui/
│   ├── sender_gui.py
│   └── receiver_gui.py
|
├── utils/
│   ├── logger.py               # Logging [INFO]/[SUCCESS]/[ERROR] + GUI handler
│   ├── file_utils.py           # Baca/tulis file, framing biner, helper ukuran
│   └── cert_utils.py           # Baca info sertifikat, cek masa berlaku
|
├── encrypted/                  # (opsional) staging file terenkripsi sender
├── received/                   # Output file hasil dekripsi (receiver)
|
└── docs/
    ├── ARCHITECTURE.md         # File ini
    └── THEORY.md               # Penjelasan teori kriptografi lengkap
```

## 5. Protokol Framing Data (di atas TLS)

TCP adalah stream protocol tanpa batas pesan bawaan. Sistem ini mengirim 6 field berurutan, masing-masing didahului 4 byte panjang (big-endian unsigned int):

```
[len:4][filename]
[len:4][encrypted_aes_key]
[len:4][nonce]
[len:4][ciphertext]
[len:4][signature]
[len:4][file_hash]
```

Setelah seluruh field diterima, receiver mengirim balasan `b"OK"` sebagai konfirmasi penerimaan.
