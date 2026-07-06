# Teori & Konsep Kriptografi — Secure File Transfer System

Dokumen ini menjelaskan seluruh konsep teoretis di balik implementasi project.

---

## 1. Mengapa Hybrid Encryption?

RSA (asymmetric) dan AES (symmetric) memiliki karakteristik berlawanan:

| Aspek | RSA (Asymmetric) | AES (Symmetric) |
|---|---|---|
| Kecepatan | Lambat (operasi bilangan besar) | Sangat cepat |
| Batas ukuran data | Terbatas (~446 byte untuk RSA-4096+OAEP-SHA256) | Tidak terbatas praktis |
| Manajemen kunci | Aman dibagi via public key | Kunci harus dirahasiakan & disepakati |

**Hybrid Encryption** mengambil kelebihan keduanya: AES mengenkripsi file (cepat, tanpa batas ukuran), sedangkan RSA hanya mengenkripsi AES key yang berukuran kecil (32 byte). Ini adalah pola yang sama dipakai TLS, PGP/GPG, dan S/MIME pada email terenkripsi modern.

## 2. Mengapa RSA Tidak Dipakai Langsung untuk File Besar?

Karena batas ukuran plaintext RSA ditentukan oleh ukuran modulus dikurangi overhead padding. RSA-4096 dengan OAEP-SHA256 hanya bisa mengenkripsi maksimal sekitar 446 byte sekali proses. File berukuran MB/GB harus dipecah menjadi ribuan blok — jauh lebih lambat dibanding satu kali operasi AES-GCM yang bisa memproses ratusan MB per detik.

## 3. Public Key vs Private Key

- **Public Key**: didistribusikan bebas. Dipakai untuk **mengenkripsi** data yang ditujukan ke pemiliknya, dan untuk **memverifikasi** signature yang dibuat pemiliknya.
- **Private Key**: dirahasiakan mutlak oleh pemiliknya. Dipakai untuk **mendekripsi** data yang dienkripsi dengan public key-nya, dan untuk **membuat signature** (membuktikan kepemilikan private key).

Prinsip ini disebut *asymmetric* karena operasi enkripsi dan dekripsi memakai kunci yang berbeda — berlawanan dengan symmetric (AES) yang memakai kunci sama untuk keduanya.

## 4. Cara Kerja AES (Advanced Encryption Standard)

AES adalah block cipher yang mengenkripsi data dalam blok 128-bit menggunakan kunci 128/192/256-bit. Project ini memakai **AES-256-GCM**:

- **GCM (Galois/Counter Mode)** mengubah AES (block cipher) menjadi stream cipher menggunakan counter, sehingga bisa mengenkripsi data dengan panjang berapa pun tanpa padding.
- GCM adalah mode **AEAD (Authenticated Encryption with Associated Data)**: selain menghasilkan ciphertext, GCM juga menghasilkan *authentication tag* 16-byte yang otomatis mendeteksi jika ciphertext diubah walau 1 bit — inilah mengapa tampering pada ciphertext langsung terdeteksi saat dekripsi tanpa perlu mekanisme hash terpisah untuk ciphertext.
- **Nonce (IV)** 12-byte harus unik setiap enkripsi dengan key yang sama. Karena tiap sesi transfer file di sistem ini menggunakan AES key baru, nonce baru untuk setiap file otomatis aman.

## 5. Cara Kerja RSA (Rivest-Shamir-Adleman)

RSA berbasis kesulitan matematis memfaktorkan bilangan bulat besar (produk dua bilangan prima besar).

- **Key generation**: pilih dua bilangan prima besar p, q → n = p×q (modulus). Public exponent e (umumnya 65537) dan private exponent d dihitung sedemikian sehingga (m^e)^d ≡ m (mod n).
- **Enkripsi**: ciphertext = plaintext^e mod n (dengan padding OAEP untuk keamanan semantik).
- **Dekripsi**: plaintext = ciphertext^d mod n.
- Keamanan RSA bergantung pada fakta bahwa memfaktorkan n menjadi p dan q sangat sulit secara komputasi untuk n yang cukup besar (4096-bit dalam project ini).

## 6. Cara Kerja TLS (Transport Layer Security)

TLS mengamankan koneksi TCP melalui proses **handshake**:

1. Client & server bertukar sertifikat digital.
2. Kedua pihak memverifikasi sertifikat lawan terhadap Certificate Authority yang dipercaya.
3. Client & server menyepakati *session key* simetris menggunakan key exchange (mis. ECDHE) yang dilindungi oleh public key dari sertifikat.
4. Seluruh komunikasi setelah handshake dienkripsi menggunakan session key tersebut (biasanya AES-GCM juga di level TLS).

Modul `ssl` Python membungkus socket TCP biasa menjadi socket TLS yang melakukan seluruh proses ini secara otomatis begitu `wrap_socket()` dipanggil.

## 7. Cara Kerja TCP (Transmission Control Protocol)

TCP adalah protokol transport yang **connection-oriented** dan **reliable**: data dikirim sebagai stream byte berurutan, dengan jaminan pengiriman (retransmission otomatis jika paket hilang) dan urutan yang benar. Namun TCP **tidak menjaga batas pesan** — karena itu project ini menggunakan *length-prefixed framing* (setiap field data didahului 4 byte penanda panjang) agar penerima tahu persis di mana satu field berakhir dan field berikutnya dimulai.

## 8. Cara Kerja Digital Signature

Digital signature memanfaatkan sifat matematis RSA secara terbalik dari enkripsi biasa:

1. Sender menghitung hash (SHA-256) dari file asli.
2. Sender "mengenkripsi" hash tersebut dengan **private key**-nya sendiri (secara teknis: operasi signing RSA-PSS) → menghasilkan signature.
3. Siapa pun yang punya **public key** sender bisa memverifikasi signature tersebut cocok dengan hash file.

Karena hanya pemilik private key yang bisa menghasilkan signature yang valid, verifikasi berhasil membuktikan file benar berasal dari sender tersebut (autentikasi) dan tidak diubah (integritas) — sekaligus sender tidak bisa menyangkal telah mengirimnya (non-repudiation).

## 9. Cara Kerja Certificate (X.509)

Sertifikat digital adalah dokumen yang mengikat sebuah **public key** dengan **identitas** pemiliknya (nama, organisasi, dsb.), yang ditandatangani secara digital oleh pihak yang dipercaya (Certificate Authority). Struktur X.509 memuat:

- Subject (identitas pemilik sertifikat)
- Issuer (identitas CA yang menandatangani)
- Public key pemilik
- Masa berlaku (not_before, not_after)
- Signature dari CA atas seluruh isi sertifikat

Saat pihak lain menerima sertifikat ini, mereka dapat memverifikasi signature CA menggunakan public key CA (yang sudah dipercaya sebelumnya) — jika valid, mereka percaya public key di dalam sertifikat memang milik identitas yang tercantum.

## 10. Cara Kerja Root CA

Root CA adalah sertifikat **self-signed** paling atas dalam rantai kepercayaan (*chain of trust*). Karena tidak ada pihak lain yang menandatanganinya, kepercayaan terhadap Root CA harus ditanamkan secara eksplisit (dalam project ini: kedua pihak memuat `rootCA.crt` yang sama sebagai `cafile` di `SSLContext`). Root CA kemudian menandatangani sertifikat pihak-pihak di bawahnya (Sender, Receiver), sehingga siapa pun yang mempercayai Root CA otomatis mempercayai sertifikat yang ditandatanganinya — inilah dasar sistem PKI (Public Key Infrastructure).

## 11. Mengapa Mutual TLS (mTLS) Lebih Aman?

TLS satu arah (seperti pada browsing HTTPS biasa) hanya memverifikasi identitas **server**; client tetap anonim. Pada **mTLS**, kedua pihak — client maupun server — wajib menyajikan sertifikat masing-masing dan diverifikasi oleh pihak lawan. Ini penting dalam konteks file transfer point-to-point, karena:

- Receiver perlu memastikan file benar dikirim oleh Sender yang sah (bukan pihak asing yang menyamar).
- Sender perlu memastikan ia mengirim ke Receiver yang benar (bukan man-in-the-middle).

Jika salah satu sertifikat tidak valid/tidak dipercaya, `ssl` module akan menolak handshake secara otomatis sebelum satu byte data pun dikirim.

## 12. Bagaimana Integritas File Dijaga?

Integritas dijaga berlapis:
1. **AES-GCM authentication tag** — mendeteksi modifikasi pada ciphertext saat transit.
2. **SHA-256 hash** dari file asli, dikirim bersama paket dan dibandingkan ulang setelah dekripsi.
3. **Digital signature (RSA-PSS)** atas hash tersebut — memastikan hash itu sendiri tidak dipalsukan oleh pihak ketiga.

## 13. Bagaimana Autentikasi Identitas Dilakukan?

Dua lapis autentikasi independen:
1. **Level transport**: mTLS memverifikasi kedua sertifikat saat handshake (identitas koneksi).
2. **Level data**: digital signature pada file memverifikasi identitas pembuat file (identitas konten), independen dari siapa yang secara fisik mengirim koneksi TCP-nya.

## 14. Bagaimana Kerahasiaan Data Dijaga?

- Isi file dirahasiakan dengan AES-256-GCM (kerahasiaan level data/end-to-end, hanya bisa dibuka oleh pemilik private key receiver).
- Jalur transport dirahasiakan dengan TLS (kerahasiaan level transport, melindungi terhadap penyadapan di jaringan).

Dua lapis ini membuat sistem tetap aman meskipun salah satu lapisan diserang (defense in depth).

## 15. Kemiripan dengan Email Modern / Secure File Transfer

Skema ini identik secara konsep dengan:
- **S/MIME** (email terenkripsi berbasis sertifikat X.509): hybrid encryption + digital signature + PKI berbasis CA.
- **PGP/GPG**: hybrid encryption + signature, meski berbasis web-of-trust bukan hierarki CA.
- **SFTP/HTTPS dengan client certificate**: TCP diamankan TLS dengan autentikasi dua arah.

Sistem ini pada dasarnya adalah gabungan pola S/MIME (untuk keamanan konten) dan mTLS (untuk keamanan transport) — mendekati bagaimana infrastruktur keamanan email dan file transfer enterprise modern bekerja.
