"""
utils/file_utils.py

Helper untuk operasi file umum: baca/tulis, serialisasi paket transfer
(memakai struktur biner sederhana, BUKAN pickle -- karena pickle bisa
menjalankan kode arbitrer saat deserialisasi/unpickling, sehingga
berisiko jika suatu saat data diterima dari sumber yang tidak
sepenuhnya dipercaya). Sebagai gantinya, kita pakai format framing
biner manual: [4 byte panjang][data] untuk setiap field, dikemas
memakai length-prefixed sections yang dijelaskan di network/server.py
dan network/client.py.
"""

import struct
from pathlib import Path


def read_file_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write_file_bytes(path: str, data: bytes) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def pack_field(data: bytes) -> bytes:
    """Mengemas satu field dengan prefix panjang 4 byte (big-endian, unsigned int)."""
    return struct.pack(">I", len(data)) + data


def human_readable_size(num_bytes: int) -> str:
    """Mengubah ukuran byte menjadi format mudah dibaca (KB/MB/GB)."""
    size = float(num_bytes)
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"


def safe_filename(name: str) -> str:
    """Membersihkan nama file dari karakter path traversal (../, /, \\)."""
    return Path(name).name.replace("..", "_")
