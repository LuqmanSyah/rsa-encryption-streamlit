"""
Format file terenkripsi (.rsaenc).

    MAGIC (8 byte "RSAENC01") | mode (1 byte) | fingerprint kunci (8 byte) | payload terenkripsi

Payload sebelum dienkripsi:
    panjang metadata (4 byte) | metadata JSON | isi file asli

Metadata (nama file, tipe, ukuran, SHA-256) ikut dienkripsi agar nama file
tidak bocor, dan dipakai saat dekripsi untuk memastikan hasilnya identik.
"""

from __future__ import annotations

import hashlib
import json
import struct
import time
from dataclasses import dataclass

import hybrid
import rsa_core

MAGIC = b"RSAENC01"
MODE_PURE = 1
MODE_HYBRID = 2
MODE_NAMES = {MODE_PURE: "RSA murni (per blok)", MODE_HYBRID: "Hibrid RSA + AES-256-GCM"}
HEADER_SIZE = len(MAGIC) + 1 + 8


@dataclass
class SealResult:
    blob: bytes          # isi file .rsaenc lengkap
    ciphertext: bytes    # bagian terenkripsi saja (untuk visualisasi)
    seconds: float


@dataclass
class OpenResult:
    data: bytes
    meta: dict
    mode: int
    seconds: float
    sha256_ok: bool


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def seal(data: bytes, name: str, mime: str, key: rsa_core.PublicKey, mode: int, progress=None) -> SealResult:
    meta = {"name": name, "mime": mime, "size": len(data), "sha256": sha256_hex(data)}
    meta_bytes = json.dumps(meta).encode()
    payload = struct.pack(">I", len(meta_bytes)) + meta_bytes + data

    start = time.perf_counter()
    if mode == MODE_PURE:
        ciphertext = rsa_core.encrypt_bytes(payload, key, progress)
    elif mode == MODE_HYBRID:
        ciphertext = hybrid.encrypt(payload, key, progress)
    else:
        raise ValueError(f"Mode tidak dikenal: {mode}")
    seconds = time.perf_counter() - start

    blob = MAGIC + bytes([mode]) + key.fingerprint() + ciphertext
    return SealResult(blob=blob, ciphertext=ciphertext, seconds=seconds)


def read_header(blob: bytes) -> tuple[int, bytes]:
    if len(blob) < HEADER_SIZE or not blob.startswith(MAGIC):
        raise ValueError("Bukan file .rsaenc yang valid")
    mode = blob[len(MAGIC)]
    if mode not in MODE_NAMES:
        raise ValueError(f"Mode enkripsi tidak dikenal: {mode}")
    fingerprint = blob[len(MAGIC) + 1 : HEADER_SIZE]
    return mode, fingerprint


def open_(blob: bytes, key: rsa_core.PrivateKey, progress=None) -> OpenResult:
    mode, fingerprint = read_header(blob)
    if fingerprint != key.fingerprint():
        raise ValueError(
            f"File ini dienkripsi dengan kunci lain (fingerprint {fingerprint.hex()}), "
            f"bukan kunci aktif ({key.fingerprint().hex()})"
        )
    ciphertext = blob[HEADER_SIZE:]

    start = time.perf_counter()
    if mode == MODE_PURE:
        payload = rsa_core.decrypt_bytes(ciphertext, key, progress)
    else:
        payload = hybrid.decrypt(ciphertext, key, progress)
    seconds = time.perf_counter() - start

    try:
        (meta_len,) = struct.unpack(">I", payload[:4])
        meta = json.loads(payload[4 : 4 + meta_len])
        meta["sha256"], meta["name"]
    except (struct.error, ValueError, KeyError, TypeError) as exc:
        raise ValueError("Metadata hasil dekripsi rusak") from exc
    data = payload[4 + meta_len :]
    return OpenResult(
        data=data, meta=meta, mode=mode, seconds=seconds, sha256_ok=sha256_hex(data) == meta["sha256"]
    )
