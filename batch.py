"""
Uji batch: mengenkripsi lalu mendekripsi banyak file sekaligus dan mencatat
statistiknya (waktu, ukuran, overhead, entropi, kecocokan SHA-256) untuk
membandingkan RSA murni dengan hibrid pada berbagai ukuran file.
"""

from __future__ import annotations

import io
import random
import statistics
import zipfile
from dataclasses import dataclass

import pandas as pd

import container
import rsa_core
import visual

MAX_FILES = 10
KB = 1024

# Ukuran file uji otomatis (dalam KB), berjenjang kira-kira logaritmik
PRESETS = {
    "Kecil–sedang (1 KB – 1 MB)": [1, 2, 5, 10, 20, 50, 100, 200, 500, 1024],
    "Besar (10 KB – 10 MB)": [10, 20, 50, 100, 200, 500, 1024, 2048, 5120, 10240],
}

MODE_SHORT = {container.MODE_PURE: "RSA murni", container.MODE_HYBRID: "Hibrid"}
MODE_SUFFIX = {container.MODE_PURE: "murni", container.MODE_HYBRID: "hibrid"}

_WORDS = (
    "kriptografi rsa kunci publik privat enkripsi dekripsi bilangan prima modulus eksponen "
    "pesan rahasia data file blok padding sandi algoritma keamanan jaringan informasi "
    "mahasiswa dosen tugas penelitian ukuran waktu hasil uji analisis yang dan dengan untuk "
    "pada dari ini itu adalah akan dalam tidak dapat sebuah setiap karena oleh secara"
).split()


@dataclass
class BatchFile:
    name: str
    data: bytes
    mime: str = "application/octet-stream"


def size_label(n: int) -> str:
    if n >= KB * KB and n % (KB * KB) == 0:
        return f"{n // (KB * KB)}MB"
    if n >= KB and n % KB == 0:
        return f"{n // KB}KB"
    return f"{n}B"


def make_text(size: int, seed: int = 0) -> bytes:
    """Teks bahasa Indonesia semu sepanjang `size` byte (deterministik).

    Sengaja berupa teks, bukan byte acak, agar entropi data asli rendah (±4,5)
    sehingga perubahan entropi setelah enkripsi terlihat jelas.
    """
    rng = random.Random(seed)
    chunk = io.StringIO()
    length = 0
    target = min(size, 64 * KB)
    while length < target:
        n = rng.randint(6, 16)
        sentence = " ".join(rng.choice(_WORDS) for _ in range(n)).capitalize() + ". "
        if rng.random() < 0.15:
            sentence += "\n"
        chunk.write(sentence)
        length += len(sentence)
    base = chunk.getvalue().encode()
    return (base * (size // len(base) + 1))[:size]


def generate_test_files(sizes_kb: list[int]) -> list[BatchFile]:
    return [
        BatchFile(f"uji_{i:02d}_{size_label(kb * KB)}.txt", make_text(kb * KB, seed=i), "text/plain")
        for i, kb in enumerate(sizes_kb, 1)
    ]


def estimate_seconds(size: int, mode: int, pub: rsa_core.PublicKey, block_ms: float | None) -> float | None:
    """Perkiraan waktu dekripsi (bagian terlama). Mode hibrid dianggap sangat cepat."""
    if mode != container.MODE_PURE or not block_ms:
        return 0.0 if mode == container.MODE_HYBRID else None
    return -(-size // pub.max_message_bytes) * block_ms / 1000


def run(files: list[BatchFile], modes: list[int], pub: rsa_core.PublicKey, priv: rsa_core.PrivateKey | None,
        pure_limit: int | None = None, repeat: int = 1, progress=None) -> tuple[pd.DataFrame, dict[str, bytes]]:
    """Mengenkripsi (dan mendekripsi jika `priv` ada) setiap file dengan setiap mode.

    File yang lebih besar dari `pure_limit` byte dilewati untuk mode RSA murni.
    Setiap pengukuran diulang `repeat` kali dan diambil mediannya.
    `progress(frac, label)` dipanggil setelah tiap langkah.
    Mengembalikan tabel hasil dan kumpulan file .rsaenc {nama: isi}.
    """
    # Pemanasan: panggilan pertama (inisialisasi pustaka AES, cache) tidak ikut diukur
    for mode in modes:
        warm = container.seal(b"pemanasan", "x", "text/plain", pub, mode)
        if priv is not None:
            container.open_(warm.blob, priv)

    jobs = [(f, m) for f in files for m in modes]
    weights = [(len(f.data) * (40 if m == container.MODE_PURE else 1) + 1) * repeat for f, m in jobs]
    total, done = sum(weights), 0
    rows, blobs = [], {}

    for (f, mode), w in zip(jobs, weights):
        size = len(f.data)
        row = {
            "File": f.name,
            "Mode": MODE_SHORT[mode],
            "Ukuran asli (byte)": size,
            "Entropi asli": visual.entropy(f.data),
        }
        if mode == container.MODE_PURE and pure_limit is not None and size > pure_limit:
            row["Status"] = "Dilewati (melebihi batas RSA murni)"
            rows.append(row)
            done += w
            if progress:
                progress(done / total, f"{f.name} ({MODE_SHORT[mode]}) dilewati")
            continue

        if progress:
            progress(done / total, f"Mengenkripsi {f.name} ({MODE_SHORT[mode]})…")
        encs = [container.seal(f.data, f.name, f.mime, pub, mode) for _ in range(repeat)]
        enc = encs[0]
        enc_s = statistics.median(e.seconds for e in encs)
        out_name = f"{f.name}.{MODE_SUFFIX[mode]}.rsaenc"
        blobs[out_name] = enc.blob
        row.update({
            "Ukuran terenkripsi (byte)": len(enc.blob),
            "Overhead (%)": (len(enc.blob) - size) / size * 100 if size else None,
            "Waktu enkripsi (s)": enc_s,
            "Kecepatan enkripsi (KB/s)": size / KB / enc_s if enc_s else None,
            "Entropi ciphertext": visual.entropy(enc.ciphertext),
        })

        if priv is not None:
            if progress:
                progress((done + w * 0.05) / total, f"Mendekripsi {f.name} ({MODE_SHORT[mode]})…")
            decs = [container.open_(e.blob, priv) for e in encs]
            ok = all(d.sha256_ok and d.data == f.data for d in decs)
            dec_s = statistics.median(d.seconds for d in decs)
            row.update({
                "Waktu dekripsi (s)": dec_s,
                "Kecepatan dekripsi (KB/s)": size / KB / dec_s if dec_s else None,
                "SHA-256 cocok": ok,
                "Status": "Berhasil" if ok else "GAGAL: hasil dekripsi berbeda",
            })
        else:
            row["Status"] = "Hanya enkripsi"
        rows.append(row)
        done += w
        if progress:
            progress(done / total, f"{f.name} ({MODE_SHORT[mode]}) selesai")

    columns = [
        "File", "Mode", "Ukuran asli (byte)", "Ukuran terenkripsi (byte)", "Overhead (%)",
        "Waktu enkripsi (s)", "Waktu dekripsi (s)", "Kecepatan enkripsi (KB/s)", "Kecepatan dekripsi (KB/s)",
        "Entropi asli", "Entropi ciphertext", "SHA-256 cocok", "Status",
    ]
    df = pd.DataFrame(rows).reindex(columns=columns)
    df["Ukuran terenkripsi (byte)"] = df["Ukuran terenkripsi (byte)"].astype("Int64")
    return df, blobs


def to_csv(df: pd.DataFrame) -> bytes:
    # Pemisah ';' dan koma desimal agar langsung terbaca benar di Excel berbahasa Indonesia
    return df.to_csv(index=False, sep=";", decimal=",", float_format="%.6f").encode("utf-8-sig")


def to_zip(entries: dict[str, bytes], compress: bool = False) -> bytes:
    """ZIP dari {nama: isi}. Ciphertext tidak bisa dikompres, jadi defaultnya disimpan apa adanya."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def plaintext_zip(files: list[BatchFile]) -> bytes:
    return to_zip({f.name: f.data for f in files}, compress=True)


def encrypted_zip(blobs: dict[str, bytes], csv: bytes) -> bytes:
    return to_zip({"hasil_uji_batch.csv": csv, **blobs})
