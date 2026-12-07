"""
Alat bantu visualisasi: menampilkan ciphertext sebagai gambar/suara, histogram
byte, entropi, dan hexdump. Ciphertext yang baik terlihat seperti noise acak:
histogram rata dan entropi mendekati 8 bit per byte.
"""

from __future__ import annotations

import html
import io
import math
import re
import wave
import zipfile

import numpy as np
import pandas as pd
from PIL import Image

MAX_PREVIEW_BYTES = 10 * 1024 * 1024
DISPLAY_WIDTH = 640


def entropy(data: bytes) -> float:
    """Entropi Shannon dalam bit per byte (0 = seragam, 8 = acak sempurna)."""
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def byte_histogram(data: bytes) -> pd.DataFrame:
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    return pd.DataFrame({"Nilai byte": np.arange(256), "Frekuensi": counts})


def hexdump(data: bytes, length: int = 64) -> str:
    lines = []
    for off in range(0, min(len(data), length), 16):
        chunk = data[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)


def image_size(data: bytes) -> tuple[int, int] | None:
    try:
        with Image.open(io.BytesIO(data)) as img:
            return img.size
    except Exception:
        return None


def noise_image(ciphertext: bytes, aspect: tuple[int, int] = (1, 1)) -> Image.Image:
    """Menafsirkan byte ciphertext sebagai piksel RGB dengan rasio sisi `aspect`,
    lalu diperbesar (nearest neighbour) agar mudah dilihat."""
    data = ciphertext[:MAX_PREVIEW_BYTES]
    n_pixels = len(data) // 3
    w0, h0 = aspect
    scale = math.sqrt(n_pixels / (w0 * h0))
    w = max(1, int(w0 * scale))
    h = max(1, n_pixels // w)
    img = Image.frombytes("RGB", (w, h), data[: w * h * 3])
    # Selalu diperbesar ke lebar tampilan agar ciphertext kecil tidak dihaluskan (blur) oleh browser
    display_w = DISPLAY_WIDTH
    display_h = max(1, round(display_w * h / w))
    return img.resize((display_w, display_h), Image.NEAREST)


def wav_params(data: bytes) -> wave._wave_params | None:
    try:
        with wave.open(io.BytesIO(data)) as w:
            return w.getparams()
    except Exception:
        return None


def wav_waveform(data: bytes, points: int = 2000) -> pd.DataFrame | None:
    """Mengambil kanal pertama file WAV, dinormalisasi ke [-1, 1], untuk grafik."""
    params = wav_params(data)
    if params is None or params.sampwidth not in (1, 2, 4):
        return None
    with wave.open(io.BytesIO(data)) as w:
        raw = w.readframes(params.nframes)
    if params.sampwidth == 1:
        samples = (np.frombuffer(raw, dtype=np.uint8).astype(np.float32) - 128) / 128
    elif params.sampwidth == 2:
        samples = np.frombuffer(raw, dtype="<i2").astype(np.float32) / 32768
    else:
        samples = np.frombuffer(raw, dtype="<i4").astype(np.float32) / 2147483648
    samples = samples[:: params.nchannels]
    return _downsample(samples, params.framerate, points)


def noise_wav(ciphertext: bytes, framerate: int = 44100, channels: int = 1, volume: float = 0.25):
    """Menafsirkan ciphertext sebagai sampel PCM 16-bit. Volume diturunkan karena
    noise acak berbunyi sangat keras. Mengembalikan (bytes WAV, DataFrame gelombang)."""
    data = ciphertext[:MAX_PREVIEW_BYTES]
    usable = len(data) - len(data) % (2 * channels)
    samples = np.frombuffer(data[:usable], dtype="<i2")
    scaled = (samples.astype(np.float32) * volume).astype("<i2")
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(2)
        w.setframerate(framerate)
        w.writeframes(scaled.tobytes())
    mono = samples[::channels].astype(np.float32) / 32768
    return buf.getvalue(), _downsample(mono, framerate, 2000)


def _downsample(samples: np.ndarray, framerate: int, points: int) -> pd.DataFrame:
    step = max(1, len(samples) // points)
    picked = samples[::step]
    return pd.DataFrame({"Waktu (detik)": np.arange(len(picked)) * step / framerate, "Amplitudo": picked})


# ---------------------------------------------------------------------------
# Dokumen (PDF, Word, Excel, PowerPoint, teks)
# ---------------------------------------------------------------------------

MAX_XML_BYTES = 2 * 1024 * 1024  # batas baca per bagian XML di dalam file Office


def _zip_names(data: bytes) -> list[str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.namelist()
    except (zipfile.BadZipFile, ValueError):
        return None


def detect_format(data: bytes) -> str:
    """Mengenali format file dari 'magic bytes' (tanda tangan di awal file),
    seperti yang dilakukan program pembuka dokumen."""
    if data.startswith(b"%PDF-"):
        version = data[5:8].decode("ascii", "replace")
        return f"PDF (versi {version})"
    if data.startswith(b"PK\x03\x04"):
        names = _zip_names(data) or []
        if any(n.startswith("word/") for n in names):
            return "Microsoft Word (.docx)"
        if any(n.startswith("xl/") for n in names):
            return "Microsoft Excel (.xlsx)"
        if any(n.startswith("ppt/") for n in names):
            return "Microsoft PowerPoint (.pptx)"
        if "mimetype" in names:
            return "OpenDocument (.odt/.ods/.odp)"
        return "Arsip ZIP"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "Dokumen Office lama (.doc/.xls/.ppt)"
    if data.startswith(b"{\\rtf"):
        return "Rich Text Format (.rtf)"
    if not data:
        return "Kosong"
    try:
        data[:4096].decode("utf-8")
        return "Teks biasa"
    except UnicodeDecodeError:
        return "Tidak dikenali (data biner/acak)"


def _xml_text(z: zipfile.ZipFile, name: str, tag: str, para: str) -> str:
    with z.open(name) as f:
        xml = f.read(MAX_XML_BYTES).decode("utf-8", "replace")
    paragraphs = re.split(rf"</{para}>", xml)
    lines = ("".join(re.findall(rf"<{tag}(?:\s[^>]*)?>([^<]*)</{tag}>", p)) for p in paragraphs)
    return "\n".join(html.unescape(line) for line in lines if line.strip())


def document_text(data: bytes, limit: int = 2000) -> str | None:
    """Mengambil cuplikan teks dari .docx, .pptx, .xlsx, atau file teks.
    PDF tidak didukung (teksnya biasanya terkompresi dan butuh library khusus)."""
    fmt = detect_format(data)
    text = None
    try:
        if fmt.startswith("Microsoft"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                if "word/document.xml" in names:
                    text = _xml_text(z, "word/document.xml", "w:t", "w:p")
                elif "xl/sharedStrings.xml" in names:
                    text = _xml_text(z, "xl/sharedStrings.xml", "t", "si")
                else:
                    slides = sorted(
                        (n for n in names if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)),
                        key=lambda n: int(re.search(r"\d+", n).group()),
                    )
                    parts = [f"[Slide {i}]\n" + _xml_text(z, n, "a:t", "a:p") for i, n in enumerate(slides, 1)]
                    text = "\n\n".join(parts)
        elif fmt == "Teks biasa":
            text = data[: limit * 4].decode("utf-8", "replace")
    except (zipfile.BadZipFile, KeyError, ValueError):
        return None
    if text is None:
        return None
    return text[:limit] + ("…" if len(text) > limit else "")
