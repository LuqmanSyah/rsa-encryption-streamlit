"""
Aplikasi Enkripsi RSA: teks, gambar, suara, video, dan dokumen.
Jalankan dengan:  streamlit run app.py
"""

from __future__ import annotations

import base64
import binascii
import secrets
import time

import altair as alt
import streamlit as st

import batch
import container
import rsa_core
import visual

SERIES_COLOR = "#257de0"
# Warna tetap per mode (slot kategori 1 dan 2), tidak bergantung urutan data
MODE_COLORS = {"RSA murni": "#257de0", "Hibrid": "#f47230"}

st.set_page_config(page_title="Aplikasi Enkripsi RSA", page_icon=":material/lock:", layout="wide")

for name in ("priv", "pub", "block_ms"):
    st.session_state.setdefault(name, None)
# True jika kunci aktif dibuat dari password: dekripsi akan meminta password lagi
st.session_state.setdefault("pw_key", False)


# ---------------------------------------------------------------------------
# Utilitas
# ---------------------------------------------------------------------------

def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.2f} {unit}"
        n /= 1024


def fmt_int(x: int, head: int = 30, tail: int = 10) -> str:
    s = str(x)
    if len(s) <= head + tail + 3:
        return s
    return f"{s[:head]}…{s[-tail:]}  ({len(s)} digit)"


def set_key(key: rsa_core.PublicKey | rsa_core.PrivateKey, from_password: bool = False) -> None:
    st.session_state.pw_key = from_password
    if isinstance(key, rsa_core.PrivateKey):
        st.session_state.priv = key
        st.session_state.pub = key.public_key
        # Ukur waktu dekripsi satu blok untuk memperkirakan lama mode RSA murni
        samples = [secrets.randbelow(key.n) for _ in range(5)]
        start = time.perf_counter()
        for c in samples:
            rsa_core.decrypt_int(c, key)
        st.session_state.block_ms = (time.perf_counter() - start) / len(samples) * 1000
    else:
        st.session_state.priv = None
        st.session_state.pub = key
        st.session_state.block_ms = None
    # Hasil lama tidak berlaku lagi untuk kunci baru
    for name in list(st.session_state.keys()):
        if name.endswith(("_enc", "_dec")):
            del st.session_state[name]


def require_pub() -> rsa_core.PublicKey | None:
    if st.session_state.pub is None:
        st.warning("Belum ada kunci. Buat atau muat kunci di tab **Kunci** terlebih dahulu.")
    return st.session_state.pub


def decrypt_password_input(prefix: str) -> str | None:
    """Field password di bagian dekripsi.

    Muncul jika kunci aktif dibuat dari password, atau jika belum ada kunci privat
    (misalnya hanya kunci publik yang dimuat). Mengembalikan None jika tidak perlu
    password, yaitu kunci privat acak sudah tersedia.
    """
    if st.session_state.priv is not None and not st.session_state.pw_key:
        return None
    return st.text_input(
        "Password kunci privat", type="password", key=f"{prefix}_dec_pw",
        help="Kunci privat dibuat ulang dari password ini, lalu dicocokkan dengan fingerprint di file.",
    )


def resolve_priv(blob: bytes, password: str | None) -> rsa_core.PrivateKey | None:
    """Mendapatkan kunci privat untuk mendekripsi `blob`."""
    if password is None:
        return st.session_state.priv
    if not password:
        st.warning(
            "Masukkan **password kunci privat**, atau muat file kunci privat di tab **Kunci**."
        )
        return None
    _, fingerprint = container.read_header(blob)
    pub = st.session_state.pub
    # Ukuran kunci tidak tersimpan di file: pakai ukuran kunci aktif jika cocok, selain itu coba semua
    sizes = [pub.bits] if pub is not None and pub.fingerprint() == fingerprint else [1024, 2048, 3072]
    with st.spinner("Membuat ulang kunci privat dari password…"):
        for bits in sizes:
            try:
                key = rsa_core.keypair_from_password(password, bits)
            except ValueError:
                break  # password terlalu pendek, pasti salah
            if key.fingerprint() == fingerprint:
                return key
    st.error("Password salah, atau file ini tidak dienkripsi dengan kunci dari password tersebut.")
    return None


def progress_callback(label: str):
    bar = st.progress(0.0, text=label)
    return bar, lambda frac: bar.progress(min(frac, 1.0), text=f"{label} {frac:.0%}")


def mode_selector(prefix: str, default: int, size: int) -> int:
    mode = st.radio(
        "Mode enkripsi",
        [container.MODE_PURE, container.MODE_HYBRID],
        index=0 if default == container.MODE_PURE else 1,
        format_func=container.MODE_NAMES.get,
        horizontal=True,
        key=f"{prefix}_mode",
    )
    pub = st.session_state.pub
    if pub is not None and mode == container.MODE_PURE:
        blocks = -(-size // pub.max_message_bytes)
        note = f"{blocks:,} blok RSA × {pub.max_message_bytes} byte."
        if st.session_state.block_ms:
            est = blocks * st.session_state.block_ms / 1000
            note += f" Perkiraan waktu dekripsi ±{est:,.0f} detik."
            if est > 60:
                st.warning(note + " Untuk file sebesar ini, mode hibrid jauh lebih cepat.")
                return mode
        st.caption(note)
    return mode


def show_analysis(original: bytes, ciphertext: bytes) -> None:
    """Membandingkan statistik byte data asli dengan ciphertext."""
    with st.expander("Analisis ciphertext", expanded=True):
        c1, c2 = st.columns(2)
        for col, title, data in ((c1, "Data asli", original), (c2, "Ciphertext", ciphertext)):
            with col:
                st.markdown(f"**{title}**")
                st.metric("Entropi (bit/byte, maksimal 8)", f"{visual.entropy(data):.4f}")
                st.caption("Sebaran nilai byte (0–255)")
                st.bar_chart(visual.byte_histogram(data), x="Nilai byte", y="Frekuensi", color=SERIES_COLOR, height=220)
                st.caption("64 byte pertama")
                st.code(visual.hexdump(data), language=None)
        st.caption(
            "Ciphertext yang baik memiliki histogram rata dan entropi mendekati 8: "
            "pola dari data asli tidak lagi terlihat."
        )


def show_enc_result(res: container.SealResult, original_size: int, out_name: str) -> None:
    m1, m2, m3 = st.columns(3)
    m1.metric("Ukuran asli", fmt_bytes(original_size))
    m2.metric("Ukuran terenkripsi", fmt_bytes(len(res.blob)))
    m3.metric("Waktu enkripsi", f"{res.seconds:.3f} s")
    st.download_button(
        "Unduh file terenkripsi", res.blob, file_name=out_name, mime="application/octet-stream", type="primary"
    )


def show_dec_status(res: container.OpenResult) -> None:
    m1, m2, m3 = st.columns(3)
    m1.metric("Mode", container.MODE_NAMES[res.mode].split(" (")[0])
    m2.metric("Ukuran hasil", fmt_bytes(len(res.data)))
    m3.metric("Waktu dekripsi", f"{res.seconds:.3f} s")
    digest = container.sha256_hex(res.data)
    if res.sha256_ok:
        st.success(f"Hasil dekripsi identik dengan file asli (SHA-256 cocok).\n\n`{digest}`")
    else:
        st.error(f"SHA-256 tidak cocok! Asli: `{res.meta['sha256']}`, hasil: `{digest}`")


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("Enkripsi RSA")
    st.caption("Tugas Kriptografi: RSA dari nol untuk teks, gambar, suara, video, dan dokumen.")
    st.subheader("Kunci aktif")
    if st.session_state.pub is None:
        st.info("Belum ada kunci.")
    else:
        pub = st.session_state.pub
        st.write(f"**{pub.bits} bit**, fingerprint `{pub.fingerprint().hex()}`")
        if st.session_state.pw_key:
            st.write("Kunci privat: **dari password** (diminta saat dekripsi)")
        else:
            st.write("Kunci privat: " + ("tersedia" if st.session_state.priv else "**tidak ada** (dekripsi butuh password)"))
    st.subheader("Mode enkripsi")
    st.markdown(
        "- **RSA murni**: data dipecah per blok, tiap blok dienkripsi `c = mᵉ mod n`. "
        "Murni RSA, tetapi lambat untuk file besar.\n"
        "- **Hibrid**: file dienkripsi AES-256-GCM dengan kunci sesi acak, "
        "kunci sesinya dienkripsi dengan RSA. Cepat, dipakai di TLS/PGP."
    )


tab_key, tab_text, tab_img, tab_audio, tab_video, tab_doc, tab_batch = st.tabs(
    [":material/key: Kunci", ":material/notes: Teks", ":material/image: Gambar",
     ":material/music_note: Suara", ":material/movie: Video", ":material/description: Dokumen",
     ":material/science: Uji Batch"]
)

# ---------------------------------------------------------------------------
# Tab Kunci
# ---------------------------------------------------------------------------

with tab_key:
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Bangkitkan kunci baru")
        bits = st.selectbox(
            "Ukuran kunci (bit)", [1024, 2048, 3072], index=1,
            help="2048 bit adalah standar minimum saat ini. 1024 lebih cepat untuk demo mode RSA murni.",
        )
        method = st.radio(
            "Metode", ["Acak", "Dari password"], horizontal=True,
            help="**Acak**: p dan q dipilih acak oleh komputer, kunci harus disimpan sebagai file.  \n"
                 "**Dari password**: p dan q diturunkan dari password. Password yang sama selalu "
                 "menghasilkan pasangan kunci yang sama, jadi kunci privat bisa dibuat ulang kapan saja.",
        )
        if method == "Acak":
            if st.button("Bangkitkan kunci", type="primary"):
                with st.spinner("Mencari bilangan prima p dan q (Miller-Rabin)…"):
                    start = time.perf_counter()
                    set_key(rsa_core.generate_keypair(bits))
                    st.session_state.keygen_s = time.perf_counter() - start
                st.toast(f"Kunci {bits} bit berhasil dibuat dalam {st.session_state.keygen_s:.2f} detik")
                st.rerun()
        else:
            st.caption(
                "password → scrypt → seed → generator deterministik → p, q → n, φ(n), e, d. "
                "Ingat juga ukuran kuncinya: password sama dengan ukuran berbeda menghasilkan kunci berbeda."
            )
            with st.form("pw_form", border=False):
                pw = st.text_input("Password", type="password")
                pw2 = st.text_input("Ulangi password", type="password")
                submitted = st.form_submit_button("Buat kunci dari password", type="primary")
            if submitted:
                if pw != pw2:
                    st.error("Password dan ulangan password tidak sama.")
                elif len(pw) < rsa_core.MIN_PASSWORD_LEN:
                    st.error(f"Password minimal {rsa_core.MIN_PASSWORD_LEN} karakter.")
                else:
                    with st.spinner("Menurunkan seed dari password lalu mencari p dan q…"):
                        start = time.perf_counter()
                        set_key(rsa_core.keypair_from_password(pw, bits), from_password=True)
                        st.session_state.keygen_s = time.perf_counter() - start
                    st.toast(f"Kunci {bits} bit dari password dibuat dalam {st.session_state.keygen_s:.2f} detik")
                    st.rerun()
            st.warning(
                "Siapa pun yang tahu atau berhasil menebak password bisa membuat ulang kunci privat Anda. "
                "Gunakan password panjang dan tidak mudah ditebak.",
                icon=":material/warning:",
            )
    with c2:
        st.subheader("Muat kunci dari file")

        def _load_uploaded_key():
            f = st.session_state.key_upload
            if f is None:
                return
            try:
                set_key(rsa_core.load_key(f.getvalue().decode()))
                st.session_state.key_error = None
            except (ValueError, UnicodeDecodeError) as exc:
                st.session_state.key_error = str(exc)

        st.file_uploader(
            "File kunci publik atau privat (.json)", type=["json"], key="key_upload", on_change=_load_uploaded_key
        )
        if st.session_state.get("key_error"):
            st.error(st.session_state.key_error)

    priv, pub = st.session_state.priv, st.session_state.pub
    if pub is not None:
        st.divider()
        st.subheader(f"Parameter kunci ({pub.bits} bit)")
        if priv is not None:
            rows = [
                ("p (prima)", priv.p),
                ("q (prima)", priv.q),
                ("n = p × q", priv.n),
                ("φ(n) = (p − 1)(q − 1)", priv.phi),
                ("e (eksponen publik)", priv.e),
                ("d = e⁻¹ mod φ(n)", priv.d),
            ]
        else:
            rows = [("n", pub.n), ("e (eksponen publik)", pub.e)]
        st.table({"Parameter": [r[0] for r in rows], "Nilai": [fmt_int(r[1]) for r in rows]})

        if priv is not None:
            st.markdown("**Verifikasi**")
            checks = [
                ("p prima (Miller-Rabin, 40 ronde)", rsa_core.is_probable_prime(priv.p)),
                ("q prima (Miller-Rabin, 40 ronde)", rsa_core.is_probable_prime(priv.q)),
                ("n = p × q", priv.p * priv.q == priv.n),
                ("gcd(e, φ(n)) = 1", rsa_core.gcd(priv.e, priv.phi) == 1),
                ("e × d mod φ(n) = 1", (priv.e * priv.d) % priv.phi == 1),
            ]
            for label, ok in checks:
                st.markdown(f"{':material/check_circle:' if ok else ':material/cancel:'} {label}")

            with st.expander("Nilai lengkap"):
                for label, value in rows:
                    st.markdown(f"**{label}**")
                    st.code(str(value), language=None, wrap_lines=True)

        d1, d2 = st.columns(2)
        d1.download_button(
            "Unduh kunci publik", pub.to_json(), file_name=f"rsa_{pub.bits}_public.json", mime="application/json",
            help="Boleh dibagikan. Dipakai orang lain untuk mengenkripsi file untuk Anda.",
        )
        if st.session_state.pw_key:
            d2.caption("Kunci privat tidak perlu diunduh: cukup ingat password dan ukuran kuncinya.")
        elif priv is not None:
            d2.download_button(
                "Unduh kunci privat", priv.to_json(), file_name=f"rsa_{pub.bits}_private.json",
                mime="application/json", help="Rahasiakan! Siapa pun yang memilikinya bisa mendekripsi.",
            )

# ---------------------------------------------------------------------------
# Tab Teks
# ---------------------------------------------------------------------------

with tab_text:
    st.subheader("Enkripsi teks")
    text = st.text_area("Plaintext", "Halo, ini pesan rahasia untuk tugas kriptografi RSA.", height=120)
    data = text.encode("utf-8")
    mode = mode_selector("text", container.MODE_PURE, len(data))
    if st.button("Enkripsi teks", type="primary", disabled=not text) and (pub := require_pub()):
        res = container.seal(data, "pesan.txt", "text/plain", pub, mode)
        st.session_state.text_enc = (text, res)

    if (stored := st.session_state.get("text_enc")) and stored[0] == text:
        res = stored[1]
        st.markdown("**Ciphertext (Base64)**, salin teks ini ke bagian dekripsi:")
        st.code(base64.b64encode(res.blob).decode(), language=None, wrap_lines=True)
        show_enc_result(res, len(data), "pesan.txt.rsaenc")
        show_analysis(data, res.ciphertext)

    if st.session_state.pub is not None and text:
        pub = st.session_state.pub
        with st.expander("Perhitungan RSA langkah demi langkah (satu blok)"):
            k = pub.size_bytes
            chunk = data[: pub.max_message_bytes]
            em = rsa_core.pad(chunk, k)
            m = int.from_bytes(em, "big")
            c = rsa_core.encrypt_int(m, pub)
            st.markdown(
                f"Kunci {pub.bits} bit → satu blok = **k = {k} byte**, data maksimal per blok "
                f"**{pub.max_message_bytes} byte** (k − 11 untuk padding). "
                "Padding acak dibuat ulang, jadi angka di sini berbeda dari ciphertext di atas."
            )
            st.markdown(f"**1. Potongan plaintext** ({len(chunk)} byte): `{chunk.decode('utf-8', 'replace')}`")
            st.markdown("**2. Padding PKCS#1 v1.5**: `00 02 [byte acak bukan nol] 00 [plaintext]`")
            st.code(em.hex(" "), language=None, wrap_lines=True)
            st.markdown("**3. Ubah ke bilangan bulat m**")
            st.code(f"m = {m}", language=None, wrap_lines=True)
            st.markdown("**4. Enkripsi: c = mᵉ mod n**")
            st.code(f"c = {m} ^ {pub.e} mod n\n  = {c}", language=None, wrap_lines=True)
            if (priv := st.session_state.priv) is not None:
                m2 = rsa_core.decrypt_int(c, priv)
                st.markdown("**5. Dekripsi: m = cᵈ mod n** (dihitung dengan CRT)")
                st.code(f"m = {m2}", language=None, wrap_lines=True)
                recovered = rsa_core.unpad(m2.to_bytes(k, "big"), k)
                st.markdown(
                    f"**6. Buang padding** → `{recovered.decode('utf-8', 'replace')}` "
                    f"{'(sama dengan aslinya)' if recovered == chunk else '(BERBEDA!)'}"
                )

    st.divider()
    st.subheader("Dekripsi teks")
    cipher_b64 = st.text_area("Ciphertext (Base64)", height=120, key="text_cipher_in")
    text_pw = decrypt_password_input("text")
    if st.button("Dekripsi teks", type="primary", disabled=not cipher_b64.strip()):
        st.session_state.text_dec = None
        try:
            blob = base64.b64decode(cipher_b64.strip(), validate=True)
            if priv := resolve_priv(blob, text_pw):
                st.session_state.text_dec = (cipher_b64, container.open_(blob, priv))
        except (ValueError, binascii.Error) as exc:
            st.session_state.text_dec = None
            st.error(f"Gagal mendekripsi: {exc}")

    if (stored := st.session_state.get("text_dec")) and stored[0] == cipher_b64:
        res = stored[1]
        st.markdown("**Plaintext hasil dekripsi**")
        st.code(res.data.decode("utf-8", "replace"), language=None, wrap_lines=True)
        show_dec_status(res)


# ---------------------------------------------------------------------------
# Tab media (gambar, suara, video, dokumen)
# ---------------------------------------------------------------------------

def media_tab(kind: str, label: str, types: list[str], default_mode: int,
              show_original, show_cipher, show_decrypted) -> None:
    st.subheader(f"Enkripsi {label}")
    f = st.file_uploader(f"Pilih file {label}", type=types, key=f"{kind}_up")
    if f is not None:
        data = f.getvalue()
        mode = mode_selector(kind, default_mode, len(data))
        if st.button(f"Enkripsi {label}", type="primary", key=f"{kind}_enc_btn") and (pub := require_pub()):
            bar, cb = progress_callback("Mengenkripsi…")
            res = container.seal(data, f.name, f.type or "application/octet-stream", pub, mode, cb)
            bar.empty()
            st.session_state[f"{kind}_enc"] = (f.file_id, res)

        stored = st.session_state.get(f"{kind}_enc")
        res = stored[1] if stored and stored[0] == f.file_id else None

        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Asli**")
            show_original(data, f.type)
        with c2:
            st.markdown("**Terenkripsi**")
            if res is None:
                st.caption("Tekan tombol enkripsi untuk melihat hasilnya.")
            else:
                show_cipher(data, res.ciphertext)
        if res is not None:
            show_enc_result(res, len(data), f"{f.name}.rsaenc")
            show_analysis(data, res.ciphertext)

    st.divider()
    st.subheader(f"Dekripsi {label}")
    g = st.file_uploader("Pilih file terenkripsi (.rsaenc)", type=["rsaenc"], key=f"{kind}_dec_up")
    if g is not None:
        pw = decrypt_password_input(kind)
        if st.button(f"Dekripsi {label}", type="primary", key=f"{kind}_dec_btn"):
            st.session_state[f"{kind}_dec"] = None
            try:
                if priv := resolve_priv(g.getvalue(), pw):
                    bar, cb = progress_callback("Mendekripsi…")
                    try:
                        st.session_state[f"{kind}_dec"] = (g.file_id, container.open_(g.getvalue(), priv, cb))
                    finally:
                        bar.empty()
            except ValueError as exc:
                st.error(f"Gagal mendekripsi: {exc}")

        stored = st.session_state.get(f"{kind}_dec")
        if stored and stored[0] == g.file_id:
            res = stored[1]
            show_dec_status(res)
            show_decrypted(res.data, res.meta.get("mime"))
            st.download_button(
                f"Unduh {res.meta['name']}", res.data, file_name=res.meta["name"],
                mime=res.meta.get("mime"), key=f"{kind}_dl",
            )


def waveform_chart(df, caption: str) -> None:
    st.caption(caption)
    st.line_chart(df, x="Waktu (detik)", y="Amplitudo", color=SERIES_COLOR, height=180)


# --- Gambar ---

def image_original(data: bytes, mime: str | None) -> None:
    size = visual.image_size(data)
    st.image(data, width="stretch")
    if size:
        st.caption(f"{size[0]} × {size[1]} piksel, {fmt_bytes(len(data))}")


def image_cipher(data: bytes, ciphertext: bytes) -> None:
    size = visual.image_size(data) or (1, 1)
    st.image(visual.noise_image(ciphertext, size), width="stretch")
    st.caption("Byte ciphertext ditampilkan sebagai piksel RGB (rasio sisi sama dengan gambar asli).")


def image_decrypted(data: bytes, mime: str | None) -> None:
    st.image(data, width=visual.DISPLAY_WIDTH)


# --- Suara ---

def audio_original(data: bytes, mime: str | None) -> None:
    st.audio(data, format=mime or "audio/wav")
    if (wf := visual.wav_waveform(data)) is not None:
        waveform_chart(wf, "Bentuk gelombang asli (kanal pertama)")
    else:
        st.caption("Grafik gelombang hanya tersedia untuk file WAV.")


def audio_cipher(data: bytes, ciphertext: bytes) -> None:
    params = visual.wav_params(data)
    rate, channels = (params.framerate, params.nchannels) if params else (44100, 1)
    wav_bytes, wf = visual.noise_wav(ciphertext, rate, channels)
    st.audio(wav_bytes, format="audio/wav")
    waveform_chart(wf, "Ciphertext diputar sebagai sampel audio 16-bit (volume diturunkan 75%)")


def audio_decrypted(data: bytes, mime: str | None) -> None:
    st.audio(data, format=mime or "audio/wav")


# --- Video ---

def video_original(data: bytes, mime: str | None) -> None:
    st.video(data, format=mime or "video/mp4")
    st.caption(fmt_bytes(len(data)))


def video_cipher(data: bytes, ciphertext: bytes) -> None:
    st.image(visual.noise_image(ciphertext, (16, 9)), width="stretch")
    st.caption(
        "Byte ciphertext ditampilkan sebagai piksel RGB. File terenkripsi tidak bisa diputar karena "
        "header kontainer video (mis. `ftyp` pada MP4) ikut teracak."
    )


def video_decrypted(data: bytes, mime: str | None) -> None:
    st.video(data, format=mime or "video/mp4")


# --- Dokumen ---

DOC_TYPES = ["pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "odt", "ods", "odp", "rtf", "txt", "csv", "md", "zip"]


def document_info(data: bytes) -> None:
    st.markdown(f"Format terdeteksi: **{visual.detect_format(data)}**")
    st.caption(f"Tanda tangan file (8 byte pertama): `{data[:8].hex(' ')}`, {fmt_bytes(len(data))}")
    text = visual.document_text(data)
    if text:
        st.caption("Cuplikan isi dokumen")
        st.code(text, language=None, wrap_lines=True, height=240 if text.count("\n") > 10 else "content")
    elif data.startswith(b"%PDF-"):
        st.caption("Cuplikan teks tidak ditampilkan untuk PDF (isinya terkompresi).")


def document_original(data: bytes, mime: str | None) -> None:
    document_info(data)


def document_cipher(data: bytes, ciphertext: bytes) -> None:
    st.markdown(f"Format terdeteksi: **{visual.detect_format(ciphertext)}**")
    st.caption(f"8 byte pertama: `{ciphertext[:8].hex(' ')}`")
    st.image(visual.noise_image(ciphertext, (4, 3)), width="stretch")
    st.caption(
        "Tanda tangan file (mis. `%PDF-` pada PDF, `PK` pada DOCX/XLSX/PPTX) ikut teracak, "
        "sehingga aplikasi seperti Word atau pembaca PDF tidak bisa membukanya."
    )


def document_decrypted(data: bytes, mime: str | None) -> None:
    document_info(data)


with tab_img:
    media_tab("img", "gambar", ["png", "jpg", "jpeg", "bmp", "gif", "webp"], container.MODE_PURE,
              image_original, image_cipher, image_decrypted)

with tab_audio:
    media_tab("audio", "suara", ["wav", "mp3", "ogg", "flac", "m4a"], container.MODE_HYBRID,
              audio_original, audio_cipher, audio_decrypted)

with tab_video:
    media_tab("video", "video", ["mp4", "webm", "mov", "mkv"], container.MODE_HYBRID,
              video_original, video_cipher, video_decrypted)

with tab_doc:
    media_tab("doc", "dokumen", DOC_TYPES, container.MODE_HYBRID,
              document_original, document_cipher, document_decrypted)


# ---------------------------------------------------------------------------
# Tab Uji Batch
# ---------------------------------------------------------------------------

def batch_chart(df, y: str, title: str) -> alt.Chart:
    """Ukuran file vs waktu, skala logaritmik di kedua sumbu."""
    modes = [m for m in MODE_COLORS if m in set(df["Mode"])]
    base = alt.Chart(df, title=title).encode(
        x=alt.X("Ukuran (KB):Q", scale=alt.Scale(type="log"), title="Ukuran file asli (KB, skala log)"),
        y=alt.Y(f"{y}:Q", scale=alt.Scale(type="log"), title="Waktu (detik, skala log)"),
        color=alt.Color(
            "Mode:N", scale=alt.Scale(domain=modes, range=[MODE_COLORS[m] for m in modes]),
            legend=alt.Legend(orient="top", title=None),
        ),
        tooltip=[
            alt.Tooltip("File:N"), alt.Tooltip("Mode:N"),
            alt.Tooltip("Ukuran (KB):Q", format=",.1f"), alt.Tooltip(f"{y}:Q", format=",.4f"),
        ],
    )
    lines = base.mark_line(strokeWidth=2)
    points = base.mark_point(filled=True, size=64, opacity=1, stroke="white", strokeWidth=2)
    return (lines + points).properties(height=300)


def batch_discussion(df) -> None:
    """Ringkasan temuan otomatis untuk bahan pembahasan."""
    notes = []
    done = df[df["Waktu enkripsi (s)"].notna()]
    both = done.pivot_table(index="File", columns="Mode", values=["Waktu dekripsi (s)", "Ukuran asli (byte)"])
    if "Waktu dekripsi (s)" in both and {"RSA murni", "Hibrid"} <= set(both["Waktu dekripsi (s)"].columns):
        t = both["Waktu dekripsi (s)"].dropna()
        if not t.empty:
            name = both["Ukuran asli (byte)"]["RSA murni"].loc[t.index].idxmax()
            ratio = t.loc[name, "RSA murni"] / max(t.loc[name, "Hibrid"], 1e-9)
            notes.append(
                f"Pada file terbesar yang diuji kedua mode (**{name}**), dekripsi RSA murni "
                f"**{ratio:,.0f}× lebih lambat** daripada hibrid."
            )
    pure = done[(done["Mode"] == "RSA murni") & done["Waktu dekripsi (s)"].notna()]
    if len(pure) >= 2:
        ratio = (pure["Waktu dekripsi (s)"] / pure["Waktu enkripsi (s)"]).median()
        notes.append(
            f"Pada RSA murni, dekripsi rata-rata **{ratio:,.0f}× lebih lambat** daripada enkripsi: "
            f"eksponen privat d sebesar ukuran kunci, sedangkan e hanya 65537."
        )
    for mode, group in done.groupby("Mode"):
        big = group.loc[group["Ukuran asli (byte)"].idxmax()]
        notes.append(
            f"Overhead {mode} pada file terbesar ({big['File']}): **{big['Overhead (%)']:.2f}%**."
        )
    if "Entropi ciphertext" in done and not done.empty:
        notes.append(
            f"Entropi ciphertext berkisar **{done['Entropi ciphertext'].min():.4f}–"
            f"{done['Entropi ciphertext'].max():.4f}** bit/byte (maksimal 8), "
            f"dari entropi asli {done['Entropi asli'].min():.2f}–{done['Entropi asli'].max():.2f}."
        )
    if notes:
        st.markdown("**Temuan otomatis**\n\n" + "\n".join(f"- {n}" for n in notes))
    st.caption(
        "Overhead file kecil terlihat besar karena file .rsaenc juga menyimpan header (17 byte) dan "
        "metadata terenkripsi (nama file, tipe, ukuran, SHA-256). Pada RSA murni, setiap blok "
        "data k − 11 byte menjadi k byte ciphertext, sehingga overhead mendekati 11/(k − 11). "
        "Waktu dekripsi hibrid hampir datar untuk file kecil karena didominasi satu operasi RSA "
        "(membuka kunci sesi AES); AES sendiri sangat cepat."
    )


@st.cache_data(show_spinner=False)
def cached_test_files(preset: str) -> list[batch.BatchFile]:
    return batch.generate_test_files(batch.PRESETS[preset])


@st.cache_data(show_spinner=False)
def cached_plaintext_zip(preset: str) -> bytes:
    return batch.plaintext_zip(cached_test_files(preset))


with tab_batch:
    st.subheader("Uji batch: enkripsi hingga 10 file sekaligus")
    st.caption(
        "Setiap file dienkripsi lalu didekripsi kembali dengan kunci aktif. Waktu, ukuran, overhead, "
        "entropi, dan kecocokan SHA-256 dicatat untuk membandingkan pengaruh ukuran file dan mode enkripsi."
    )
    source = st.radio("Sumber file", ["File uji otomatis", "Upload file sendiri"], horizontal=True, key="batch_src")

    files: list[batch.BatchFile] = []
    if source == "File uji otomatis":
        preset = st.selectbox("Rangkaian ukuran", list(batch.PRESETS), key="batch_preset")
        sizes = batch.PRESETS[preset]
        st.caption(
            "10 file teks (.txt) dibuat otomatis dengan ukuran: "
            + ", ".join(batch.size_label(kb * batch.KB) for kb in sizes)
            + ". Isinya sama setiap kali dibuat, sehingga percobaan bisa diulang."
        )
        files = cached_test_files(preset)
        st.download_button(
            "Unduh 10 file plaintext uji (ZIP)", cached_plaintext_zip(preset),
            file_name="plaintext_uji_batch.zip", mime="application/zip", key="batch_plain_pre",
            help="File asli sebelum dienkripsi, untuk diperiksa atau dipakai di aplikasi lain.",
        )
    else:
        uploads = st.file_uploader(
            f"Pilih hingga {batch.MAX_FILES} file (jenis apa saja)", accept_multiple_files=True, key="batch_up"
        )
        if len(uploads) > batch.MAX_FILES:
            st.warning(f"{len(uploads)} file dipilih; hanya {batch.MAX_FILES} file pertama yang diuji.")
        files = [
            batch.BatchFile(u.name, u.getvalue(), u.type or "application/octet-stream")
            for u in uploads[: batch.MAX_FILES]
        ]
        if files:
            st.caption(
                "Ukuran: " + ", ".join(f"{f.name} ({fmt_bytes(len(f.data))})" for f in files)
            )

    modes = st.pills(
        "Mode yang diuji", [container.MODE_PURE, container.MODE_HYBRID],
        default=[container.MODE_PURE, container.MODE_HYBRID], selection_mode="multi",
        format_func=batch.MODE_SHORT.get, key="batch_modes",
    )
    modes = sorted(modes)

    pure_limit = None
    if container.MODE_PURE in modes:
        limit_mb = st.number_input(
            "Batas ukuran file untuk RSA murni (MB)", min_value=0.01, max_value=100.0, value=1.0, step=0.5,
            key="batch_limit",
            help="File yang lebih besar dilewati untuk mode RSA murni karena dekripsinya sangat lambat. "
                 "Mode hibrid tetap menguji semua file.",
        )
        pure_limit = int(limit_mb * 1024 * 1024)

    repeat = st.number_input(
        "Ulangi setiap pengukuran (diambil median)", min_value=1, max_value=10, value=1, key="batch_repeat",
        help="Pengulangan mengurangi gangguan dari proses lain di komputer. Waktu total ikut berlipat.",
    )
    measure_dec = st.checkbox("Ukur juga dekripsi dan cek SHA-256", value=True, key="batch_measure_dec")
    batch_pw = decrypt_password_input("batch") if measure_dec else None

    pub = st.session_state.pub
    if pub is not None and files and container.MODE_PURE in modes and st.session_state.block_ms:
        est = sum(
            batch.estimate_seconds(len(f.data), container.MODE_PURE, pub, st.session_state.block_ms)
            for f in files if pure_limit is None or len(f.data) <= pure_limit
        ) * repeat
        if measure_dec:
            msg = f"Perkiraan lama dekripsi RSA murni untuk semua file: ±{est:,.0f} detik."
            (st.warning if est > 120 else st.caption)(
                msg + (" Turunkan batas ukuran atau pakai kunci 1024 bit agar lebih cepat." if est > 120 else "")
            )

    if st.button("Jalankan uji batch", type="primary", disabled=not files or not modes, key="batch_run") \
            and (pub := require_pub()):
        priv = None
        ok = True
        if measure_dec:
            header = container.MAGIC + bytes([container.MODE_PURE]) + pub.fingerprint()
            priv = resolve_priv(header, batch_pw)
            ok = priv is not None
        if ok:
            bar = st.progress(0.0, text="Memulai…")
            try:
                df, blobs = batch.run(
                    files, modes, pub, priv, pure_limit, int(repeat),
                    lambda frac, label: bar.progress(min(frac, 1.0), text=f"{label} ({frac:.0%})"),
                )
            finally:
                bar.empty()
            csv = batch.to_csv(df)
            st.session_state.batch_enc = (
                df, csv, batch.plaintext_zip(files), batch.encrypted_zip(blobs, csv)
            )

    if stored := st.session_state.get("batch_enc"):
        df, csv, plain_zip, enc_zip = stored
        st.divider()
        st.subheader("Hasil uji")
        done = df[df["Waktu enkripsi (s)"].notna()].copy()
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("File diuji", df["File"].nunique())
        m2.metric("Total waktu enkripsi", f"{done['Waktu enkripsi (s)'].sum():.3f} s")
        if done["Waktu dekripsi (s)"].notna().any():
            m3.metric("Total waktu dekripsi", f"{done['Waktu dekripsi (s)'].sum():.3f} s")
            n_ok = int(done["SHA-256 cocok"].fillna(False).astype(bool).sum())
            m4.metric("SHA-256 cocok", f"{n_ok} / {len(done)}")
        skipped = df["Status"].str.startswith("Dilewati").sum()
        if skipped:
            st.info(f"{skipped} pengujian RSA murni dilewati karena file melebihi batas ukuran.")
        if not done.empty and not done["SHA-256 cocok"].dropna().all():
            st.error("Ada file yang hasil dekripsinya tidak identik dengan aslinya. Lihat kolom Status.")

        done["Ukuran (KB)"] = done["Ukuran asli (byte)"] / batch.KB
        c1, c2 = st.columns(2)
        c1.altair_chart(batch_chart(done, "Waktu enkripsi (s)", "Waktu enkripsi"), width="stretch")
        if done["Waktu dekripsi (s)"].notna().any():
            c2.altair_chart(
                batch_chart(done[done["Waktu dekripsi (s)"].notna()], "Waktu dekripsi (s)", "Waktu dekripsi"),
                width="stretch",
            )
        st.caption(
            "Kedua sumbu memakai skala logaritmik. Garis yang naik dengan kemiringan 45° berarti waktu "
            "bertambah sebanding (linear) dengan ukuran file."
        )

        st.dataframe(
            df, hide_index=True, width="stretch",
            column_config={
                "Ukuran asli (byte)": st.column_config.NumberColumn(format="localized"),
                "Ukuran terenkripsi (byte)": st.column_config.NumberColumn(format="localized"),
                "Overhead (%)": st.column_config.NumberColumn(format="%.2f"),
                "Waktu enkripsi (s)": st.column_config.NumberColumn(format="%.4f"),
                "Waktu dekripsi (s)": st.column_config.NumberColumn(format="%.4f"),
                "Kecepatan enkripsi (KB/s)": st.column_config.NumberColumn(format="%.1f"),
                "Kecepatan dekripsi (KB/s)": st.column_config.NumberColumn(format="%.1f"),
                "Entropi asli": st.column_config.NumberColumn(format="%.4f"),
                "Entropi ciphertext": st.column_config.NumberColumn(format="%.4f"),
            },
        )
        batch_discussion(df)

        d1, d2, d3 = st.columns(3)
        d1.download_button(
            "Unduh tabel hasil (CSV)", csv, file_name="hasil_uji_batch.csv", mime="text/csv", type="primary",
            help="Pemisah titik koma dan koma desimal, langsung terbaca di Excel berbahasa Indonesia.",
        )
        d2.download_button(
            "Unduh file plaintext (ZIP)", plain_zip, file_name="plaintext_uji_batch.zip",
            mime="application/zip", help="File asli yang diuji, sebelum dienkripsi.",
        )
        d3.download_button(
            "Unduh file terenkripsi (ZIP)", enc_zip, file_name="terenkripsi_uji_batch.zip",
            mime="application/zip", help="Semua file .rsaenc ditambah tabel CSV.",
        )
