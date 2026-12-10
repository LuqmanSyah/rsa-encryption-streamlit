# Aplikasi Enkripsi RSA (Teks, Gambar, Suara, Video, Dokumen)

Tugas Kriptografi: aplikasi Streamlit untuk mengenkripsi dan mendekripsi teks,
gambar, suara, video, dan dokumen (PDF, Word, Excel, PowerPoint, dll.) dengan algoritma RSA yang **diimplementasikan sendiri dari nol**.

![Enkripsi gambar: gambar asli, ciphertext sebagai noise, dan analisis entropi](docs/screenshots/3-gambar.png)

## Tampilan

**Pembangkitan kunci**: parameter p, q, n, φ(n), e, d beserta verifikasinya.

![Tab Kunci](docs/screenshots/1-kunci.png)

**Enkripsi teks**: ciphertext Base64, histogram byte, dan entropi sebelum/sesudah enkripsi.

![Tab Teks](docs/screenshots/2-teks.png)

**Enkripsi dan dekripsi dokumen**: format DOCX dikenali dari tanda tangan `PK`. Setelah
dienkripsi formatnya tidak dikenali lagi, dan setelah didekripsi file kembali identik (SHA-256 cocok).

![Tab Dokumen](docs/screenshots/4-dokumen.png)

## Menjalankan

```bash
python -m venv .venv            # atau: uv venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Buka http://localhost:8501. Alur pemakaian:

1. Tab **Kunci**: bangkitkan pasangan kunci secara **acak** atau **dari password**
   (atau muat dari file `.json`)
2. Tab **Teks / Gambar / Suara / Video / Dokumen**: unggah file, pilih mode, tekan **Enkripsi**,
   lalu unduh file `.rsaenc`
3. Di bagian **Dekripsi** pada tab yang sama: unggah file `.rsaenc` untuk mengembalikannya.
   Aplikasi membandingkan SHA-256 untuk membuktikan hasilnya identik dengan file asli.

Contoh file untuk demo ada di folder `contoh/`. `gambar.bmp` paling bagus untuk
memperlihatkan perubahan entropi karena formatnya tidak terkompresi. `dokumen.pdf` dan
`dokumen.docx` memperlihatkan bahwa tanda tangan file (`%PDF-`, `PK`) ikut teracak sehingga
dokumen terenkripsi tidak bisa dibuka oleh Word atau pembaca PDF.

Jalankan tes: `pytest -q tests`

## Struktur

| File | Isi |
|---|---|
| `rsa_core.py` | RSA dari nol: square-and-multiply, Euclid diperluas, Miller-Rabin, pembangkitan kunci, dekripsi CRT, padding PKCS#1 v1.5, enkripsi per blok |
| `hybrid.py` | Mode hibrid: isi file dienkripsi AES-256-GCM, kunci sesinya dienkripsi dengan RSA |
| `container.py` | Format file `.rsaenc` (header, mode, fingerprint kunci, metadata terenkripsi) |
| `batch.py` | Uji batch: membuat file uji berjenjang, mengenkripsi/mendekripsi hingga 10 file sekaligus, tabel hasil, CSV, dan ZIP |
| `visual.py` | Visualisasi ciphertext sebagai gambar/suara, histogram byte, entropi, hexdump, deteksi format dokumen dan cuplikan teks DOCX/XLSX/PPTX |
| `app.py` | Antarmuka Streamlit |
| `tests/test_rsa.py` | Pengujian unit |

## Cara kerja RSA

**Pembangkitan kunci**
1. Bangkitkan dua bilangan prima acak `p` dan `q` (uji Miller-Rabin, 40 ronde)
2. `n = p × q`, `φ(n) = (p − 1)(q − 1)`
3. `e = 65537`, dengan syarat `gcd(e, φ(n)) = 1`
4. `d = e⁻¹ mod φ(n)` (algoritma Euclid diperluas)

Kunci publik = `(n, e)`, kunci privat = `(n, d)`.

**Kunci dari password**: alih-alih memakai bilangan acak dari sistem operasi, `p` dan `q`
dicari memakai generator deterministik yang diberi seed dari password:

```
password --scrypt--> seed 256 bit --SHA-256(seed || counter)--> p, q --> n, φ(n), e, d
```

Password yang sama dengan ukuran kunci yang sama selalu menghasilkan pasangan kunci yang sama,
sehingga kunci privat bisa dibuat ulang tanpa menyimpan file. Saat dekripsi, aplikasi meminta password,
membuat ulang kunci privatnya, lalu mencocokkan fingerprint kunci dengan fingerprint di header file
`.rsaenc`. Jika tidak cocok, password dianggap salah. Password tetap satu untuk sepasang
kunci, karena kunci publik dan privat saling terikat secara matematis (`d = e⁻¹ mod φ(n)`).

**Enkripsi / dekripsi**: `c = mᵉ mod n` dan `m = cᵈ mod n`. Dekripsi memakai
Chinese Remainder Theorem (CRT) sehingga sekitar 3–4x lebih cepat, dengan hasil yang sama.

**Padding**: setiap blok diberi padding PKCS#1 v1.5 (`00 02 [≥8 byte acak] 00 [data]`).
Tanpa padding, RSA bersifat deterministik: pesan yang sama selalu menghasilkan
ciphertext yang sama dan bisa ditebak.

## Dua mode enkripsi

| | RSA murni | Hibrid RSA + AES |
|---|---|---|
| Cara kerja | Data dipecah per blok (k − 11 byte), setiap blok dienkripsi RSA | File dienkripsi AES-256-GCM; hanya kunci sesi 32 byte yang dienkripsi RSA |
| Kecepatan dekripsi (kunci 2048 bit) | ±30 detik per MB | Instan |
| Ukuran hasil | ±5% lebih besar | Tambahan beberapa ratus byte |
| Integritas | Padding diperiksa | Tag GCM mendeteksi file yang diubah |

Mode hibrid adalah cara RSA dipakai di dunia nyata (TLS, PGP, S/MIME). AES diambil
dari library `pycryptodome`; seluruh bagian RSA ditulis sendiri.

## Uji batch (bahan penelitian)

Tab **Uji Batch** mengenkripsi lalu mendekripsi hingga 10 file sekaligus dengan ukuran berbeda,
untuk melihat pengaruh ukuran file terhadap kinerja RSA:

1. Muat atau buat kunci di tab **Kunci**.
2. Pilih sumber file: **file uji otomatis** (10 file teks berjenjang 1 KB – 1 MB atau 10 KB – 10 MB,
   isinya selalu sama sehingga percobaan bisa diulang) atau **upload file sendiri**.
3. Pilih mode yang diuji (RSA murni, hibrid, atau keduanya), batas ukuran untuk RSA murni
   (file yang lebih besar dilewati karena dekripsinya sangat lambat), dan jumlah pengulangan (median).
4. Tekan **Jalankan uji batch**.

Hasilnya: grafik ukuran file vs waktu enkripsi/dekripsi (skala log), tabel per file (ukuran asli dan
terenkripsi, overhead, waktu, kecepatan, entropi, kecocokan SHA-256), dan temuan otomatis. Tersedia tiga
unduhan: **CSV** (langsung terbaca di Excel berbahasa Indonesia), **ZIP plaintext** (file asli), dan
**ZIP terenkripsi** (semua file `.rsaenc`). File plaintext uji otomatis juga bisa diunduh sebelum uji dijalankan.

## Keterbatasan (untuk laporan)

- Aplikasi ini untuk pembelajaran. Implementasinya tidak *constant-time*, sehingga rentan
  terhadap serangan timing.
- Padding PKCS#1 v1.5 dipilih karena sederhana. Standar modern merekomendasikan OAEP,
  karena PKCS#1 v1.5 rentan terhadap serangan padding oracle (Bleichenbacher).
- Mode RSA murni lambat untuk file besar. Itulah alasan RSA di dunia nyata hanya
  dipakai untuk mengenkripsi kunci simetris.
- Kunci privat disimpan sebagai JSON tanpa kata sandi.
- Kunci dari password hanya sekuat password-nya. Salt-nya tetap (milik aplikasi), jadi
  penyerang bisa mencoba menebak password secara offline dan membandingkan hasilnya dengan
  kunci publik. scrypt memperlambat tebakan, tetapi password lemah tetap bisa ditebak.
