import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import container  # noqa: E402
import rsa_core  # noqa: E402
import visual  # noqa: E402

CONTOH = Path(__file__).resolve().parent.parent / "contoh"


@pytest.fixture(scope="module")
def key():
    return rsa_core.generate_keypair(1024)


def test_mod_pow_matches_builtin():
    for _ in range(200):
        b, e, m = secrets.randbits(512), secrets.randbits(512), secrets.randbits(512) | 1
        assert rsa_core.mod_pow(b, e, m) == pow(b, e, m)
    assert rsa_core.mod_pow(5, 0, 7) == 1
    assert rsa_core.mod_pow(5, 3, 1) == 0


def test_mod_inverse():
    assert rsa_core.mod_inverse(3, 11) == 4
    for _ in range(100):
        m = secrets.randbits(256) | 1
        a = secrets.randbelow(m)
        if rsa_core.gcd(a, m) == 1:
            assert (a * rsa_core.mod_inverse(a, m)) % m == 1
    with pytest.raises(ValueError):
        rsa_core.mod_inverse(6, 9)


def test_miller_rabin():
    primes = [2, 3, 5, 7919, 104729, 2**61 - 1, 2**127 - 1]
    composites = [0, 1, 4, 561, 1105, 1729, 2465, 104729 * 7919, (2**61 - 1) * (2**31 - 1)]
    # 561, 1105, 1729, 2465 adalah bilangan Carmichael (lolos uji Fermat)
    assert all(rsa_core.is_probable_prime(p) for p in primes)
    assert not any(rsa_core.is_probable_prime(c) for c in composites)


def test_keypair_properties(key):
    assert key.n.bit_length() == 1024
    assert key.p * key.q == key.n
    assert (key.e * key.d) % key.phi == 1


def test_crt_equals_plain(key):
    for _ in range(20):
        c = secrets.randbelow(key.n)
        assert rsa_core.decrypt_int(c, key) == rsa_core.decrypt_int_plain(c, key)


def test_textbook_example():
    # Contoh klasik: p=61, q=53, n=3233, e=17, d=2753
    k = rsa_core.PrivateKey(n=3233, e=17, d=2753, p=61, q=53)
    assert rsa_core.encrypt_int(65, k.public_key) == 2790
    assert rsa_core.decrypt_int(2790, k) == 65


def test_padding_is_randomized(key):
    pub = key.public_key
    a, b = rsa_core.encrypt_block(b"sama", pub), rsa_core.encrypt_block(b"sama", pub)
    assert a != b
    assert rsa_core.decrypt_block(a, key) == rsa_core.decrypt_block(b, key) == b"sama"


@pytest.mark.parametrize("size", [0, 1, 116, 117, 118, 5000])
def test_bytes_roundtrip(key, size):
    data = secrets.token_bytes(size)
    assert rsa_core.decrypt_bytes(rsa_core.encrypt_bytes(data, key.public_key), key) == data


@pytest.mark.parametrize("mode", [container.MODE_PURE, container.MODE_HYBRID])
def test_container_roundtrip(key, mode):
    data = secrets.token_bytes(20_000)
    sealed = container.seal(data, "foto.png", "image/png", key.public_key, mode)
    opened = container.open_(sealed.blob, key)
    assert opened.data == data
    assert opened.sha256_ok
    assert opened.meta["name"] == "foto.png"


def test_wrong_key_rejected(key):
    other = rsa_core.generate_keypair(1024)
    sealed = container.seal(b"rahasia", "a.txt", "text/plain", key.public_key, container.MODE_PURE)
    with pytest.raises(ValueError, match="kunci lain"):
        container.open_(sealed.blob, other)


def test_tampered_hybrid_rejected(key):
    sealed = container.seal(b"x" * 1000, "a.bin", "", key.public_key, container.MODE_HYBRID)
    tampered = bytearray(sealed.blob)
    tampered[-1] ^= 1
    with pytest.raises(ValueError, match="diubah atau rusak"):
        container.open_(bytes(tampered), key)


def test_key_json_roundtrip(key):
    assert rsa_core.load_key(key.to_json()) == key
    assert rsa_core.load_key(key.public_key.to_json()) == key.public_key


def test_detect_document_formats():
    assert visual.detect_format((CONTOH / "dokumen.pdf").read_bytes()) == "PDF (versi 1.4)"
    assert visual.detect_format((CONTOH / "dokumen.docx").read_bytes()) == "Microsoft Word (.docx)"
    assert visual.detect_format("halo dunia".encode()) == "Teks biasa"
    assert visual.detect_format(b"\xff\xfe\x00\x81" * 10).startswith("Tidak dikenali")


def test_docx_text_preview():
    text = visual.document_text((CONTOH / "dokumen.docx").read_bytes())
    assert text.splitlines()[0] == "Dokumen Rahasia"
    assert "Andi 85" in text


@pytest.mark.parametrize("name", ["dokumen.pdf", "dokumen.docx"])
@pytest.mark.parametrize("mode", [container.MODE_PURE, container.MODE_HYBRID])
def test_document_roundtrip(key, name, mode):
    data = (CONTOH / name).read_bytes()
    sealed = container.seal(data, name, "application/octet-stream", key.public_key, mode)
    # Ciphertext tidak lagi dikenali sebagai dokumen
    assert visual.detect_format(sealed.ciphertext).startswith("Tidak dikenali")
    opened = container.open_(sealed.blob, key)
    assert opened.data == data and opened.sha256_ok and opened.meta["name"] == name


# ---------------------------------------------------------------------------
# Kunci dari password
# ---------------------------------------------------------------------------

def test_password_key_deterministic():
    a = rsa_core.keypair_from_password("rahasia-kuliah", 1024)
    b = rsa_core.keypair_from_password("rahasia-kuliah", 1024)
    assert a == b
    assert a.bits == 1024
    assert rsa_core.is_probable_prime(a.p) and rsa_core.is_probable_prime(a.q)
    assert (a.e * a.d) % a.phi == 1


def test_password_key_differs_by_password_and_size():
    a = rsa_core.keypair_from_password("rahasia-kuliah", 1024)
    assert rsa_core.keypair_from_password("rahasia-kuliaH", 1024).n != a.n
    assert rsa_core.keypair_from_password("rahasia-kuliah", 2048).n != a.n


def test_password_key_roundtrip():
    key = rsa_core.keypair_from_password("rahasia-kuliah", 1024)
    data = b"pesan rahasia" * 50
    blob = rsa_core.encrypt_bytes(data, key.public_key)
    again = rsa_core.keypair_from_password("rahasia-kuliah", 1024)
    assert rsa_core.decrypt_bytes(blob, again) == data


def test_password_too_short():
    with pytest.raises(ValueError):
        rsa_core.keypair_from_password("pendek", 1024)


def test_batch_generated_sizes_and_deterministic():
    import batch

    files = batch.generate_test_files([1, 5, 20])
    assert [len(f.data) for f in files] == [1024, 5 * 1024, 20 * 1024]
    assert files[1].name == "uji_02_5KB.txt"
    assert batch.generate_test_files([5])[0].data == batch.make_text(5 * 1024, seed=1)
    assert visual.entropy(files[2].data) < 6  # teks, bukan data acak


def test_batch_run_both_modes(key):
    import batch

    files = batch.generate_test_files([1, 4]) + [batch.BatchFile("kosong.bin", b"")]
    df, blobs = batch.run(files, [container.MODE_PURE, container.MODE_HYBRID], key.public_key, key,
                          pure_limit=2 * 1024, repeat=2)
    assert len(df) == 6
    skipped = df[df["Status"].str.startswith("Dilewati")]
    assert list(skipped["File"]) == ["uji_02_4KB.txt"] and list(skipped["Mode"]) == ["RSA murni"]
    done = df[df["Status"] == "Berhasil"]
    assert len(done) == 5 and done["SHA-256 cocok"].all()
    assert len(blobs) == 5
    for name, blob in blobs.items():
        assert container.open_(blob, key).sha256_ok, name
    names = zipfile_names(batch.encrypted_zip(blobs, batch.to_csv(df)))
    assert "hasil_uji_batch.csv" in names and len(names) == 6
    import io
    import zipfile
    with zipfile.ZipFile(io.BytesIO(batch.plaintext_zip(files))) as z:
        assert z.namelist() == [f.name for f in files]
        assert z.read("uji_02_4KB.txt") == files[1].data


def test_batch_encrypt_only(key):
    import batch

    df, _ = batch.run(batch.generate_test_files([1]), [container.MODE_HYBRID], key.public_key, None)
    assert df.loc[0, "Status"] == "Hanya enkripsi" and df["Waktu dekripsi (s)"].isna().all()


def zipfile_names(data: bytes) -> list[str]:
    import io
    import zipfile

    return zipfile.ZipFile(io.BytesIO(data)).namelist()
