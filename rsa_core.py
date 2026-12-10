"""
Implementasi RSA dari nol (tanpa library kriptografi).

Isi modul:
- mod_pow            : perpangkatan modular (square-and-multiply)
- egcd / mod_inverse : algoritma Euclid diperluas untuk mencari invers modular
- is_probable_prime  : uji prima Miller-Rabin
- generate_keypair   : pembangkitan kunci RSA (p, q, n, phi, e, d)
- keypair_from_password : kunci RSA deterministik yang diturunkan dari password
- encrypt_int / decrypt_int : rumus inti RSA  c = m^e mod n,  m = c^d mod n
- pad / unpad        : padding PKCS#1 v1.5 (tipe 2) agar enkripsi tidak deterministik
- encrypt_bytes / decrypt_bytes : enkripsi data berukuran bebas, dipecah per blok
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from functools import cached_property

DEFAULT_E = 65537
PADDING_OVERHEAD = 11  # PKCS#1 v1.5: 0x00 0x02 + >=8 byte acak + 0x00


# ---------------------------------------------------------------------------
# Aritmetika dasar
# ---------------------------------------------------------------------------

def mod_pow(base: int, exp: int, mod: int) -> int:
    """Menghitung (base ** exp) % mod dengan metode square-and-multiply.

    Eksponen dibaca bit per bit dari kanan (LSB). Setiap langkah base
    dikuadratkan; jika bit eksponen bernilai 1, hasil dikalikan dengan base.
    Jumlah perkalian hanya sebanding dengan banyaknya bit eksponen, bukan
    nilai eksponennya, sehingga eksponen 2048-bit tetap bisa dihitung.
    """
    if mod == 1:
        return 0
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Euclid diperluas (iteratif): mengembalikan (g, x, y) dengan a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def gcd(a: int, b: int) -> int:
    return egcd(a, b)[0]


def mod_inverse(a: int, m: int) -> int:
    """Mencari x sehingga (a * x) % m == 1."""
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError(f"{a} tidak punya invers modulo {m} (gcd = {g})")
    return x % m


# ---------------------------------------------------------------------------
# Bilangan prima
# ---------------------------------------------------------------------------

def _sieve(limit: int) -> list[int]:
    is_p = bytearray([1]) * (limit + 1)
    is_p[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if is_p[i]:
            is_p[i * i :: i] = bytearray(len(is_p[i * i :: i]))
    return [i for i, v in enumerate(is_p) if v]


SMALL_PRIMES = _sieve(2000)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Uji prima Miller-Rabin.

    Tulis n - 1 = 2^s * d (d ganjil). Untuk basis acak a:
    n "lolos" jika a^d = 1 (mod n) atau a^(2^r * d) = -1 (mod n) untuk suatu r < s.
    Jika ada basis yang tidak lolos, n pasti komposit. Peluang komposit lolos
    semua ronde <= 4^-rounds.
    """
    if n < 2:
        return False
    # Saringan cepat dengan bilangan prima kecil
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # basis acak di [2, n-2]
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False  # saksi komposit ditemukan
    return True


def generate_prime(bits: int, randbits=secrets.randbits) -> int:
    """Membangkitkan bilangan prima acak tepat `bits` bit.

    `randbits` adalah sumber bilangan acak; default-nya CSPRNG sistem operasi.
    """
    if bits < 16:
        raise ValueError("Ukuran prima minimal 16 bit")
    while True:
        # Set 2 bit teratas agar p*q pasti memiliki 2*bits bit; set bit terbawah agar ganjil
        candidate = randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


# ---------------------------------------------------------------------------
# Kunci RSA
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_bytes(self) -> int:
        """k = panjang modulus dalam byte (= ukuran satu blok ciphertext)."""
        return (self.n.bit_length() + 7) // 8

    @property
    def max_message_bytes(self) -> int:
        """Data maksimal per blok setelah dikurangi padding."""
        return self.size_bytes - PADDING_OVERHEAD

    def fingerprint(self) -> bytes:
        """8 byte pertama SHA-256 dari (n, e), untuk mengenali pasangan kunci."""
        return hashlib.sha256(f"{self.n:x}:{self.e:x}".encode()).digest()[:8]

    def to_json(self) -> str:
        return json.dumps(
            {"type": "rsa-public", "bits": self.bits, "n": hex(self.n), "e": hex(self.e)},
            indent=2,
        )


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.n, self.e)

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def phi(self) -> int:
        return (self.p - 1) * (self.q - 1)

    # Parameter CRT (Chinese Remainder Theorem) untuk mempercepat dekripsi ~3-4x.
    # Disimpan (cached) agar tidak dihitung ulang di setiap blok.
    @cached_property
    def dp(self) -> int:
        return self.d % (self.p - 1)

    @cached_property
    def dq(self) -> int:
        return self.d % (self.q - 1)

    @cached_property
    def q_inv(self) -> int:
        return mod_inverse(self.q, self.p)

    def fingerprint(self) -> bytes:
        return self.public_key.fingerprint()

    def to_json(self) -> str:
        return json.dumps(
            {
                "type": "rsa-private",
                "bits": self.bits,
                "n": hex(self.n),
                "e": hex(self.e),
                "d": hex(self.d),
                "p": hex(self.p),
                "q": hex(self.q),
            },
            indent=2,
        )


def generate_keypair(bits: int = 2048, e: int = DEFAULT_E, randbits=secrets.randbits) -> PrivateKey:
    """Langkah pembangkitan kunci RSA:
    1. Pilih dua bilangan prima besar acak p dan q (p != q)
    2. n = p * q
    3. phi(n) = (p - 1)(q - 1)
    4. Pilih e dengan gcd(e, phi) = 1  (umumnya 65537)
    5. d = e^-1 mod phi(n)
    Kunci publik = (n, e), kunci privat = (n, d).
    """
    if bits < 512:
        raise ValueError("Ukuran kunci minimal 512 bit")
    half = bits // 2
    while True:
        p = generate_prime(half, randbits)
        q = generate_prime(bits - half, randbits)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = mod_inverse(e, phi)
        return PrivateKey(n=n, e=e, d=d, p=p, q=q)


# Salt tetap milik aplikasi ini: password yang sama selalu menghasilkan kunci yang sama.
PASSWORD_SALT = b"rsa-encryption-streamlit/password-key/v1"
MIN_PASSWORD_LEN = 8


class _HashDRBG:
    """Generator bilangan acak deterministik: SHA-256(seed || counter).

    Dengan seed yang sama, urutan bit yang dihasilkan selalu sama, sehingga
    pencarian p dan q (dan akhirnya kunci RSA) juga selalu sama.
    """

    def __init__(self, seed: bytes):
        self._seed = seed
        self._counter = 0

    def randbits(self, k: int) -> int:
        out = b""
        while len(out) * 8 < k:
            out += hashlib.sha256(self._seed + self._counter.to_bytes(8, "big")).digest()
            self._counter += 1
        return int.from_bytes(out, "big") >> (len(out) * 8 - k)


def password_seed(password: str, bits: int, e: int = DEFAULT_E) -> bytes:
    """Seed 256 bit dari password memakai scrypt (sengaja lambat agar tebakan brute force mahal)."""
    salt = PASSWORD_SALT + f"/{bits}/{e}".encode()
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def keypair_from_password(password: str, bits: int = 2048, e: int = DEFAULT_E) -> PrivateKey:
    """Menurunkan pasangan kunci RSA dari password.

    password --scrypt--> seed --DRBG--> p, q --> n, phi, e, d
    Password yang sama (dengan ukuran kunci yang sama) selalu menghasilkan
    pasangan kunci yang sama, jadi kunci privat cukup "disimpan" di ingatan.
    """
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password minimal {MIN_PASSWORD_LEN} karakter")
    drbg = _HashDRBG(password_seed(password, bits, e))
    return generate_keypair(bits, e, randbits=drbg.randbits)


def load_key(text: str) -> PublicKey | PrivateKey:
    """Membaca kunci dari JSON hasil to_json()."""
    try:
        data = json.loads(text)
        kind = data["type"]
        if kind == "rsa-public":
            return PublicKey(n=int(data["n"], 16), e=int(data["e"], 16))
        if kind == "rsa-private":
            key = PrivateKey(
                n=int(data["n"], 16),
                e=int(data["e"], 16),
                d=int(data["d"], 16),
                p=int(data["p"], 16),
                q=int(data["q"], 16),
            )
            if key.p * key.q != key.n or (key.e * key.d) % key.phi != 1:
                raise ValueError("Parameter kunci privat tidak konsisten")
            return key
    except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"File kunci tidak valid: {exc}") from exc
    raise ValueError(f"Jenis kunci tidak dikenal: {kind!r}")


# ---------------------------------------------------------------------------
# Rumus inti RSA
# ---------------------------------------------------------------------------

def encrypt_int(m: int, key: PublicKey) -> int:
    """c = m^e mod n"""
    if not 0 <= m < key.n:
        raise ValueError("Pesan harus berada di rentang 0 <= m < n")
    return mod_pow(m, key.e, key.n)


def decrypt_int(c: int, key: PrivateKey) -> int:
    """m = c^d mod n, dihitung dengan CRT:
    m1 = c^dp mod p,  m2 = c^dq mod q,  h = q_inv * (m1 - m2) mod p,  m = m2 + h*q
    Hasilnya sama dengan mod_pow(c, d, n), tetapi eksponen dan modulusnya
    setengah ukuran sehingga jauh lebih cepat.
    """
    if not 0 <= c < key.n:
        raise ValueError("Ciphertext harus berada di rentang 0 <= c < n")
    m1 = mod_pow(c, key.dp, key.p)
    m2 = mod_pow(c, key.dq, key.q)
    h = (key.q_inv * (m1 - m2)) % key.p
    return m2 + h * key.q


def decrypt_int_plain(c: int, key: PrivateKey) -> int:
    """m = c^d mod n tanpa CRT (untuk demonstrasi/perbandingan)."""
    return mod_pow(c, key.d, key.n)


# ---------------------------------------------------------------------------
# Padding PKCS#1 v1.5 (tipe 2)
# ---------------------------------------------------------------------------

def pad(message: bytes, k: int) -> bytes:
    """EM = 0x00 || 0x02 || PS (byte acak bukan nol, >= 8 byte) || 0x00 || M

    Byte acak membuat pesan yang sama menghasilkan ciphertext berbeda setiap
    kali dienkripsi (RSA tanpa padding bersifat deterministik dan mudah ditebak).
    """
    if len(message) > k - PADDING_OVERHEAD:
        raise ValueError(f"Pesan terlalu panjang untuk satu blok (maks {k - PADDING_OVERHEAD} byte)")
    ps_len = k - 3 - len(message)
    ps = bytearray()
    while len(ps) < ps_len:
        ps.extend(b for b in secrets.token_bytes(ps_len - len(ps)) if b != 0)
    return b"\x00\x02" + bytes(ps) + b"\x00" + message


def unpad(em: bytes, k: int) -> bytes:
    if len(em) != k or em[0] != 0x00 or em[1] != 0x02:
        raise ValueError("Padding tidak valid (kunci salah atau data rusak)")
    sep = em.find(b"\x00", 2)
    if sep < 10:  # PS minimal 8 byte: indeks 2..9
        raise ValueError("Padding tidak valid (kunci salah atau data rusak)")
    return em[sep + 1 :]


# ---------------------------------------------------------------------------
# Enkripsi per blok
# ---------------------------------------------------------------------------

def encrypt_block(message: bytes, key: PublicKey) -> bytes:
    k = key.size_bytes
    m = int.from_bytes(pad(message, k), "big")
    return encrypt_int(m, key).to_bytes(k, "big")


def decrypt_block(block: bytes, key: PrivateKey) -> bytes:
    k = key.size_bytes
    m = decrypt_int(int.from_bytes(block, "big"), key)
    return unpad(m.to_bytes(k, "big"), k)


def _report(progress, done: int, total: int, last: list[float]) -> None:
    # Panggil callback paling sering tiap 1% agar UI tidak melambat
    if progress is None:
        return
    frac = done / total if total else 1.0
    if frac - last[0] >= 0.01 or done == total:
        last[0] = frac
        progress(frac)


def encrypt_bytes(data: bytes, key: PublicKey, progress=None) -> bytes:
    """RSA murni: data dipecah menjadi blok (k - 11) byte, tiap blok dienkripsi
    menjadi tepat k byte ciphertext."""
    chunk = key.max_message_bytes
    total = (len(data) + chunk - 1) // chunk
    out = bytearray()
    last = [0.0]
    for i, start in enumerate(range(0, len(data), chunk), 1):
        out += encrypt_block(data[start : start + chunk], key)
        _report(progress, i, total, last)
    return bytes(out)


def decrypt_bytes(data: bytes, key: PrivateKey, progress=None) -> bytes:
    k = key.size_bytes
    if len(data) % k != 0:
        raise ValueError("Panjang ciphertext bukan kelipatan ukuran blok (kunci salah atau data rusak)")
    total = len(data) // k
    out = bytearray()
    last = [0.0]
    for i, start in enumerate(range(0, len(data), k), 1):
        out += decrypt_block(data[start : start + k], key)
        _report(progress, i, total, last)
    return bytes(out)
