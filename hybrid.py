"""
Enkripsi hibrid RSA + AES-256-GCM.

RSA lambat dan hanya bisa mengenkripsi data lebih kecil dari modulus n,
sehingga untuk file besar dipakai cara yang sama seperti TLS/PGP:
1. Bangkitkan kunci sesi AES-256 acak (32 byte)
2. Enkripsi isi file dengan AES-GCM memakai kunci sesi (cepat, + tag integritas)
3. Enkripsi kunci sesi dengan RSA (rsa_core buatan sendiri)

Format keluaran:  [kunci sesi terenkripsi RSA: k byte][nonce: 12][tag: 16][ciphertext AES]
"""

from __future__ import annotations

import secrets

from Crypto.Cipher import AES

import rsa_core

NONCE_SIZE = 12
TAG_SIZE = 16
SESSION_KEY_SIZE = 32  # AES-256


def encrypt(data: bytes, key: rsa_core.PublicKey, progress=None) -> bytes:
    session_key = secrets.token_bytes(SESSION_KEY_SIZE)
    encrypted_key = rsa_core.encrypt_block(session_key, key)

    nonce = secrets.token_bytes(NONCE_SIZE)
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    if progress:
        progress(1.0)
    return encrypted_key + nonce + tag + ciphertext


def decrypt(blob: bytes, key: rsa_core.PrivateKey, progress=None) -> bytes:
    k = key.size_bytes
    if len(blob) < k + NONCE_SIZE + TAG_SIZE:
        raise ValueError("Data terlalu pendek untuk format hibrid")
    encrypted_key = blob[:k]
    nonce = blob[k : k + NONCE_SIZE]
    tag = blob[k + NONCE_SIZE : k + NONCE_SIZE + TAG_SIZE]
    ciphertext = blob[k + NONCE_SIZE + TAG_SIZE :]

    session_key = rsa_core.decrypt_block(encrypted_key, key)
    if len(session_key) != SESSION_KEY_SIZE:
        raise ValueError("Kunci sesi tidak valid (kunci RSA salah?)")
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    try:
        data = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ValueError("Tag AES-GCM tidak cocok: file sudah diubah atau rusak") from exc
    if progress:
        progress(1.0)
    return data
