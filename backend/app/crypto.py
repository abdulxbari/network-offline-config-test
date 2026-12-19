"""Encryption at rest for uploaded configurations (AES-256-GCM).

Configs hold password hashes, keys and network layouts, so they are stored encrypted. The key comes from ABH2_DATA_KEY
(32 random bytes, base64), kept in the server's .env and outside the database: a copy of the database alone, or of a
backup without the .env, does not reveal the configs.

Stored form: b"ABH2E1" + 12-byte nonce + ciphertext (with tag). Anything without that prefix is legacy plain text,
read as-is and encrypted by `abh2 encrypt-configs` (also run on start-up).
"""

import base64
import os
from functools import cache

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import get_settings

MAGIC = b"ABH2E1"


class KeyMissing(RuntimeError):
    pass


@cache
def _aead() -> AESGCM | None:
    raw = get_settings().data_key
    if not raw:
        if get_settings().production:
            raise KeyMissing("ABH2_DATA_KEY is not set. Generate one with: openssl rand -base64 32")
        return None
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise KeyMissing("ABH2_DATA_KEY must be 32 bytes, base64-encoded (openssl rand -base64 32).")
    return AESGCM(key)


def seal(data: bytes, aad: bytes = b"config") -> bytes:
    aead = _aead()
    if aead is None:
        return data  # development without a key: stored as is
    nonce = os.urandom(12)
    return MAGIC + nonce + aead.encrypt(nonce, data, aad)


def unseal(blob: bytes, aad: bytes = b"config") -> bytes:
    if not blob.startswith(MAGIC):
        return blob
    aead = _aead()
    if aead is None:
        raise KeyMissing("This configuration is encrypted, but ABH2_DATA_KEY is not set.")
    nonce, ct = blob[len(MAGIC):len(MAGIC) + 12], blob[len(MAGIC) + 12:]
    return aead.decrypt(nonce, ct, aad)


def is_sealed(blob: bytes) -> bool:
    return blob.startswith(MAGIC)
