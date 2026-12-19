"""Two-factor sign-in: time-based one-time passwords (RFC 6238, the codes authenticator apps show) and recovery codes.

The shared secret is stored encrypted with the data key. A code can be used once (the last accepted time step is
kept), and codes from one step either side are accepted to allow for clock drift.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6
WINDOW = 1


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def code_at(secret: str, counter: int) -> str:
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 10**DIGITS
    return str(n).zfill(DIGITS)


def verify(secret: str, code: str, last_counter: int | None, now: float | None = None) -> int | None:
    """The time step the code belongs to if it is valid and not used before, else None."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != DIGITS:
        return None
    t = int((now if now is not None else time.time()) // STEP)
    for c in range(t - WINDOW, t + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, c), code) and (last_counter is None or c > last_counter):
            return c
    return None


def otpauth_uri(secret: str, account: str, issuer: str = "ABH2 Offline Network Test") -> str:
    return f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def qr_svg(uri: str) -> str:
    import io

    import segno

    out = io.BytesIO()
    segno.make(uri, error="m").save(out, kind="svg", scale=5, border=2, dark="#0e0f12", light="#ffffff", xmldecl=False)
    return out.getvalue().decode()


def new_recovery_codes(n: int = 10) -> list[str]:
    return [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(n)]


def hash_code(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()
