"""Time-based one-time passwords (RFC 6238 over RFC 4226), and recovery codes.

The parameters every authenticator app reads from an otpauth:// link: SHA-1,
6 digits, a 30-second step. A code is accepted for the step it names and the
one either side, to forgive a clock a little off, and each step is accepted
once per account, so a code read over a shoulder cannot be used again.

Recovery codes are 16 base32 letters (80 bits) shown once, in groups of four;
only their SHA-256 is kept, and each works once. 80 bits is far past guessing,
so a plain hash is enough where a password needs scrypt.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6
WINDOW = 1  # steps either side
RECOVERY_CODES = 10
_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def new_secret() -> str:
    """160 random bits in base32, as RFC 4226 recommends."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _key(secret: str) -> bytes:
    text = secret.strip().replace(" ", "").upper()
    return base64.b32decode(text + "=" * (-len(text) % 8))


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()  # noqa: S324 - RFC 6238
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**DIGITS).zfill(DIGITS)


def step_of(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP)


def matching_step(secret: str, code: str, now: float | None = None, after: int | None = None) -> int | None:
    """The step a code belongs to, within the window and later than `after`; None when it fits none."""
    cleaned = "".join(ch for ch in str(code) if not ch.isspace())
    if len(cleaned) != DIGITS or not cleaned.isdigit():
        return None
    current = step_of(now)
    found = None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, step), cleaned) and (after is None or step > after):
            found = step
    return found


def link(secret: str, account: str, issuer: str = "pyscan") -> str:
    label = quote(f"{issuer}:{account}", safe=":@")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}"
            f"&period={STEP}")


def recovery_codes(count: int = RECOVERY_CODES) -> list[str]:
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_BASE32) for _ in range(16))
        codes.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)))
    return codes


def recovery_hash(code: str) -> str:
    """The form a recovery code is kept and compared in: case, spaces and dashes do not matter."""
    cleaned = "".join(ch for ch in str(code).upper() if ch in _BASE32)
    return hashlib.sha256(cleaned.encode("ascii")).hexdigest()


def looks_like_recovery(code: str) -> bool:
    cleaned = "".join(ch for ch in str(code).upper() if ch in _BASE32)
    return len(cleaned) == 16
