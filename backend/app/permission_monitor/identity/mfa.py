"""TOTP support for Admin accounts; secrets are encrypted at rest with AES-GCM."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RECOVERY_CODE_COUNT = 10
_RECOVERY_CODE_RE = re.compile(r"^[A-Z2-7]{16}$")


def decode_key(value: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise ValueError("MFA encryption key must be URL-safe base64") from exc
    if len(key) != 32:
        raise ValueError("MFA encryption key must decode to exactly 32 bytes")
    return key


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def encrypt_secret(secret: str, key: bytes) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, secret.encode("ascii"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(ciphertext: str, key: bytes) -> str:
    raw = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    return AESGCM(key).decrypt(raw[:12], raw[12:], None).decode("ascii")


def totp_at(secret: str, counter: int) -> str:
    padded = secret + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def verify_totp(secret: str, code: str, *, now: int | None = None,
                last_counter: int | None = None, window: int = 1) -> int | None:
    counter = (int(time.time() if now is None else now)) // 30
    for candidate in range(counter - window, counter + window + 1):
        if candidate >= 0 and (last_counter is None or candidate > last_counter):
            if hmac.compare_digest(totp_at(secret, candidate), code):
                return candidate
    return None


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii").rstrip("=")
        codes.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)))
    return codes


def normalize_recovery_code(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid recovery code")
    cleaned = value.strip().replace("-", "").replace(" ", "").upper()
    if not _RECOVERY_CODE_RE.fullmatch(cleaned):
        raise ValueError("Invalid recovery code format")
    return cleaned


def recovery_code_digest(user_id: str, normalized_code: str) -> str:
    payload = f"p072:mfa-recovery:v1:{user_id}:{normalized_code}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
