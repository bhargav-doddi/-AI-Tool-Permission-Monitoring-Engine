"""Short-lived RS256 access-token and CSRF token helpers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

ACCESS_TOKEN_SECONDS = 15 * 60
ADMIN_ENROLLMENT_TTL_SECONDS = 10 * 60


def issue_access_token(*, settings, private_key, user_id: str, session_id: str) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": user_id,
        "sid": session_id,
        "jti": secrets.token_urlsafe(24),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(seconds=ACCESS_TOKEN_SECONDS),
    }
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": settings.jwt_key_id})


def _resolve_verification_key(
    *,
    settings,
    public_key=None,
    public_keys: Mapping[str, Any] | None = None,
    token: str,
):
    """Select the exact RSA verification key matching the JWT header's algorithm and kid."""
    header = jwt.get_unverified_header(token)
    kid = header.get("kid")
    if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
        raise jwt.InvalidTokenError("Unexpected JWT key or algorithm")
    if public_keys is not None:
        key_map = public_keys
    elif isinstance(public_key, Mapping):
        key_map = public_key
    elif public_key is not None:
        key_map = {settings.jwt_key_id: public_key}
    else:
        raise jwt.InvalidTokenError("Unexpected JWT key or algorithm")
    selected = key_map.get(kid)
    if selected is None:
        raise jwt.InvalidTokenError("Unexpected JWT key or algorithm")
    return selected


def _decode_rs256_claims(
    *,
    settings,
    public_key=None,
    public_keys: Mapping[str, Any] | None = None,
    token: str,
    required: list[str],
    verify_exp: bool = True,
) -> dict:
    verification_key = _resolve_verification_key(
        settings=settings,
        public_key=public_key,
        public_keys=public_keys,
        token=token,
    )
    return jwt.decode(
        token,
        verification_key,
        algorithms=["RS256"],
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        options={"require": required, "verify_exp": verify_exp},
        leeway=0,
    )


def decode_access_token(
    *,
    settings,
    public_key=None,
    public_keys: Mapping[str, Any] | None = None,
    token: str,
) -> dict:
    return _decode_rs256_claims(
        settings=settings,
        public_key=public_key,
        public_keys=public_keys,
        token=token,
        required=["sub", "sid", "jti", "iss", "aud", "iat", "nbf", "exp"],
        verify_exp=True,
    )


def extract_access_session_id(
    *,
    settings,
    public_key=None,
    public_keys: Mapping[str, Any] | None = None,
    token: str,
) -> str:
    claims = _decode_rs256_claims(
        settings=settings,
        public_key=public_key,
        public_keys=public_keys,
        token=token,
        required=["sub", "sid", "jti", "iss", "aud", "iat", "nbf", "exp"],
        verify_exp=False,
    )
    return str(claims["sid"])


def issue_admin_enrollment_token(
    *,
    settings,
    private_key,
    user_id: str,
    jti: str | None = None,
    issued_at: datetime | None = None,
) -> str:
    now = issued_at or datetime.now(timezone.utc)
    claims = {
        "sub": user_id,
        "purpose": "admin_mfa_enrollment",
        "jti": jti or secrets.token_urlsafe(24),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(seconds=ADMIN_ENROLLMENT_TTL_SECONDS),
    }
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": settings.jwt_key_id})


def decode_admin_enrollment_token(
    *,
    settings,
    public_key=None,
    public_keys: Mapping[str, Any] | None = None,
    token: str,
) -> dict:
    claims = _decode_rs256_claims(
        settings=settings,
        public_key=public_key,
        public_keys=public_keys,
        token=token,
        required=["sub", "purpose", "jti", "iss", "aud", "iat", "nbf", "exp"],
        verify_exp=True,
    )
    if claims["purpose"] != "admin_mfa_enrollment":
        raise jwt.InvalidTokenError("Wrong token purpose")
    return claims


def issue_csrf_token(session_id: str, secret: str) -> str:
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(24)).decode("ascii").rstrip("=")
    message = f"{session_id}.{nonce}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"{session_id}.{nonce}.{signature}"


def verify_csrf_token(token: str, session_id: str, secret: str) -> bool:
    try:
        token_session, nonce, supplied = token.split(".", 2)
    except (AttributeError, ValueError):
        return False
    if not hmac.compare_digest(token_session, session_id):
        return False
    expected = hmac.new(secret.encode("utf-8"), f"{token_session}.{nonce}".encode("ascii"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(supplied, expected)
