"""Shared Redis-backed API rate limiting."""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import stat
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Protocol, Sequence
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from redis import Redis
from redis.exceptions import RedisError

MAX_CA_CERT_FILE_BYTES = 1048576


def _posix_checks_enabled() -> bool:
    return os.name != "nt"


def _current_euid() -> int:
    return os.geteuid()


def validate_posix_file_stat(
    st: os.stat_result,
    *,
    env_name: str,
    allow_root_owner: bool = False,
    reject_mode_mask: int,
    require_owner_read: bool = False,
) -> None:
    """Enforce UID ownership and POSIX mode restrictions on non-Windows hosts."""
    if not _posix_checks_enabled():
        return
    expected_uid = _current_euid()
    allowed_uids = {0, expected_uid} if allow_root_owner else {expected_uid}
    if st.st_uid not in allowed_uids:
        if allow_root_owner:
            raise ValueError(f"{env_name} has unsafe file ownership")
        raise ValueError(f"{env_name} must be owned by UID {expected_uid}")
    mode = stat.S_IMODE(st.st_mode)
    if mode & reject_mode_mask:
        raise ValueError(f"{env_name} permissions are too broad")
    if require_owner_read and not (mode & stat.S_IRUSR):
        raise ValueError(f"{env_name} is not readable by its owner")


def validate_redis_ssl_root_cert_file(
    cert_path: Path,
    *,
    env_name: str = "P072_REDIS_SSL_ROOT_CERT_FILE",
) -> None:
    """Validate path, permissions, and PEM X.509 contents of a Redis TLS CA certificate file."""
    if not cert_path.is_absolute():
        raise ValueError(f"{env_name} must be an absolute path")
    if cert_path.is_symlink():
        raise ValueError(f"{env_name} must not be a symlink")
    try:
        lstat_info = cert_path.lstat()
    except OSError as exc:
        raise ValueError(f"{env_name} must name a non-empty absolute file") from exc
    if stat.S_ISLNK(lstat_info.st_mode):
        raise ValueError(f"{env_name} must not be a symlink")
    if not stat.S_ISREG(lstat_info.st_mode) or lstat_info.st_size == 0:
        raise ValueError(f"{env_name} must name a non-empty absolute file")
    if lstat_info.st_size > MAX_CA_CERT_FILE_BYTES:
        raise ValueError(f"{env_name} exceeds maximum supported certificate bundle size")

    validate_posix_file_stat(
        lstat_info,
        env_name=env_name,
        allow_root_owner=True,
        reject_mode_mask=stat.S_IWGRP | stat.S_IWOTH,
    )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cert_path, flags)
    except OSError as exc:
        raise ValueError(f"{env_name} could not be read") from exc
    try:
        fstat_info = os.fstat(fd)
        if not stat.S_ISREG(fstat_info.st_mode) or fstat_info.st_size == 0:
            raise ValueError(f"{env_name} must name a non-empty absolute file")
        validate_posix_file_stat(
            fstat_info,
            env_name=env_name,
            allow_root_owner=True,
            reject_mode_mask=stat.S_IWGRP | stat.S_IWOTH,
        )
        cert_bytes = os.read(fd, MAX_CA_CERT_FILE_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"{env_name} could not be read") from exc
    finally:
        os.close(fd)

    if len(cert_bytes) > MAX_CA_CERT_FILE_BYTES:
        raise ValueError(f"{env_name} exceeds maximum supported certificate bundle size")
    try:
        certificates = x509.load_pem_x509_certificates(cert_bytes)
    except ValueError as exc:
        raise ValueError(f"{env_name} is not a valid PEM X.509 certificate") from exc
    if not certificates:
        raise ValueError(f"{env_name} is not a valid PEM X.509 certificate")


def validate_redis_configuration(
    url: str,
    *,
    ssl_root_cert_file: Path | None = None,
) -> str:
    """Validate Redis URL scheme, TLS enforcement, and optional custom CA bundle without exposing secrets."""
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        raise ValueError("P072_REDIS_URL is not a valid Redis URL") from None
    scheme = parsed.scheme.lower()
    if scheme not in {"redis", "rediss"} or not parsed.hostname:
        raise ValueError("P072_REDIS_URL must use redis:// or rediss://")
    if scheme == "redis":
        if ssl_root_cert_file is not None:
            raise ValueError("P072_REDIS_SSL_ROOT_CERT_FILE requires a rediss:// URL")
        return scheme

    query = parse_qs(parsed.query, keep_blank_values=True)
    cert_reqs = query.get("ssl_cert_reqs", [])
    if any(value.strip().lower() != "required" for value in cert_reqs):
        raise ValueError("Redis TLS certificate verification cannot be disabled")
    check_hostname = query.get("ssl_check_hostname", [])
    if any(value.strip().lower() not in {"true", "1", "yes"} for value in check_hostname):
        raise ValueError("Redis TLS hostname verification cannot be disabled")
    if ssl_root_cert_file is not None:
        if any(key in query for key in ("ssl_ca_certs", "ssl_ca_path", "ssl_ca_data")):
            raise ValueError("Redis URL CA query overrides cannot be combined with P072_REDIS_SSL_ROOT_CERT_FILE")
        validate_redis_ssl_root_cert_file(ssl_root_cert_file)
    return scheme


RATE_LIMIT_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
local ttl = redis.call('PTTL', KEYS[1])
if count == 1 or ttl < 0 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
    ttl = redis.call('PTTL', KEYS[1])
end
return {count, ttl}
"""


class RateLimitUnavailable(RuntimeError):
    """The shared rate-limit backend could not safely authorize a request."""


class RateLimitExceeded(RuntimeError):
    def __init__(self, retry_after_seconds: int):
        super().__init__("Rate limit exceeded")
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class RateLimitRule:
    limit: int
    window_seconds: int


@dataclass(frozen=True)
class RateLimitSettings:
    api_ip: RateLimitRule = RateLimitRule(120, 60)
    login_ip: RateLimitRule = RateLimitRule(20, 60)
    login_identity: RateLimitRule = RateLimitRule(8, 300)
    register_ip: RateLimitRule = RateLimitRule(10, 3600)
    register_email: RateLimitRule = RateLimitRule(3, 3600)
    verify_ip: RateLimitRule = RateLimitRule(30, 60)
    verify_token: RateLimitRule = RateLimitRule(10, 600)
    reset_request_ip: RateLimitRule = RateLimitRule(10, 3600)
    reset_request_email: RateLimitRule = RateLimitRule(3, 3600)
    reset_ip: RateLimitRule = RateLimitRule(10, 3600)
    reset_token: RateLimitRule = RateLimitRule(5, 3600)
    refresh_ip: RateLimitRule = RateLimitRule(60, 60)
    refresh_token: RateLimitRule = RateLimitRule(30, 60)
    csrf_ip: RateLimitRule = RateLimitRule(60, 60)
    mfa_ip: RateLimitRule = RateLimitRule(10, 600)
    mfa_token: RateLimitRule = RateLimitRule(5, 600)
    admin_action_user: RateLimitRule = RateLimitRule(30, 60)
    sensitive_user: RateLimitRule = RateLimitRule(60, 60)

    def __post_init__(self) -> None:
        for item in fields(self):
            rule = getattr(self, item.name)
            if rule.limit < 1:
                raise ValueError(f"{item.name} rate-limit maximum must be positive")
            if not 1 <= rule.window_seconds <= 604800:
                raise ValueError(f"{item.name} rate-limit window must be between 1 and 604800 seconds")

    @classmethod
    def from_environment(cls) -> "RateLimitSettings":
        defaults = cls()
        configured = {}
        for item in fields(cls):
            name = item.name.upper()
            default = getattr(defaults, item.name)
            limit = int(os.getenv(f"P072_RATE_LIMIT_{name}_LIMIT", str(default.limit)))
            window = int(os.getenv(
                f"P072_RATE_LIMIT_{name}_WINDOW_SECONDS", str(default.window_seconds)))
            configured[item.name] = RateLimitRule(limit, window)
        return cls(**configured)


@dataclass(frozen=True)
class RateLimitBucket:
    dimension: str
    identity: str
    rule: RateLimitRule


class RateLimitBackend(Protocol):
    def consume(self, key: str, *, rule: RateLimitRule) -> tuple[bool, float]:
        ...

    def close(self) -> None:
        ...


class RedisRateLimitBackend:
    """Uses a single atomic Redis script for each fixed-window counter."""

    def __init__(self, client: Redis, *, key_prefix: str = ""):
        self._client = client
        self._key_prefix = key_prefix

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        key_prefix: str = "",
        ssl_root_cert_file: Path | None = None,
    ) -> "RedisRateLimitBackend":
        scheme = validate_redis_configuration(url, ssl_root_cert_file=ssl_root_cert_file)
        redis_kwargs: dict[str, object] = {
            "socket_connect_timeout": 1.0,
            "socket_timeout": 1.0,
            "retry_on_timeout": False,
        }
        if scheme == "rediss":
            redis_kwargs["ssl_cert_reqs"] = "required"
            redis_kwargs["ssl_check_hostname"] = True
            if ssl_root_cert_file is not None:
                redis_kwargs["ssl_ca_certs"] = str(ssl_root_cert_file)
        client = Redis.from_url(url, **redis_kwargs)
        return cls(client, key_prefix=key_prefix)

    def _prefixed_key(self, key: str) -> str:
        return f"{self._key_prefix}{key}" if self._key_prefix else key

    def consume(self, key: str, *, rule: RateLimitRule) -> tuple[bool, float]:
        try:
            count, ttl_milliseconds = self._client.eval(
                RATE_LIMIT_SCRIPT,
                1,
                self._prefixed_key(key),
                rule.window_seconds * 1000,
                rule.limit,
            )
        except (RedisError, OSError) as exc:
            raise RateLimitUnavailable() from exc
        retry_after = max(0.0, int(ttl_milliseconds) / 1000)
        return int(count) <= rule.limit, retry_after

    def check_health(self) -> bool:
        """Verify Redis connectivity with an authenticated PING without leaking error details."""
        try:
            return bool(self._client.ping())
        except (RedisError, OSError):
            return False

    def close(self) -> None:
        self._client.close()


class UnavailableRateLimitBackend:
    """Used when Redis is not configured; protected requests fail closed."""

    def consume(self, key: str, *, rule: RateLimitRule) -> tuple[bool, float]:
        del key, rule
        raise RateLimitUnavailable()

    def check_health(self) -> bool:
        return False

    def close(self) -> None:
        return None


def check_rate_limit_backend_health(backend: object) -> str:
    """Return a sanitized readiness status ('connected', 'disconnected', or 'unavailable')."""
    if isinstance(backend, UnavailableRateLimitBackend):
        return "unavailable"
    checker = getattr(backend, "check_health", None)
    if callable(checker):
        try:
            return "connected" if bool(checker()) else "disconnected"
        except (RedisError, OSError):
            return "disconnected"
    return "unavailable"


def client_ip_bucket(request, rule: RateLimitRule) -> RateLimitBucket:
    address = request.client.host if request.client else "unknown"
    return RateLimitBucket("ip", address, rule)


def build_rate_limit_key(secret: str, scope: str, bucket: RateLimitBucket) -> str:
    identity = hmac.new(secret.encode("utf-8"), bucket.identity.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"p072:rate-limit:v1:{scope}:{bucket.dimension}:{identity}"


def enforce_rate_limit(
    backend: RateLimitBackend,
    secret: str,
    scope: str,
    buckets: Sequence[RateLimitBucket],
) -> None:
    for bucket in buckets:
        allowed, ttl = backend.consume(build_rate_limit_key(secret, scope, bucket), rule=bucket.rule)
        if not allowed:
            raise RateLimitExceeded(max(1, math.ceil(ttl)))


def enforce_request_limits(request, scope: str, buckets: Sequence[RateLimitBucket]) -> None:
    enforce_rate_limit(
        request.app.state.rate_limit_backend,
        request.app.state.rate_limit_secret,
        scope,
        buckets,
    )
