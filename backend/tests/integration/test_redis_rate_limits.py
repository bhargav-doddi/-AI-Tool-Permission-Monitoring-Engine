"""Isolated live Redis integration tests gated by P072_TEST_REDIS_URL."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import socket
import threading
import time
from urllib.parse import urlsplit
import uuid

from fastapi.testclient import TestClient
import pytest
from redis import Redis

# Module-level ASGI app import requires an explicit safe database target.
os.environ.setdefault("P072_DATABASE_URL", "sqlite:///:memory:")

from permission_monitor.api.main import create_app
from permission_monitor.api.rate_limits import (
    RateLimitRule,
    RateLimitUnavailable,
    RedisRateLimitBackend,
)
from permission_monitor.api.settings import ApiSettings


def _validate_isolated_redis_test_url(raw_url: str) -> tuple[str, int, int]:
    """Validate that a test Redis URL targets an isolated loopback test database."""
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError as exc:
        raise ValueError("P072_TEST_REDIS_URL is not a valid URL") from exc

    if parsed.scheme not in {"redis", "rediss"}:
        raise ValueError("P072_TEST_REDIS_URL must use redis:// or rediss://")
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("P072_TEST_REDIS_URL must target a local loopback address")

    port = parsed.port
    if port is None:
        raise ValueError("P072_TEST_REDIS_URL must include an explicit port")
    if port == 6379:
        raise ValueError("Refusing to run Redis integration tests against port 6379")

    raw_db = parsed.path.lstrip("/")
    if not raw_db:
        db_index = 0
    else:
        if not raw_db.isdigit():
            raise ValueError("P072_TEST_REDIS_URL database index must be numeric")
        db_index = int(raw_db)
    if not 0 <= db_index <= 15:
        raise ValueError("P072_TEST_REDIS_URL database index must be between 0 and 15")
    if port == 16379 and db_index == 0:
        raise ValueError("Refusing to run against the live Project 072 Redis database (DB 0)")
    return host, port, db_index


@pytest.fixture
def isolated_redis():
    redis_url = os.getenv("P072_TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("Set P072_TEST_REDIS_URL to a dedicated isolated Redis test database")

    try:
        _validate_isolated_redis_test_url(redis_url)
    except ValueError as exc:
        pytest.fail(str(exc))

    run_prefix = f"p072:test:redis-it:{uuid.uuid4().hex}:"
    client = Redis.from_url(
        redis_url,
        socket_connect_timeout=1.5,
        socket_timeout=1.5,
        retry_on_timeout=False,
    )
    try:
        assert bool(client.ping()) is True
    except Exception as exc:
        client.close()
        pytest.fail(f"Isolated test Redis is not reachable or failed authentication ({type(exc).__name__})")

    try:
        yield redis_url, client, run_prefix
    finally:
        try:
            keys_to_delete = list(client.scan_iter(match=f"{run_prefix}*"))
            if keys_to_delete:
                client.delete(*keys_to_delete)
        finally:
            client.close()


def test_isolated_redis_guard_rejects_unsafe_targets():
    with pytest.raises(ValueError, match="loopback"):
        _validate_isolated_redis_test_url("redis://redis.example.test:16381/1")
    with pytest.raises(ValueError, match="6379"):
        _validate_isolated_redis_test_url("redis://127.0.0.1:6379/1")
    with pytest.raises(ValueError, match="DB 0"):
        _validate_isolated_redis_test_url("redis://127.0.0.1:16379/0")
    with pytest.raises(ValueError, match="explicit port"):
        _validate_isolated_redis_test_url("redis://127.0.0.1/1")

    assert _validate_isolated_redis_test_url("redis://127.0.0.1:16379/15") == ("127.0.0.1", 16379, 15)
    assert _validate_isolated_redis_test_url("redis://127.0.0.1:16381/1") == ("127.0.0.1", 16381, 1)


def test_live_redis_authenticated_ping_and_readiness_endpoint(isolated_redis, tmp_path):
    redis_url, client, run_prefix = isolated_redis
    backend = RedisRateLimitBackend(client, key_prefix=run_prefix)
    assert backend.check_health() is True

    settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'redis-ready.sqlite3').as_posix()}",
        redis_url=redis_url,
        rate_limit_identity_secret="test-identity-secret-that-is-at-least-32-chars",
    )
    app = create_app(settings, rate_limit_backend=backend, enable_retention_job=False)
    with TestClient(app) as api_client:
        health = api_client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "api_version": "1.0.0", "database": "connected"}

        ready = api_client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ok",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "connected",
        }

    # Wrong credentials must fail health check cleanly without raising or leaking secrets.
    parsed = urlsplit(redis_url)
    bad_cred_url = f"{parsed.scheme}://:wrong-credential@{parsed.hostname}:{parsed.port}{parsed.path}"
    bad_backend = RedisRateLimitBackend.from_url(bad_cred_url, key_prefix=run_prefix)
    try:
        assert bad_backend.check_health() is False
    finally:
        bad_backend.close()


def test_live_redis_atomic_lua_increment_and_pttl_pexpire(isolated_redis):
    _redis_url, client, run_prefix = isolated_redis
    backend = RedisRateLimitBackend(client, key_prefix=run_prefix)
    bucket_key = "pttl-bucket"
    full_key = f"{run_prefix}{bucket_key}"
    rule = RateLimitRule(2, 2)

    assert backend.consume(bucket_key, rule=rule)[0] is True
    initial_pttl = client.pttl(full_key)
    assert 0 < initial_pttl <= 2000
    assert client.get(full_key) == b"1"

    assert backend.consume(bucket_key, rule=rule)[0] is True
    allowed, retry_after = backend.consume(bucket_key, rule=rule)
    assert allowed is False
    assert 0 < retry_after <= 2.0
    assert client.get(full_key) == b"3"
    later_pttl = client.pttl(full_key)
    assert 0 < later_pttl <= initial_pttl

    # Wait for PEXPIRE to clear the counter cleanly, then confirm window rollover resets to 1.
    deadline = time.monotonic() + 3.0
    while client.pttl(full_key) > 0 and time.monotonic() < deadline:
        time.sleep(0.05)

    allowed_after_expiry, _ = backend.consume(bucket_key, rule=rule)
    assert allowed_after_expiry is True
    assert client.get(full_key) == b"1"


def test_live_redis_concurrent_rate_limit_requests(isolated_redis):
    redis_url, client, run_prefix = isolated_redis
    rule = RateLimitRule(5, 30)
    workers = 20
    barrier = threading.Barrier(workers)

    def _consume(_index: int) -> bool:
        worker_backend = RedisRateLimitBackend.from_url(redis_url, key_prefix=run_prefix)
        try:
            barrier.wait(timeout=5)
            return worker_backend.consume("concurrent-bucket", rule=rule)[0]
        finally:
            worker_backend.close()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_consume, range(workers)))

    full_key = f"{run_prefix}concurrent-bucket"
    assert sum(1 for allowed in results if allowed) == rule.limit
    assert client.get(full_key) == str(workers).encode("ascii")
    assert 0 < client.pttl(full_key) <= rule.window_seconds * 1000


def test_live_redis_unavailable_fails_closed_with_503(isolated_redis, tmp_path):
    redis_url, client, run_prefix = isolated_redis
    live_backend = RedisRateLimitBackend(client, key_prefix=run_prefix)
    settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'redis-fail-closed.sqlite3').as_posix()}",
        redis_url=redis_url,
        rate_limit_identity_secret="test-identity-secret-that-is-at-least-32-chars",
    )
    app = create_app(settings, rate_limit_backend=live_backend, enable_retention_job=False)
    with TestClient(app) as api_client:
        assert api_client.get("/api/v1/health/ready").status_code == 200

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        broken_secret = "synthetic-broken-redis-secret"
        broken_backend = RedisRateLimitBackend.from_url(
            f"redis://:{broken_secret}@127.0.0.1:{closed_port}/15",
            key_prefix=run_prefix,
        )
        app.state.rate_limit_backend = broken_backend
        try:
            with pytest.raises(RateLimitUnavailable):
                broken_backend.consume("unreachable", rule=RateLimitRule(1, 60))

            ready = api_client.get("/api/v1/health/ready")
            assert ready.status_code == 503
            assert ready.json() == {
                "status": "degraded",
                "api_version": "1.0.0",
                "database": "connected",
                "redis": "disconnected",
            }
            assert broken_secret not in ready.text
            assert str(closed_port) not in ready.text

            blocked = api_client.post(
                "/api/v1/auth/login",
                json={"email": "synthetic@example.test", "password": "not-a-real-password"},
            )
            assert blocked.status_code == 503
            assert blocked.json() == {
                "detail": {"code": "rate_limit_unavailable", "message": "Service temporarily unavailable"}
            }
            assert broken_secret not in blocked.text
            assert str(closed_port) not in blocked.text
        finally:
            broken_backend.close()
            app.state.rate_limit_backend = live_backend
