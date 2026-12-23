from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import socket
import threading

from fastapi.testclient import TestClient
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from permission_monitor.api.main import create_app
from permission_monitor.api.rate_limits import (
    RATE_LIMIT_SCRIPT,
    RateLimitBucket,
    RateLimitRule,
    RateLimitSettings,
    RateLimitUnavailable,
    RedisRateLimitBackend,
    UnavailableRateLimitBackend,
    build_rate_limit_key,
    check_rate_limit_backend_health,
)
from permission_monitor.api.settings import ApiSettings


class FakeRedisClient:
    def __init__(self):
        self.available = True
        self.now = 100.0
        self.values = {}
        self.lock = threading.Lock()

    def eval(self, script, key_count, key, window_ms, limit):
        assert script == RATE_LIMIT_SCRIPT
        assert key_count == 1
        if not self.available:
            raise RedisConnectionError("private test connection detail")
        with self.lock:
            count, expires_at = self.values.get(key, (0, self.now))
            if expires_at <= self.now:
                count, expires_at = 0, self.now + window_ms / 1000
            count += 1
            self.values[key] = (count, expires_at)
            ttl = max(0, int((expires_at - self.now) * 1000))
            return count, ttl

    def ping(self):
        if not self.available:
            raise RedisConnectionError("private test connection detail")
        return True

    def close(self):
        return None


def test_redis_rate_limit_allows_within_quota_and_rejects_excess():
    backend = RedisRateLimitBackend(FakeRedisClient())
    rule = RateLimitRule(2, 60)

    assert backend.consume("bucket", rule=rule)[0] is True
    assert backend.consume("bucket", rule=rule)[0] is True
    allowed, retry_after = backend.consume("bucket", rule=rule)

    assert allowed is False
    assert retry_after == 60


def test_redis_counter_expires_and_starts_a_new_window():
    client = FakeRedisClient()
    backend = RedisRateLimitBackend(client)
    rule = RateLimitRule(1, 5)

    assert backend.consume("bucket", rule=rule)[0] is True
    assert backend.consume("bucket", rule=rule)[0] is False
    client.now += 5
    assert backend.consume("bucket", rule=rule)[0] is True


def test_redis_script_enforces_limit_atomically_for_concurrent_requests():
    backend = RedisRateLimitBackend(FakeRedisClient())
    rule = RateLimitRule(7, 60)
    workers = 40
    barrier = threading.Barrier(workers)

    def consume(_index):
        barrier.wait()
        return backend.consume("shared", rule=rule)[0]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(consume, range(workers)))

    assert sum(results) == rule.limit


def test_different_client_identities_use_distinct_hashed_counters():
    backend = RedisRateLimitBackend(FakeRedisClient())
    secret = "test-only-secret-that-is-long-enough-for-hmac"
    rule = RateLimitRule(1, 60)
    first = RateLimitBucket("identity", "client-one@example.test", rule)
    second = RateLimitBucket("identity", "client-two@example.test", rule)
    first_key = build_rate_limit_key(secret, "login", first)
    second_key = build_rate_limit_key(secret, "login", second)

    assert first_key != second_key
    assert "client-one@example.test" not in first_key
    assert backend.consume(first_key, rule=rule)[0] is True
    assert backend.consume(second_key, rule=rule)[0] is True


def test_redis_counter_is_shared_across_backend_instances():
    client = FakeRedisClient()
    first_instance = RedisRateLimitBackend(client)
    second_instance = RedisRateLimitBackend(client)
    rule = RateLimitRule(1, 60)

    assert first_instance.consume("shared-key", rule=rule)[0] is True
    assert second_instance.consume("shared-key", rule=rule)[0] is False


def test_redis_unavailable_fails_closed_and_recovers():
    client = FakeRedisClient()
    backend = RedisRateLimitBackend(client)
    rule = RateLimitRule(2, 60)
    client.available = False

    with pytest.raises(RateLimitUnavailable):
        backend.consume("bucket", rule=rule)

    client.available = True
    assert backend.consume("bucket", rule=rule)[0] is True


def test_rate_limit_policy_is_configurable_from_environment(monkeypatch):
    monkeypatch.setenv("P072_RATE_LIMIT_LOGIN_IDENTITY_LIMIT", "4")
    monkeypatch.setenv("P072_RATE_LIMIT_LOGIN_IDENTITY_WINDOW_SECONDS", "90")

    settings = RateLimitSettings.from_environment()

    assert settings.login_identity == RateLimitRule(4, 90)


def test_redis_configuration_requires_shared_hmac_secret_without_connecting(tmp_path):
    url = "redis://127.0.0.1:16380/15"
    missing_secret = ApiSettings(database_url=f"sqlite:///{(tmp_path / 'settings.sqlite3').as_posix()}",
                                 redis_url=url)
    with pytest.raises(ValueError, match="P072_RATE_LIMIT_IDENTITY_SECRET"):
        missing_secret.validate()

    configured = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'settings.sqlite3').as_posix()}",
        redis_url=url,
        rate_limit_identity_secret="test-identity-secret-that-is-at-least-32-chars",
    )
    configured.validate()


def test_api_returns_generic_unavailable_response_then_recovers(tmp_path, rate_limit_backend):
    settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'rate-limit.sqlite3').as_posix()}")
    app = create_app(settings, rate_limit_backend=rate_limit_backend, enable_retention_job=False)
    with TestClient(app) as client:
        rate_limit_backend.available = False
        unavailable = client.post("/api/v1/auth/login", json={
            "email": "synthetic@example.test", "password": "not-a-real-password",
        })
        assert unavailable.status_code == 503
        assert unavailable.json() == {
            "detail": {"code": "rate_limit_unavailable", "message": "Service temporarily unavailable"},
        }
        assert "private" not in unavailable.text

        rate_limit_backend.available = True
        recovered = client.post("/api/v1/auth/login", json={
            "email": "synthetic@example.test", "password": "not-a-real-password",
        })
        assert recovered.status_code == 401


def test_login_identity_limit_rejects_excess_without_echoing_identity(
    tmp_path, rate_limit_backend
):
    settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'identity-limit.sqlite3').as_posix()}")
    app = create_app(settings, rate_limit_backend=rate_limit_backend, enable_retention_job=False)
    app.state.settings = replace(
        settings,
        rate_limits=replace(settings.rate_limits, login_identity=RateLimitRule(1, 60)),
    )
    with TestClient(app) as client:
        payload = {"email": "synthetic@example.test", "password": "not-a-real-password"}
        assert client.post("/api/v1/auth/login", json=payload).status_code == 401

        limited = client.post("/api/v1/auth/login", json=payload)
        assert limited.status_code == 429
        assert limited.headers["Retry-After"] == "60"
        assert limited.json() == {
            "detail": {"code": "rate_limit_exceeded", "message": "Too many requests"},
        }
        assert "synthetic@example.test" not in limited.text


def test_api_rate_limit_runs_before_csrf_rejection(tmp_path, rate_limit_backend):
    base_settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'csrf-order.sqlite3').as_posix()}")
    settings = replace(
        base_settings,
        rate_limits=replace(base_settings.rate_limits, api_ip=RateLimitRule(1, 60)),
    )
    app = create_app(settings, rate_limit_backend=rate_limit_backend, enable_retention_job=False)

    with TestClient(app) as client:
        csrf_rejected = client.post("/api/v1/auth/logout", json={})
        assert csrf_rejected.status_code == 403

        subsequently_limited = client.get("/api/v1/auth/me")
        assert subsequently_limited.status_code == 429


def test_rate_limit_and_csrf_responses_include_cors_only_for_allowed_origins(
    tmp_path, rate_limit_backend
):
    allowed_origin = "http://127.0.0.1:5173"
    unapproved_origin = "http://evil.example"
    base_settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'cors-rate-limit.sqlite3').as_posix()}",
        cors_origins=(allowed_origin,),
    )
    settings = replace(
        base_settings,
        rate_limits=replace(base_settings.rate_limits, api_ip=RateLimitRule(2, 60)),
    )
    app = create_app(settings, rate_limit_backend=rate_limit_backend, enable_retention_job=False)

    with TestClient(app) as client:
        csrf_allowed = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": allowed_origin},
            json={},
        )
        assert csrf_allowed.status_code == 403
        assert csrf_allowed.headers["access-control-allow-origin"] == allowed_origin
        assert csrf_allowed.headers["access-control-allow-credentials"] == "true"

        csrf_blocked_origin = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": unapproved_origin},
            json={},
        )
        assert csrf_blocked_origin.status_code == 403
        assert "access-control-allow-origin" not in csrf_blocked_origin.headers

        limited_allowed = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": allowed_origin},
            json={},
        )
        assert limited_allowed.status_code == 429
        assert limited_allowed.headers["Retry-After"] == "60"
        assert limited_allowed.headers["access-control-allow-origin"] == allowed_origin
        assert limited_allowed.headers["access-control-allow-credentials"] == "true"
        assert limited_allowed.headers["X-Content-Type-Options"] == "nosniff"

        limited_blocked = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": unapproved_origin},
            json={},
        )
        assert limited_blocked.status_code == 429
        assert "access-control-allow-origin" not in limited_blocked.headers


def test_redis_backend_key_prefix_and_check_health():
    client = FakeRedisClient()
    backend = RedisRateLimitBackend(client, key_prefix="p072:test:prefix:")
    rule = RateLimitRule(2, 60)

    assert backend.check_health() is True
    assert backend.consume("bucket", rule=rule)[0] is True
    assert "p072:test:prefix:bucket" in client.values
    assert "bucket" not in client.values

    client.available = False
    assert backend.check_health() is False
    assert check_rate_limit_backend_health(backend) == "disconnected"
    assert check_rate_limit_backend_health(UnavailableRateLimitBackend()) == "unavailable"


def test_health_ready_reports_redis_status_and_preserves_health_contract(tmp_path):
    client = FakeRedisClient()
    backend = RedisRateLimitBackend(client)
    settings = ApiSettings(database_url=f"sqlite:///{(tmp_path / 'ready-health.sqlite3').as_posix()}")
    app = create_app(settings, rate_limit_backend=backend, enable_retention_job=False)

    with TestClient(app) as test_client:
        health = test_client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "api_version": "1.0.0", "database": "connected"}

        ready = test_client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ok",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "connected",
        }

        client.available = False
        degraded_health = test_client.get("/api/v1/health")
        assert degraded_health.status_code == 200
        assert degraded_health.json() == {
            "status": "ok",
            "api_version": "1.0.0",
            "database": "connected",
        }

        degraded_ready = test_client.get("/api/v1/health/ready")
        assert degraded_ready.status_code == 503
        assert degraded_ready.json() == {
            "status": "degraded",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "disconnected",
        }
        assert "private test connection detail" not in degraded_ready.text


def test_health_ready_reports_unavailable_without_redis_and_unreachable_port_fails_closed(tmp_path):
    unconfigured_settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'unconfigured-redis.sqlite3').as_posix()}"
    )
    unconfigured_app = create_app(unconfigured_settings, enable_retention_job=False)
    with TestClient(unconfigured_app) as test_client:
        ready = test_client.get("/api/v1/health/ready")
        assert ready.status_code == 503
        assert ready.json() == {
            "status": "degraded",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "unavailable",
        }

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    assert closed_port not in {6379, 16379}

    secret_token = "synthetic-redis-password-never-expose"
    unreachable_url = f"redis://:{secret_token}@127.0.0.1:{closed_port}/15"
    unreachable_settings = ApiSettings(
        database_url=f"sqlite:///{(tmp_path / 'unreachable-redis.sqlite3').as_posix()}",
        redis_url=unreachable_url,
        rate_limit_identity_secret="test-identity-secret-that-is-at-least-32-chars",
    )
    unreachable_app = create_app(unreachable_settings, enable_retention_job=False)
    with TestClient(unreachable_app) as test_client:
        ready = test_client.get("/api/v1/health/ready")
        assert ready.status_code == 503
        assert ready.json() == {
            "status": "degraded",
            "api_version": "1.0.0",
            "database": "connected",
            "redis": "disconnected",
        }
        assert secret_token not in ready.text
        assert str(closed_port) not in ready.text
        assert "redis://" not in ready.text

        login = test_client.post(
            "/api/v1/auth/login",
            json={"email": "synthetic@example.test", "password": "not-a-real-password"},
        )
        assert login.status_code == 503
        assert login.json() == {
            "detail": {"code": "rate_limit_unavailable", "message": "Service temporarily unavailable"}
        }
        assert secret_token not in login.text
        assert str(closed_port) not in login.text
        assert "redis://" not in login.text
