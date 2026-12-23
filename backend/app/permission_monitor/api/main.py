"""FastAPI application factory for Project 072."""
from contextlib import asynccontextmanager
import asyncio
import logging
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from jwt import InvalidTokenError
from starlette.concurrency import run_in_threadpool
from sqlalchemy.exc import SQLAlchemyError

from ..storage.db import initialize_database, make_engine, make_session_factory
from ..audit.retention import (
    AUDIT_RETENTION_INTERVAL_SECONDS,
    AuditRetentionIntegrityError,
    run_audit_retention,
)
from ..audit.checkpoints import AuditCheckpointError, AuditCheckpointStore
from ..evaluation.jobs import EvaluationWorkerManager
from ..identity.email import SMTPEmailSender
from ..identity.tokens import extract_access_session_id, verify_csrf_token
from ..identity.mfa import decode_key
from .proxy import TrustedProxyAndHostMiddleware, parse_trusted_proxy_networks
from .routes import router
from .auth_routes import router as auth_router
from .rate_limits import (
    RateLimitBackend,
    RateLimitBucket,
    RateLimitExceeded,
    RateLimitUnavailable,
    RedisRateLimitBackend,
    UnavailableRateLimitBackend,
    enforce_rate_limit,
)
from .settings import ApiSettings

logger = logging.getLogger("permission_monitor.api")


async def _audit_retention_loop(
    session_factory,
    stop_event: asyncio.Event,
    checkpoint_store: AuditCheckpointStore | None,
    archive_retention_days: int,
) -> None:
    while not stop_event.is_set():
        try:
            result = await asyncio.to_thread(
                run_audit_retention,
                session_factory,
                checkpoint_store=checkpoint_store,
                archive_retention_days=archive_retention_days,
            )
            if result.status != "succeeded":
                logger.error("Audit retention did not complete (%s)", result.status)
            if result.archive_pruning_skipped:
                logger.warning("Expired audit archives retained because checkpoint signing is unavailable")
        except (AuditCheckpointError, AuditRetentionIntegrityError, SQLAlchemyError) as exc:
            logger.error("Audit retention failed (%s)", type(exc).__name__)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=AUDIT_RETENTION_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            continue


def create_app(
    settings: ApiSettings | None = None,
    *,
    rate_limit_backend: RateLimitBackend | None = None,
    enable_retention_job: bool = True,
    enable_evaluation_workers: bool = True,
) -> FastAPI:
    settings = settings or ApiSettings.from_environment()
    settings.validate()
    effective_rate_limit_backend = rate_limit_backend
    if effective_rate_limit_backend is None:
        effective_rate_limit_backend = (
            RedisRateLimitBackend.from_url(
                settings.redis_url,
                ssl_root_cert_file=settings.redis_ssl_root_cert_file,
            )
            if settings.redis_url else UnavailableRateLimitBackend())
    effective_rate_limit_secret = (
        settings.rate_limit_identity_secret or secrets.token_urlsafe(48))
    if settings.jwt_private_key_file and settings.jwt_public_key_file:
        private_key = settings.jwt_private_key_file.read_bytes()
        public_key = settings.jwt_public_key_file.read_bytes()
    else:
        private_key_obj = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_key = private_key_obj.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        public_key = private_key_obj.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
    private_key_obj = load_pem_private_key(private_key, password=None)
    public_key_obj = load_pem_public_key(public_key)
    if private_key_obj.public_key().public_numbers() != public_key_obj.public_numbers():
        raise RuntimeError("Configured JWT public and private key files do not match")
    jwt_public_keys = {settings.jwt_key_id: public_key_obj}
    if settings.jwt_previous_public_key_file and settings.jwt_previous_key_id:
        previous_public_obj = load_pem_public_key(settings.jwt_previous_public_key_file.read_bytes())
        if not isinstance(previous_public_obj, RSAPublicKey):
            raise RuntimeError("Configured previous JWT public key must be RSA")
        jwt_public_keys[settings.jwt_previous_key_id] = previous_public_obj
    effective_csrf_secret = settings.csrf_secret or secrets.token_urlsafe(48)
    effective_mfa_key = decode_key(settings.mfa_encryption_key) if settings.mfa_encryption_key else secrets.token_bytes(32)
    audit_checkpoint_store = None
    if settings.audit_checkpoint_directory:
        if (
            settings.audit_checkpoint_private_key_file is None
            or settings.audit_checkpoint_trusted_keys_file is None
            or settings.audit_checkpoint_private_key_password is None
        ):
            raise RuntimeError("Audit checkpoint signing, trust, and unlock configuration is incomplete")
        audit_checkpoint_store = AuditCheckpointStore.from_files(
            settings.audit_checkpoint_directory,
            settings.audit_checkpoint_private_key_file,
            settings.audit_checkpoint_trusted_keys_file,
            settings.audit_checkpoint_private_key_password,
        )
        audit_checkpoint_store.validate_external_ledger()
    engine = make_engine(
        settings.database_url,
        ssl_mode=settings.db_ssl_mode,
        ssl_root_cert_file=settings.db_ssl_root_cert_file,
    )
    session_factory = make_session_factory(
        engine,
        info={"audit_checkpoint_store": audit_checkpoint_store} if audit_checkpoint_store else None,
    )
    evaluation_worker_manager = EvaluationWorkerManager(
        session_factory,
        project_root=settings.project_root,
        policy_path=settings.policy_path,
        results_path=settings.results_path,
        concurrency=settings.evaluation_worker_concurrency,
        timeout_seconds=settings.evaluation_job_timeout_seconds,
        max_attempts=settings.evaluation_max_attempts,
        retry_backoff_seconds=settings.evaluation_retry_backoff_seconds,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if settings.database_schema_mode == "initialize":
            if settings.environment == "production":
                raise RuntimeError("Application startup cannot initialize a production database")
            initialize_database(engine)
        stop_event = asyncio.Event()
        retention_task = (
            asyncio.create_task(_audit_retention_loop(
                session_factory,
                stop_event,
                audit_checkpoint_store,
                settings.audit_archive_retention_days,
            ))
            if enable_retention_job else None)
        app.state.audit_retention_task = retention_task
        try:
            if enable_evaluation_workers:
                await asyncio.to_thread(evaluation_worker_manager.start)
            yield
        finally:
            if enable_evaluation_workers:
                await asyncio.to_thread(evaluation_worker_manager.stop)
            if retention_task is not None:
                stop_event.set()
                await retention_task
            effective_rate_limit_backend.close()
            engine.dispose()

    app = FastAPI(title="Project 072 Tool Permission Monitoring API", version="1.0.0",
                  description="Real-user API. All tool requests use the simulated Tool Gateway.",
                  lifespan=lifespan)
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.audit_checkpoint_store = audit_checkpoint_store
    app.state.evaluation_worker_manager = evaluation_worker_manager
    app.state.rate_limit_backend = effective_rate_limit_backend
    app.state.rate_limit_secret = effective_rate_limit_secret
    app.state.rate_limits = settings.rate_limits
    app.state.jwt_private_key = private_key_obj
    app.state.jwt_public_key = public_key_obj
    app.state.jwt_public_keys = jwt_public_keys
    app.state.csrf_secret = effective_csrf_secret
    app.state.mfa_encryption_key = effective_mfa_key
    app.state.email_sender = SMTPEmailSender.from_settings(settings)
    app.include_router(auth_router)
    app.include_router(router)

    @app.middleware("http")
    async def protect_cookie_mutations(request: Request, call_next):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            if origin is not None and origin not in settings.cors_origins:
                return JSONResponse(status_code=403, content={"detail": "Origin is not allowed"})
            public_paths = {
                "/api/v1/auth/register", "/api/v1/auth/verify-email", "/api/v1/auth/login",
                "/api/v1/auth/forgot-password", "/api/v1/auth/reset-password",
                "/api/v1/auth/admin/mfa/setup", "/api/v1/auth/admin/mfa/confirm",
            }
            cookie_only_paths = {"/api/v1/auth/refresh", "/api/v1/auth/logout"}
            if request.url.path.startswith("/api/v1/") and request.url.path not in public_paths:
                # Explicit bearer JWTs are non-ambient credentials for bearer-capable routes;
                # cookie-only session endpoints always require CSRF verification.
                if (
                    request.url.path not in cookie_only_paths
                    and request.headers.get("authorization", "").lower().startswith("bearer ")
                ):
                    return await call_next(request)
                cookie_token = request.cookies.get("p072_csrf", "")
                header_token = request.headers.get("x-csrf-token", "")
                session_id = cookie_token.split(".", 1)[0]
                if (not cookie_token or not secrets.compare_digest(cookie_token, header_token)
                        or not verify_csrf_token(cookie_token, session_id, app.state.csrf_secret)):
                    return JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
                access_cookie = request.cookies.get("p072_access")
                if access_cookie:
                    try:
                        access_sid = extract_access_session_id(
                            settings=settings,
                            public_key=app.state.jwt_public_key,
                            public_keys=getattr(app.state, "jwt_public_keys", None),
                            token=access_cookie,
                        )
                    except (InvalidTokenError, KeyError, TypeError):
                        return JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
                    if not secrets.compare_digest(session_id, access_sid):
                        return JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
        return await call_next(request)

    @app.middleware("http")
    async def enforce_api_rate_limits(request: Request, call_next):
        if (
            request.url.path.startswith("/api/v1/")
            and request.url.path not in {"/api/v1/health", "/api/v1/health/ready"}
        ):
            client_ip = request.client.host if request.client else "unknown"
            bucket = RateLimitBucket("ip", client_ip, settings.rate_limits.api_ip)
            try:
                await run_in_threadpool(
                    enforce_rate_limit,
                    app.state.rate_limit_backend,
                    app.state.rate_limit_secret,
                    "api",
                    (bucket,),
                )
            except RateLimitExceeded as exc:
                return JSONResponse(
                    status_code=429,
                    content={"detail": {"code": "rate_limit_exceeded", "message": "Too many requests"}},
                    headers={"Retry-After": str(exc.retry_after_seconds)},
                )
            except RateLimitUnavailable:
                logger.error("Shared rate-limit backend unavailable")
                return JSONResponse(
                    status_code=503,
                    content={"detail": {"code": "rate_limit_unavailable",
                                        "message": "Service temporarily unavailable"}},
                )
        return await call_next(request)

    # Register CORS outside CSRF/Origin and rate-limit middlewares so 403/429/503
    # rejections still carry allowed-origin CORS headers (LIFO registration order).
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins),
                       allow_credentials=True, allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
                       allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"])

    @app.middleware("http")
    async def enforce_transport_and_security_headers(request: Request, call_next):
        if settings.environment == "production" and request.url.scheme != "https":
            response = JSONResponse(
                status_code=426,
                content={"detail": "HTTPS is required"},
                headers={"Upgrade": "TLS/1.2"},
            )
        else:
            response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
            "form-action 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        if settings.environment == "production" and request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.exception_handler(RequestValidationError)
    async def safe_validation_error(_request: Request, _exc: RequestValidationError):
        # Do not echo invalid inputs; they may contain secrets or personal data.
        return JSONResponse(status_code=422, content={"detail": "Invalid request"})

    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_exceeded(_request: Request, exc: RateLimitExceeded):
        return JSONResponse(
            status_code=429,
            content={"detail": {"code": "rate_limit_exceeded", "message": "Too many requests"}},
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )

    @app.exception_handler(RateLimitUnavailable)
    async def rate_limit_unavailable(_request: Request, _exc: RateLimitUnavailable):
        logger.error("Shared rate-limit backend unavailable")
        return JSONResponse(
            status_code=503,
            content={"detail": {"code": "rate_limit_unavailable",
                                "message": "Service temporarily unavailable"}},
        )

    @app.exception_handler(Exception)
    async def safe_unhandled_error(_request: Request, exc: Exception):
        # Record only the exception class; never log request bodies, headers or tokens.
        logger.error("Unhandled API error (%s)", type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    trusted_proxy_networks = parse_trusted_proxy_networks(settings.trusted_proxy_ips)
    effective_hosts = settings.effective_allowed_hosts()
    app.state.trusted_proxy_networks = trusted_proxy_networks
    app.state.allowed_hosts = effective_hosts
    # Register outermost ASGI middleware last (LIFO) so Host validation and trusted-proxy
    # client IP / scheme resolution occur before transport, CORS, rate-limit, and CSRF checks.
    app.add_middleware(
        TrustedProxyAndHostMiddleware,
        trusted_proxy_networks=trusted_proxy_networks,
        allowed_hosts=effective_hosts,
    )

    return app


app = create_app()
