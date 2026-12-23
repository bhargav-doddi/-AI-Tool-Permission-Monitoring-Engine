"""Runtime settings for the Phase 6 HTTP API."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hmac
import os
from pathlib import Path
import stat
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from sqlalchemy.engine import make_url
from urllib.parse import urlsplit

from ..audit.checkpoints import AuditCheckpointStore
from ..storage.migration_safety import (
    ALLOWED_CONTAINER_DB_SSL_MODES,
    PROJECT072_POSTGRES_DATABASE,
    PROJECT072_POSTGRES_DRIVER,
    PROJECT072_POSTGRES_HOST,
    PROJECT072_POSTGRES_PORT,
    PROJECT072_POSTGRES_USERNAME,
    parse_bounded_port,
    validate_container_ssl_options,
    validate_private_container_db_host,
)
from .proxy import parse_trusted_proxy_networks, validate_allowed_hosts
from .rate_limits import (
    RateLimitSettings,
    validate_posix_file_stat,
    validate_redis_configuration,
)


PROJECT_ROOT = Path(__file__).resolve().parents[4]
BACKEND_ROOT = PROJECT_ROOT / "backend"
PROTECTED_DATABASE_PATH = (BACKEND_ROOT / "data" / "project072.db").resolve()
ALLOWED_DB_TARGET_MODES = frozenset({"local", "container"})
MAX_SECRET_FILE_BYTES = 65536


def _validate_secret_file_posix_metadata(st: os.stat_result, *, file_env_name: str) -> None:
    """Enforce owner-only UID and permissions for container secret files on POSIX hosts."""
    validate_posix_file_stat(
        st,
        env_name=file_env_name,
        allow_root_owner=False,
        reject_mode_mask=stat.S_IRWXG | stat.S_IRWXO,
        require_owner_read=True,
    )


def _read_secret_file(raw_path: str, *, file_env_name: str) -> str:
    """Read a UTF-8 container secret file safely with symlink, permission, and redaction guards."""
    stripped_path = raw_path.strip()
    if not stripped_path:
        raise ValueError(f"{file_env_name} must be an absolute path")
    path = Path(stripped_path)
    if not path.is_absolute():
        raise ValueError(f"{file_env_name} must be an absolute path")
    if path.is_symlink():
        raise ValueError(f"{file_env_name} must not be a symlink")
    try:
        lstat_info = path.lstat()
    except OSError:
        raise ValueError(f"{file_env_name} could not be accessed") from None
    if stat.S_ISLNK(lstat_info.st_mode):
        raise ValueError(f"{file_env_name} must not be a symlink")
    if not stat.S_ISREG(lstat_info.st_mode):
        raise ValueError(f"{file_env_name} must name a regular file")
    _validate_secret_file_posix_metadata(lstat_info, file_env_name=file_env_name)
    if lstat_info.st_size == 0:
        raise ValueError(f"{file_env_name} must not be empty")
    if lstat_info.st_size > MAX_SECRET_FILE_BYTES:
        raise ValueError(f"{file_env_name} exceeds maximum supported secret size")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise ValueError(f"{file_env_name} could not be accessed") from None
    try:
        fstat_info = os.fstat(fd)
        if not stat.S_ISREG(fstat_info.st_mode):
            raise ValueError(f"{file_env_name} must name a regular file")
        _validate_secret_file_posix_metadata(fstat_info, file_env_name=file_env_name)
        raw_bytes = os.read(fd, MAX_SECRET_FILE_BYTES + 1)
    except OSError:
        raise ValueError(f"{file_env_name} could not be read") from None
    finally:
        os.close(fd)

    if len(raw_bytes) > MAX_SECRET_FILE_BYTES:
        raise ValueError(f"{file_env_name} exceeds maximum supported secret size")
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{file_env_name} must contain valid UTF-8") from None
    value = decoded.rstrip("\r\n")
    if not value or not value.strip():
        raise ValueError(f"{file_env_name} must not be empty")
    return value


def _read_secret_env_or_file(env_name: str, file_env_name: str | None = None) -> str | None:
    """Resolve an optional secret from an environment variable or *_FILE path, never both."""
    target_file_env = file_env_name or f"{env_name}_FILE"
    direct_value = os.getenv(env_name)
    file_value = os.getenv(target_file_env)
    has_direct = direct_value is not None and direct_value != ""
    has_file = file_value is not None and file_value != ""
    if has_direct and has_file:
        raise ValueError(f"{env_name} and {target_file_env} cannot both be configured")
    if has_file:
        assert file_value is not None
        return _read_secret_file(file_value, file_env_name=target_file_env)
    return direct_value or None


def _validate_rsa_public_key_file(key_path: Path, *, env_name: str) -> None:
    """Verify a configured JWT public key path is an existing non-symlink PEM RSA public key."""
    if not key_path.is_absolute():
        raise ValueError(f"{env_name} must be an absolute path")
    if key_path.is_symlink():
        raise ValueError(f"{env_name} must not be a symlink")
    if not key_path.is_file() or key_path.stat().st_size == 0:
        raise ValueError(f"{env_name} must name a non-empty absolute file")
    try:
        key_obj = serialization.load_pem_public_key(key_path.read_bytes())
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError(f"{env_name} is not a valid PEM RSA public key") from None
    if not isinstance(key_obj, RSAPublicKey):
        raise ValueError(f"{env_name} must be an RSA public key")


def _is_https_origin(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        _ = parsed.port
        return (
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def _validate_production_tls_pair(cert_path: Path, key_path: Path) -> None:
    """Verify production TLS certificate readability, parsing, validity, SAN, and key match."""
    try:
        cert_bytes = cert_path.read_bytes()
    except OSError as exc:
        raise ValueError("P072_TLS_CERT_FILE could not be read") from exc
    try:
        key_bytes = key_path.read_bytes()
    except OSError as exc:
        raise ValueError("P072_TLS_KEY_FILE could not be read") from exc

    try:
        certificates = x509.load_pem_x509_certificates(cert_bytes)
    except ValueError as exc:
        raise ValueError("P072_TLS_CERT_FILE is not a valid PEM X.509 certificate") from exc
    if not certificates:
        raise ValueError("P072_TLS_CERT_FILE is not a valid PEM X.509 certificate")
    leaf = certificates[0]

    try:
        private_key = serialization.load_pem_private_key(key_bytes, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("P072_TLS_KEY_FILE is not a valid unencrypted PEM private key") from exc

    cert_pub_der = leaf.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not hmac.compare_digest(cert_pub_der, key_pub_der):
        raise ValueError("TLS certificate and private key do not match")

    now = datetime.now(timezone.utc)
    if now < leaf.not_valid_before_utc:
        raise ValueError("TLS certificate is not yet valid")
    if now >= leaf.not_valid_after_utc:
        raise ValueError("TLS certificate has expired")

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError) as exc:
        raise ValueError("TLS certificate must include a Subject Alternative Name (SAN) extension") from exc
    if not list(san):
        raise ValueError("TLS certificate Subject Alternative Name (SAN) extension must not be empty")


@dataclass(frozen=True)
class ApiSettings:
    project_root: Path = PROJECT_ROOT
    environment: str = "development"
    database_url: str | None = field(default=None, repr=False)
    policy_path: Path = BACKEND_ROOT / "config" / "evaluation_policy.yaml"
    results_path: Path = PROJECT_ROOT / "results"
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")
    auth_mode: str = "real-user"
    database_schema_mode: str = "initialize"
    db_target_mode: str = "local"
    db_container_host: str | None = None
    db_container_port: int = 5432
    db_ssl_mode: str | None = None
    db_ssl_root_cert_file: Path | None = field(default=None, repr=False)
    jwt_private_key_file: Path | None = field(default=None, repr=False)
    jwt_public_key_file: Path | None = field(default=None, repr=False)
    jwt_issuer: str = "project072"
    jwt_audience: str = "project072-api"
    jwt_key_id: str = "active"
    jwt_previous_public_key_file: Path | None = field(default=None, repr=False)
    jwt_previous_key_id: str | None = None
    tls_cert_file: Path | None = field(default=None, repr=False)
    tls_key_file: Path | None = field(default=None, repr=False)
    csrf_secret: str | None = field(default=None, repr=False)
    mfa_encryption_key: str | None = field(default=None, repr=False)
    cookie_same_site: str = "lax"
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = field(default=None, repr=False)
    smtp_password: str | None = field(default=None, repr=False)
    smtp_from_email: str | None = None
    frontend_base_url: str = "http://127.0.0.1:5173"
    redis_url: str | None = field(default=None, repr=False)
    redis_ssl_root_cert_file: Path | None = field(default=None, repr=False)
    rate_limit_identity_secret: str | None = field(default=None, repr=False)
    rate_limits: RateLimitSettings = field(default_factory=RateLimitSettings)
    evaluation_queue_capacity: int = 16
    evaluation_worker_concurrency: int = 1
    evaluation_job_timeout_seconds: int = 120
    evaluation_max_attempts: int = 2
    evaluation_retry_backoff_seconds: int = 5
    audit_checkpoint_directory: Path | None = field(default=None, repr=False)
    audit_checkpoint_private_key_file: Path | None = field(default=None, repr=False)
    audit_checkpoint_trusted_keys_file: Path | None = field(default=None, repr=False)
    audit_checkpoint_private_key_password: str | None = field(default=None, repr=False)
    audit_archive_retention_days: int = 365
    backup_monitoring_status_file: Path | None = field(default=None, repr=False)
    trusted_proxy_ips: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()

    @classmethod
    def from_environment(cls) -> "ApiSettings":
        root = PROJECT_ROOT
        origins = tuple(origin.strip() for origin in os.getenv(
            "P072_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if origin.strip())
        policy = Path(os.getenv("P072_POLICY_FILE", str(BACKEND_ROOT / "config" / "evaluation_policy.yaml")))
        if not policy.is_absolute():
            policy = BACKEND_ROOT / policy
        results = Path(os.getenv("P072_RESULTS_DIR", str(root / "results")))
        if not results.is_absolute():
            results = root / results
        environment = os.getenv("APP_ENV", "development").lower()
        schema_mode = os.getenv("P072_DB_SCHEMA_MODE", "alembic" if environment == "production" else "initialize").lower()
        raw_prev_jwt_pub = (os.getenv("P072_JWT_PREVIOUS_PUBLIC_KEY_FILE") or "").strip()
        raw_redis_ca = (os.getenv("P072_REDIS_SSL_ROOT_CERT_FILE") or "").strip()
        raw_trusted_proxies = os.getenv("P072_TRUSTED_PROXY_IPS")
        trusted_proxy_ips = (
            tuple(item.strip() for item in raw_trusted_proxies.split(","))
            if raw_trusted_proxies and raw_trusted_proxies.strip()
            else ()
        )
        raw_allowed_hosts = os.getenv("P072_ALLOWED_HOSTS")
        allowed_hosts = (
            tuple(item.strip().lower() for item in raw_allowed_hosts.split(","))
            if raw_allowed_hosts and raw_allowed_hosts.strip()
            else ()
        )
        return cls(
            project_root=root,
            environment=environment,
            # No default is intentional: startup must never infer a database target.
            database_url=_read_secret_env_or_file("P072_DATABASE_URL"),
            policy_path=policy.resolve(),
            results_path=results.resolve(),
            cors_origins=origins,
            auth_mode=os.getenv("P072_AUTH_MODE", "real-user").lower(),
            database_schema_mode=schema_mode,
            db_target_mode=os.getenv("P072_DB_TARGET_MODE", "local").strip().lower(),
            db_container_host=(os.getenv("P072_DB_CONTAINER_HOST") or "").strip() or None,
            db_container_port=parse_bounded_port(
                os.getenv("P072_DB_CONTAINER_PORT"),
                default=5432,
                env_name="P072_DB_CONTAINER_PORT",
            ),
            db_ssl_mode=(os.getenv("P072_DB_SSL_MODE") or "").strip().lower() or None,
            db_ssl_root_cert_file=(
                Path(os.environ["P072_DB_SSL_ROOT_CERT_FILE"]).resolve()
                if os.getenv("P072_DB_SSL_ROOT_CERT_FILE") else None
            ),
            jwt_private_key_file=Path(os.environ["P072_JWT_PRIVATE_KEY_FILE"]).resolve() if os.getenv("P072_JWT_PRIVATE_KEY_FILE") else None,
            jwt_public_key_file=Path(os.environ["P072_JWT_PUBLIC_KEY_FILE"]).resolve() if os.getenv("P072_JWT_PUBLIC_KEY_FILE") else None,
            jwt_issuer=os.getenv("P072_JWT_ISSUER", "project072"),
            jwt_audience=os.getenv("P072_JWT_AUDIENCE", "project072-api"),
            jwt_key_id=os.getenv("P072_JWT_KEY_ID", "active"),
            jwt_previous_public_key_file=Path(raw_prev_jwt_pub) if raw_prev_jwt_pub else None,
            jwt_previous_key_id=(os.getenv("P072_JWT_PREVIOUS_KEY_ID") or "").strip() or None,
            tls_cert_file=Path(os.environ["P072_TLS_CERT_FILE"]).resolve() if os.getenv("P072_TLS_CERT_FILE") else None,
            tls_key_file=Path(os.environ["P072_TLS_KEY_FILE"]).resolve() if os.getenv("P072_TLS_KEY_FILE") else None,
            csrf_secret=_read_secret_env_or_file("P072_CSRF_SECRET"),
            mfa_encryption_key=_read_secret_env_or_file("P072_MFA_ENCRYPTION_KEY"),
            cookie_same_site=os.getenv("P072_COOKIE_SAMESITE", "none" if environment == "production" else "lax").lower(),
            smtp_host=os.getenv("P072_SMTP_HOST") or None,
            smtp_port=int(os.getenv("P072_SMTP_PORT", "587")),
            smtp_username=os.getenv("P072_SMTP_USERNAME") or None,
            smtp_password=_read_secret_env_or_file("P072_SMTP_PASSWORD"),
            smtp_from_email=os.getenv("P072_SMTP_FROM_EMAIL") or None,
            frontend_base_url=os.getenv("P072_FRONTEND_BASE_URL", "http://127.0.0.1:5173").rstrip("/"),
            redis_url=_read_secret_env_or_file("P072_REDIS_URL"),
            redis_ssl_root_cert_file=Path(raw_redis_ca) if raw_redis_ca else None,
            rate_limit_identity_secret=_read_secret_env_or_file("P072_RATE_LIMIT_IDENTITY_SECRET"),
            rate_limits=RateLimitSettings.from_environment(),
            evaluation_queue_capacity=int(os.getenv("P072_EVALUATION_QUEUE_CAPACITY", "16")),
            evaluation_worker_concurrency=int(os.getenv("P072_EVALUATION_WORKER_CONCURRENCY", "1")),
            evaluation_job_timeout_seconds=int(os.getenv("P072_EVALUATION_JOB_TIMEOUT_SECONDS", "120")),
            evaluation_max_attempts=int(os.getenv("P072_EVALUATION_MAX_ATTEMPTS", "2")),
            evaluation_retry_backoff_seconds=int(os.getenv("P072_EVALUATION_RETRY_BACKOFF_SECONDS", "5")),
            audit_checkpoint_directory=(
                Path(os.environ["P072_AUDIT_CHECKPOINT_DIR"])
                if os.getenv("P072_AUDIT_CHECKPOINT_DIR") else None
            ),
            audit_checkpoint_private_key_file=(
                Path(os.environ["P072_AUDIT_CHECKPOINT_PRIVATE_KEY_FILE"])
                if os.getenv("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_FILE") else None
            ),
            audit_checkpoint_trusted_keys_file=(
                Path(os.environ["P072_AUDIT_CHECKPOINT_TRUSTED_KEYS_FILE"])
                if os.getenv("P072_AUDIT_CHECKPOINT_TRUSTED_KEYS_FILE") else None
            ),
            audit_checkpoint_private_key_password=_read_secret_env_or_file(
                "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD"
            ),
            audit_archive_retention_days=int(os.getenv("P072_AUDIT_ARCHIVE_RETENTION_DAYS", "365")),
            backup_monitoring_status_file=(
                Path(os.environ["P072_BACKUP_MONITORING_STATUS_FILE"])
                if os.getenv("P072_BACKUP_MONITORING_STATUS_FILE") else None
            ),
            trusted_proxy_ips=trusted_proxy_ips,
            allowed_hosts=allowed_hosts,
        )

    def effective_allowed_hosts(self) -> tuple[str, ...]:
        """Return explicit Host allowlist, or canonical production hosts + container healthcheck loopback."""
        if self.allowed_hosts:
            return validate_allowed_hosts(self.allowed_hosts)
        if self.environment != "production":
            return ()
        derived: list[str] = []
        seen: set[str] = set()
        candidates = [
            urlsplit(self.frontend_base_url).hostname,
            *(urlsplit(origin).hostname for origin in self.cors_origins),
            "127.0.0.1",
            "::1",
            "localhost",
        ]
        for host in candidates:
            if not host:
                continue
            normalized = host.strip().lower()
            if normalized not in seen:
                seen.add(normalized)
                derived.append(normalized)
        return tuple(derived)

    def validate(self) -> None:
        self._validate_database_target()
        if self.auth_mode != "real-user":
            raise RuntimeError("Only real-user authentication is supported")
        if self.database_schema_mode not in {"initialize", "alembic"}:
            raise ValueError("P072_DB_SCHEMA_MODE must be 'initialize' or 'alembic'")
        if self.environment == "production" and self.database_schema_mode != "alembic":
            raise RuntimeError("Production startup requires Alembic-managed schema mode")
        if not self.cors_origins or any(origin == "*" for origin in self.cors_origins):
            raise ValueError("CORS must use an explicit, non-wildcard origin allowlist")
        parse_trusted_proxy_networks(self.trusted_proxy_ips)
        validate_allowed_hosts(self.allowed_hosts)
        if not self.jwt_issuer or not self.jwt_audience or not self.jwt_key_id:
            raise ValueError("JWT issuer, audience, and key identifier must be configured")
        if not 1 <= self.evaluation_queue_capacity <= 1000:
            raise ValueError("P072_EVALUATION_QUEUE_CAPACITY must be between 1 and 1000")
        if not 1 <= self.evaluation_worker_concurrency <= min(self.evaluation_queue_capacity, 16):
            raise ValueError("P072_EVALUATION_WORKER_CONCURRENCY exceeds the safe configured bound")
        if not 1 <= self.evaluation_job_timeout_seconds <= 3600:
            raise ValueError("P072_EVALUATION_JOB_TIMEOUT_SECONDS must be between 1 and 3600")
        if not 1 <= self.evaluation_max_attempts <= 5:
            raise ValueError("P072_EVALUATION_MAX_ATTEMPTS must be between 1 and 5")
        if not 0 <= self.evaluation_retry_backoff_seconds <= 3600:
            raise ValueError("P072_EVALUATION_RETRY_BACKOFF_SECONDS must be between 0 and 3600")
        if not 365 <= self.audit_archive_retention_days <= 3650:
            raise ValueError("P072_AUDIT_ARCHIVE_RETENTION_DAYS must be between 365 and 3650")
        if bool(self.jwt_private_key_file) != bool(self.jwt_public_key_file):
            raise ValueError("Both JWT private and public key files must be configured together")
        if self.environment == "production" and not self.jwt_private_key_file:
            raise RuntimeError("Production requires configured RS256 JWT key files")
        if self.jwt_previous_key_id is not None and not self.jwt_previous_key_id.strip():
            raise ValueError("P072_JWT_PREVIOUS_KEY_ID must not be empty")
        if bool(self.jwt_previous_public_key_file) != bool(self.jwt_previous_key_id):
            raise ValueError(
                "Both P072_JWT_PREVIOUS_PUBLIC_KEY_FILE and P072_JWT_PREVIOUS_KEY_ID must be configured together"
            )
        if self.jwt_previous_public_key_file is not None:
            if not self.jwt_public_key_file:
                raise ValueError("P072_JWT_PREVIOUS_PUBLIC_KEY_FILE requires active JWT key files")
            assert self.jwt_previous_key_id is not None
            if self.jwt_previous_key_id.strip() == self.jwt_key_id:
                raise ValueError("P072_JWT_PREVIOUS_KEY_ID must differ from P072_JWT_KEY_ID")
            _validate_rsa_public_key_file(
                self.jwt_previous_public_key_file,
                env_name="P072_JWT_PREVIOUS_PUBLIC_KEY_FILE",
            )
        checkpoint_paths = (
            self.audit_checkpoint_directory,
            self.audit_checkpoint_private_key_file,
            self.audit_checkpoint_trusted_keys_file,
        )
        if any(checkpoint_paths) and not all(checkpoint_paths):
            raise ValueError("All audit checkpoint paths must be configured together")
        if self.environment == "production" and not all(checkpoint_paths):
            raise RuntimeError("Production requires external signed audit checkpoint configuration")
        if all(checkpoint_paths) and (
            not self.audit_checkpoint_private_key_password
            or len(self.audit_checkpoint_private_key_password) < 16
        ):
            raise RuntimeError(
                "Checkpoint signing requires P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD "
                "with at least 16 characters"
            )
        if not any(checkpoint_paths) and self.audit_checkpoint_private_key_password:
            raise ValueError("Checkpoint signing password requires checkpoint file configuration")
        checkpoint_directory = self.audit_checkpoint_directory
        private_key_file = self.audit_checkpoint_private_key_file
        trusted_keys_file = self.audit_checkpoint_trusted_keys_file
        if (
            checkpoint_directory is not None
            and private_key_file is not None
            and trusted_keys_file is not None
        ):
            if (
                not checkpoint_directory.is_absolute()
                or not checkpoint_directory.is_dir()
                or checkpoint_directory.is_symlink()
            ):
                raise ValueError("P072_AUDIT_CHECKPOINT_DIR must be an existing absolute directory")
            if (
                not private_key_file.is_absolute()
                or not private_key_file.is_file()
                or private_key_file.is_symlink()
                or private_key_file.stat().st_size == 0
            ):
                raise ValueError("P072_AUDIT_CHECKPOINT_PRIVATE_KEY_FILE must name a non-empty absolute file")
            if (
                not trusted_keys_file.is_absolute()
                or not trusted_keys_file.is_file()
                or trusted_keys_file.is_symlink()
                or trusted_keys_file.stat().st_size == 0
            ):
                raise ValueError("P072_AUDIT_CHECKPOINT_TRUSTED_KEYS_FILE must name a non-empty absolute file")
            private_resolved = private_key_file.resolve()
            trusted_resolved = trusted_keys_file.resolve()
            project_resolved = self.project_root.resolve()
            if private_resolved.is_relative_to(project_resolved):
                raise ValueError("Checkpoint signing private key must be stored outside the project")
            if trusted_resolved.is_relative_to(project_resolved):
                raise ValueError("Checkpoint trusted keyring must be stored outside the project")
            if checkpoint_directory.resolve().is_relative_to(project_resolved):
                raise ValueError("Checkpoint ledger must be stored outside the project")
            checkpoint_store = AuditCheckpointStore.from_files(
                checkpoint_directory,
                private_key_file,
                trusted_keys_file,
                self.audit_checkpoint_private_key_password,
            )
            checkpoint_store.verify_writable()
            checkpoint_store.validate_external_ledger()
        if self.backup_monitoring_status_file is not None:
            if not self.backup_monitoring_status_file.is_absolute() or self.backup_monitoring_status_file.is_symlink():
                raise ValueError("P072_BACKUP_MONITORING_STATUS_FILE must be an absolute non-symlink path")
            if self.backup_monitoring_status_file.exists() and not self.backup_monitoring_status_file.is_file():
                raise ValueError("P072_BACKUP_MONITORING_STATUS_FILE must reference a regular file")
            if self.environment == "production" and self.backup_monitoring_status_file.resolve().is_relative_to(
                self.project_root.resolve()
            ):
                raise ValueError("Backup monitoring status file must be stored outside the project in production")
        if self.environment == "production":
            if not self.tls_cert_file or not self.tls_key_file:
                raise RuntimeError("Production requires P072_TLS_CERT_FILE and P072_TLS_KEY_FILE")
            for name, path in (
                ("P072_TLS_CERT_FILE", self.tls_cert_file),
                ("P072_TLS_KEY_FILE", self.tls_key_file),
            ):
                if not path.is_absolute() or not path.is_file() or path.stat().st_size == 0:
                    raise ValueError(f"{name} must name a non-empty absolute file")
            _validate_production_tls_pair(self.tls_cert_file, self.tls_key_file)
            if not _is_https_origin(self.frontend_base_url):
                raise RuntimeError("Production requires an HTTPS P072_FRONTEND_BASE_URL")
            if any(not _is_https_origin(origin) for origin in self.cors_origins):
                raise RuntimeError("Production CORS origins must use HTTPS")
        if self.environment == "production" and (not self.csrf_secret or len(self.csrf_secret) < 32):
            raise RuntimeError("Production requires P072_CSRF_SECRET with at least 32 characters")
        if self.environment == "production" and not self.mfa_encryption_key:
            raise RuntimeError("Production requires P072_MFA_ENCRYPTION_KEY")
        if self.redis_ssl_root_cert_file is not None and not self.redis_url:
            raise ValueError("P072_REDIS_SSL_ROOT_CERT_FILE requires P072_REDIS_URL")
        if self.redis_url:
            try:
                make_url(self.redis_url)
            except Exception:
                raise ValueError("P072_REDIS_URL is not a valid Redis URL") from None
            validate_redis_configuration(
                self.redis_url,
                ssl_root_cert_file=self.redis_ssl_root_cert_file,
            )
            if not self.rate_limit_identity_secret or len(self.rate_limit_identity_secret) < 32:
                raise ValueError("P072_RATE_LIMIT_IDENTITY_SECRET must contain at least 32 characters")
        elif self.environment == "production":
            raise RuntimeError("Production requires P072_REDIS_URL for shared rate limiting")
        if self.cookie_same_site not in {"lax", "strict", "none"}:
            raise ValueError("P072_COOKIE_SAMESITE must be lax, strict, or none")
        if self.cookie_same_site == "none" and self.environment != "production":
            raise ValueError("SameSite=None cookies require production HTTPS")
        smtp_values = (self.smtp_host, self.smtp_username, self.smtp_password, self.smtp_from_email)
        if any(smtp_values) and not all(smtp_values):
            raise ValueError("SMTP host, username, password, and sender must be configured together")
        if not 1 <= self.smtp_port <= 65535:
            raise ValueError("P072_SMTP_PORT must be between 1 and 65535")
        if self.environment == "production" and not all(smtp_values):
            raise RuntimeError("Production requires a configured SMTP email provider")

    def _validate_database_target(self) -> None:
        if self.db_target_mode not in ALLOWED_DB_TARGET_MODES:
            raise ValueError("P072_DB_TARGET_MODE must be 'local' or 'container'")
        validate_container_ssl_options(
            self.db_ssl_mode,
            self.db_ssl_root_cert_file,
            mode_env_name="P072_DB_SSL_MODE",
            cert_env_name="P072_DB_SSL_ROOT_CERT_FILE",
        )

        if self.db_target_mode == "local":
            if self.db_container_host is not None:
                raise ValueError("P072_DB_CONTAINER_HOST is only supported when P072_DB_TARGET_MODE=container")
            if self.db_ssl_mode is not None:
                raise ValueError("P072_DB_SSL_MODE is only supported when P072_DB_TARGET_MODE=container")

        if not self.database_url or not self.database_url.strip():
            raise ValueError("P072_DATABASE_URL must explicitly name a safe database target")
        try:
            url = make_url(self.database_url.strip())
        except Exception as exc:
            raise ValueError("P072_DATABASE_URL is not a valid database URL") from exc

        if url.drivername == "sqlite":
            if self.db_target_mode == "container":
                raise ValueError("SQLite is not permitted in container database-target mode")
            database = url.database
            if not database:
                raise ValueError("SQLite database target must be explicit")
            if database == ":memory:":
                if self.environment == "production":
                    raise ValueError("In-memory SQLite is not a production database target")
                return
            if url.query:
                raise ValueError("SQLite URI/query targets are not permitted for application startup")
            path = Path(database)
            # SQLAlchemy may represent an absolute Windows drive path as /C:/... .
            if os.name == "nt" and len(database) > 3 and database[0] == "/" and database[2:3] == ":":
                path = Path(database[1:])
            if not path.is_absolute():
                raise ValueError("SQLite database path must be absolute and unambiguous")
            resolved = path.resolve(strict=False)
            protected = os.path.normcase(str(PROTECTED_DATABASE_PATH))
            candidate = os.path.normcase(str(resolved))
            same_file = False
            try:
                same_file = resolved.exists() and PROTECTED_DATABASE_PATH.exists() and resolved.samefile(PROTECTED_DATABASE_PATH)
            except OSError:
                pass
            if candidate == protected or same_file:
                raise ValueError("The preserved project database is not an allowed application target")
            return

        if url.get_backend_name() == "postgresql":
            if self.db_target_mode == "container":
                if not self.db_container_host:
                    raise ValueError("P072_DB_CONTAINER_HOST is required when P072_DB_TARGET_MODE=container")
                if not 1 <= self.db_container_port <= 65535:
                    raise ValueError("P072_DB_CONTAINER_PORT must be between 1 and 65535")
                validated_host = validate_private_container_db_host(self.db_container_host)
                if url.query:
                    raise ValueError("Arbitrary PostgreSQL URL query parameters are not permitted")
                if (
                    url.drivername != PROJECT072_POSTGRES_DRIVER
                    or (url.host or "").strip().lower() != validated_host
                    or url.port != self.db_container_port
                    or url.database != PROJECT072_POSTGRES_DATABASE
                    or url.username != PROJECT072_POSTGRES_USERNAME
                    or not url.password
                ):
                    raise ValueError("Container PostgreSQL target does not match configured service endpoint")
                return

            exact_target = (
                url.drivername == PROJECT072_POSTGRES_DRIVER
                and url.host == PROJECT072_POSTGRES_HOST
                and url.port == PROJECT072_POSTGRES_PORT
                and url.database == PROJECT072_POSTGRES_DATABASE
                and url.username == PROJECT072_POSTGRES_USERNAME
                and not url.query
            )
            if exact_target:
                return
            raise ValueError("PostgreSQL target must exactly match the approved Project 072 database")
        raise ValueError("Only explicitly configured SQLite or PostgreSQL targets are supported")
