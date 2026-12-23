"""Authenticated encrypted logical backup and verification for PostgreSQL."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy.engine import URL, make_url

from .migration_safety import (
    ALLOWED_CONTAINER_MIGRATION_USERS,
    PROJECT072_POSTGRES_DATABASE,
    PROJECT072_POSTGRES_HOST,
    PROJECT072_POSTGRES_PORT,
    _parse_truthy_flag,
    parse_bounded_port,
    validate_container_ssl_options,
    validate_migration_target,
    validate_private_container_db_host,
)

ALLOWED_CONTAINER_BACKUP_USERS = frozenset({"p072_backup_ro"})

BACKUP_MAGIC = b"P072BAK1"
BACKUP_ENCRYPTION_ALGORITHM = "X25519-HKDF-SHA256-AES-256-GCM"
DEFAULT_CHUNK_SIZE = 1024 * 1024
PG_CUSTOM_DUMP_MAGIC = b"PGDMP"
_BACKUP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_TOP_LEVEL_MANIFEST_KEYS = frozenset({
    "version",
    "backup_id",
    "created_at_utc",
    "database",
    "format",
    "encryption",
    "artifact_filename",
    "ciphertext_size_bytes",
    "ciphertext_sha256",
    "plaintext_size_bytes",
    "plaintext_sha256",
})
_DATABASE_MANIFEST_KEYS = frozenset({"dialect", "host", "port", "name"})
_ENCRYPTION_MANIFEST_KEYS = frozenset({"algorithm", "key_fingerprint", "chunk_size"})
_WINDOWS_DEFAULT_PG_BIN = Path(r"C:\Program Files\PostgreSQL\18\bin")
_SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "OS",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
)


class BackupError(RuntimeError):
    """Base failure for backup or verification operations."""


class BackupTargetError(BackupError):
    """Configured backup target violated safety or isolation rules."""


class BackupToolError(BackupError):
    """Required PostgreSQL client executable is missing or failed."""


class BackupVerificationError(BackupError):
    """Backup manifest, digest, ciphertext authentication, or key failed verification."""


@dataclass(frozen=True)
class BackupKeyPair:
    public_key: x25519.X25519PublicKey
    private_key: x25519.X25519PrivateKey
    key_fingerprint: str


@dataclass(frozen=True)
class BackupResult:
    backup_id: str
    artifact_path: Path
    manifest_path: Path
    ciphertext_sha256: str
    plaintext_sha256: str
    ciphertext_size_bytes: int
    plaintext_size_bytes: int
    key_fingerprint: str


@dataclass(frozen=True)
class VerificationResult:
    backup_id: str
    ciphertext_sha256: str
    plaintext_sha256: str | None
    decrypted_verified: bool
    decrypted_output_path: Path | None
    database: dict[str, object]


def key_fingerprint(public_key: x25519.X25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def generate_test_backup_keypair() -> BackupKeyPair:
    """Generate an ephemeral X25519 keypair for tests or rehearsal drills."""
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return BackupKeyPair(
        public_key=public_key,
        private_key=private_key,
        key_fingerprint=key_fingerprint(public_key),
    )


def save_public_key_pem(public_key: x25519.X25519PublicKey, path: Path) -> None:
    pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem)


def save_private_key_pem(
    private_key: x25519.X25519PrivateKey,
    path: Path,
    *,
    password: str | None = None,
) -> None:
    encryption = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    )
    path.write_bytes(pem)


def load_public_key_pem(path: Path) -> x25519.X25519PublicKey:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise BackupVerificationError("Backup public key could not be loaded") from exc
    if not isinstance(key, x25519.X25519PublicKey):
        raise BackupVerificationError("Backup public key must be X25519")
    return key


def load_private_key_pem(path: Path, *, password: str | None = None) -> x25519.X25519PrivateKey:
    try:
        raw_pw = password.encode("utf-8") if password is not None else None
        key = serialization.load_pem_private_key(path.read_bytes(), password=raw_pw)
    except (OSError, ValueError, TypeError) as exc:
        raise BackupVerificationError("Backup private key could not be loaded") from exc
    if not isinstance(key, x25519.X25519PrivateKey):
        raise BackupVerificationError("Backup private key must be X25519")
    return key


def resolve_database_url_from_env(
    value_env: str = "P072_BACKUP_DATABASE_URL",
    file_env: str = "P072_BACKUP_DATABASE_URL_FILE",
) -> str:
    """Resolve database URL from env var or mounted secret file without leaking contents."""
    raw_value = (os.getenv(value_env) or "").strip()
    raw_file = (os.getenv(file_env) or "").strip()
    if raw_value and raw_file:
        raise BackupTargetError(f"Set only one of {value_env} or {file_env}, not both")
    if raw_file:
        secret_path = Path(raw_file)
        if secret_path.is_symlink() or not secret_path.is_file():
            raise BackupTargetError(f"{file_env} must name an existing non-symlink secret file")
        try:
            content = secret_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise BackupTargetError(f"{file_env} could not be read cleanly") from exc
        if not content:
            raise BackupTargetError(f"{file_env} secret file is empty")
        return content
    if not raw_value:
        raise BackupTargetError(f"Set {file_env} or {value_env} before running database backup/restore")
    return raw_value


def _resolve_container_ssl_settings(
    *,
    ssl_mode: str | None,
    ssl_root_cert_file: Path | None,
    mode_env_name: str,
    cert_env_name: str,
) -> tuple[str, Path]:
    """Validate mandatory verify-full TLS settings for container PostgreSQL targets."""
    effective_mode = ssl_mode if ssl_mode is not None else (os.getenv(mode_env_name) or None)
    effective_cert = ssl_root_cert_file
    if effective_cert is None:
        raw_cert = (os.getenv(cert_env_name) or "").strip()
        if raw_cert:
            candidate = Path(raw_cert)
            if candidate.is_symlink():
                raise BackupTargetError(f"{cert_env_name} must not be a symbolic link")
            effective_cert = candidate.resolve()
    elif effective_cert.is_symlink():
        raise BackupTargetError(f"{cert_env_name} must not be a symbolic link")

    try:
        normalized_mode, validated_cert = validate_container_ssl_options(
            effective_mode,
            effective_cert,
            mode_env_name=mode_env_name,
            cert_env_name=cert_env_name,
        )
    except ValueError as exc:
        raise BackupTargetError(str(exc)) from exc

    if normalized_mode != "verify-full" or validated_cert is None:
        raise BackupTargetError(
            f"Container PostgreSQL backup/restore requires {mode_env_name}=verify-full and {cert_env_name}"
        )
    return normalized_mode, validated_cert


def validate_backup_database_url(
    database_url: str,
    *,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
) -> URL:
    """Ensure backup targets an explicit PostgreSQL database obeying environment guards."""
    if not database_url or not database_url.strip():
        raise BackupTargetError("Backup database URL must be explicitly provided")
    try:
        parsed = make_url(database_url.strip())
    except Exception as exc:
        raise BackupTargetError("Backup database URL is invalid") from exc

    if parsed.get_backend_name() != "postgresql":
        raise BackupTargetError("PostgreSQL backups require a postgresql URL")
    if not parsed.host or parsed.port is None or not parsed.database or not parsed.username:
        raise BackupTargetError("Backup PostgreSQL URL must include host, port, database, and username")

    if target_mode == "disposable":
        try:
            validate_migration_target(database_url, "disposable")
        except ValueError as exc:
            raise BackupTargetError(str(exc)) from exc
        if parsed.port == PROJECT072_POSTGRES_PORT or parsed.database == PROJECT072_POSTGRES_DATABASE:
            raise BackupTargetError("Disposable backup target must never point at the live project072 database")
        return parsed

    if target_mode == "approved-local":
        if (
            parsed.host == PROJECT072_POSTGRES_HOST
            and parsed.port == PROJECT072_POSTGRES_PORT
            and parsed.database == PROJECT072_POSTGRES_DATABASE
            and not parsed.query
        ):
            return parsed
        raise BackupTargetError("approved-local backup target requires the exact local project072 PostgreSQL target")

    if target_mode == "container":
        if parsed.query:
            raise BackupTargetError("Arbitrary PostgreSQL URL query parameters are not permitted")
        if not parsed.password:
            raise BackupTargetError("Container backup PostgreSQL URL must include password credentials")
        effective_host = (
            container_host if container_host is not None else (os.getenv("P072_BACKUP_CONTAINER_HOST") or None)
        )
        if not effective_host or not effective_host.strip():
            raise BackupTargetError("P072_BACKUP_CONTAINER_HOST is required for container backup targets")
        try:
            validated_host = validate_private_container_db_host(
                effective_host, env_name="P072_BACKUP_CONTAINER_HOST"
            )
            if isinstance(container_port, int):
                if not 1 <= container_port <= 65535:
                    raise ValueError("P072_BACKUP_CONTAINER_PORT must be between 1 and 65535")
                effective_port = container_port
            else:
                raw_port = container_port if container_port is not None else os.getenv("P072_BACKUP_CONTAINER_PORT")
                effective_port = parse_bounded_port(
                    raw_port, default=5432, env_name="P072_BACKUP_CONTAINER_PORT"
                )
        except ValueError as exc:
            raise BackupTargetError(str(exc)) from exc

        _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_BACKUP_SSL_MODE",
            cert_env_name="P072_BACKUP_SSL_ROOT_CERT_FILE",
        )

        if (parsed.host or "").strip().lower() != validated_host or parsed.port != effective_port:
            raise BackupTargetError("Container backup target does not match configured PostgreSQL service endpoint")

        db_name = parsed.database or ""
        if db_name == PROJECT072_POSTGRES_DATABASE:
            if (parsed.username or "") not in ALLOWED_CONTAINER_BACKUP_USERS:
                raise BackupTargetError(
                    "Container backup of project072 requires least-privilege role p072_backup_ro"
                )
            return parsed
        if db_name.startswith("p072_migration_tmp_"):
            return parsed
        raise BackupTargetError(
            "Container backup database name must be 'project072' or 'p072_migration_tmp_*'"
        )

    raise BackupTargetError("target_mode must be 'disposable', 'approved-local', or 'container'")


def resolve_pg_dump_executable(explicit_path: Path | None = None) -> Path:
    if explicit_path is not None:
        resolved = explicit_path.resolve()
        if resolved.is_file():
            return resolved
        raise BackupToolError("Configured pg_dump executable was not found")

    which = shutil.which("pg_dump")
    if which:
        candidate = Path(os.path.abspath(which))
        # On Debian/Ubuntu, /usr/bin/pg_dump symlinks to pg_wrapper which inspects argv[0].
        resolved = candidate.resolve()
        if resolved.name == "pg_wrapper":
            direct = Path("/usr/lib/postgresql/18/bin/pg_dump")
            return direct if direct.is_file() else candidate
        return resolved

    if os.name == "nt":
        candidate = _WINDOWS_DEFAULT_PG_BIN / "pg_dump.exe"
        if candidate.is_file():
            return candidate
    raise BackupToolError("pg_dump executable was not found on PATH or standard install paths")


def _sanitized_subprocess_env(
    *,
    pgpass_path: Path | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
) -> dict[str, str]:
    env = {
        key: os.environ[key]
        for key in _SAFE_SUBPROCESS_ENV_KEYS
        if key in os.environ and os.environ[key]
    }
    env["PGCONNECT_TIMEOUT"] = "10"
    env["PGAPPNAME"] = "p072_backup"
    if pgpass_path is not None:
        env["PGPASSFILE"] = str(pgpass_path)
    if ssl_mode is not None:
        env["PGSSLMODE"] = ssl_mode
    if ssl_root_cert_file is not None:
        env["PGSSLROOTCERT"] = str(ssl_root_cert_file)
    return env


def _escape_pgpass_field(value: str) -> str:
    return value.replace("\\", "\\\\").replace(":", "\\:")


def _write_pgpass_file(path: Path, url: URL) -> None:
    line = ":".join((
        _escape_pgpass_field(url.host or ""),
        str(url.port or ""),
        _escape_pgpass_field(url.database or ""),
        _escape_pgpass_field(url.username or ""),
        _escape_pgpass_field(url.password or ""),
    ))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
        handle.flush()


def _scrub_secret_text(text: str, secret: str | None = None) -> str:
    cleaned = text.strip()
    cleaned = re.sub(
        r"(postgres(?:ql(?:\+psycopg2)?)?://[^:\s]+:)[^@\s]+(@)",
        r"\1[REDACTED]\2",
        cleaned,
        flags=re.IGNORECASE,
    )
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned[:400]


def _derive_dek(
    shared_secret: bytes,
    *,
    salt: bytes,
    header_bytes: bytes,
) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"p072-pg-backup-v1:" + header_bytes,
    )
    return hkdf.derive(shared_secret)


def _chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    tail = int.from_bytes(base_nonce[4:], "big") ^ chunk_index
    return base_nonce[:4] + tail.to_bytes(8, "big")


def _chunk_aad(header_bytes: bytes, chunk_index: int, *, is_last: bool) -> bytes:
    return header_bytes + struct.pack(">QB", chunk_index, 1 if is_last else 0)


def encrypt_file_authenticated(
    source_path: Path,
    destination_path: Path,
    *,
    public_key: x25519.X25519PublicKey,
    backup_id: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    archive_format: str = "pg_dump_custom",
) -> tuple[str, str, int, int]:
    """Stream-encrypt source_path into destination_path using X25519+AES-256-GCM.

    Returns (ciphertext_sha256, plaintext_sha256, ciphertext_size_bytes, plaintext_size_bytes).
    """
    if chunk_size < 1024:
        raise ValueError("chunk_size must be at least 1024 bytes")

    ephemeral_private = x25519.X25519PrivateKey.generate()
    ephemeral_public_raw = ephemeral_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    shared_secret = ephemeral_private.exchange(public_key)
    salt = os.urandom(16)
    base_nonce = os.urandom(12)
    header_bytes = json.dumps(
        {
            "algorithm": BACKUP_ENCRYPTION_ALGORITHM,
            "backup_id": backup_id,
            "chunk_size": chunk_size,
            "format": archive_format,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    dek = _derive_dek(shared_secret, salt=salt, header_bytes=header_bytes)
    aead = AESGCM(dek)

    plain_hash = hashlib.sha256()
    cipher_hash = hashlib.sha256()
    plain_size = 0
    cipher_size = 0

    def _write_and_hash(handle, data: bytes) -> None:
        nonlocal cipher_size
        handle.write(data)
        cipher_hash.update(data)
        cipher_size += len(data)

    with source_path.open("rb") as src, destination_path.open("wb") as dst:
        preamble = (
            BACKUP_MAGIC
            + ephemeral_public_raw
            + salt
            + base_nonce
            + struct.pack(">I", len(header_bytes))
            + header_bytes
        )
        _write_and_hash(dst, preamble)

        chunk_index = 0
        current = src.read(chunk_size)
        while True:
            nxt = src.read(chunk_size)
            is_last = len(nxt) == 0
            plain_hash.update(current)
            plain_size += len(current)
            aad = _chunk_aad(header_bytes, chunk_index, is_last=is_last)
            encrypted = aead.encrypt(_chunk_nonce(base_nonce, chunk_index), current, aad)
            _write_and_hash(dst, struct.pack(">I", len(encrypted)))
            _write_and_hash(dst, encrypted)
            if is_last:
                break
            current = nxt
            chunk_index += 1

        dst.flush()
        os.fsync(dst.fileno())

    return cipher_hash.hexdigest(), plain_hash.hexdigest(), cipher_size, plain_size


def decrypt_file_authenticated(
    encrypted_path: Path,
    *,
    private_key: x25519.X25519PrivateKey,
    expected_backup_id: str | None = None,
    destination_path: Path | None = None,
    expected_format: str = "pg_dump_custom",
) -> tuple[str, int, bytes]:
    """Decrypt and authenticate an encrypted backup, returning (plaintext_sha256, plaintext_size, header_magic)."""
    plain_hash = hashlib.sha256()
    plain_size = 0
    leading_bytes = bytearray()

    with encrypted_path.open("rb") as src:
        magic = src.read(len(BACKUP_MAGIC))
        if magic != BACKUP_MAGIC:
            raise BackupVerificationError("Encrypted backup header magic is invalid")
        ephemeral_raw = src.read(32)
        salt = src.read(16)
        base_nonce = src.read(12)
        header_len_raw = src.read(4)
        if len(ephemeral_raw) != 32 or len(salt) != 16 or len(base_nonce) != 12 or len(header_len_raw) != 4:
            raise BackupVerificationError("Encrypted backup envelope is truncated")
        (header_len,) = struct.unpack(">I", header_len_raw)
        if header_len == 0 or header_len > 65536:
            raise BackupVerificationError("Encrypted backup metadata length is invalid")
        header_bytes = src.read(header_len)
        if len(header_bytes) != header_len:
            raise BackupVerificationError("Encrypted backup metadata is truncated")
        try:
            header = json.loads(header_bytes.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupVerificationError("Encrypted backup metadata is malformed") from exc
        if not isinstance(header, dict) or set(header) != {"algorithm", "backup_id", "chunk_size", "format"}:
            raise BackupVerificationError("Encrypted backup envelope metadata shape is invalid")
        if (
            header.get("algorithm") != BACKUP_ENCRYPTION_ALGORITHM
            or header.get("format") != expected_format
            or isinstance(header.get("chunk_size"), bool)
            or not isinstance(header.get("chunk_size"), int)
            or header["chunk_size"] < 1024
        ):
            raise BackupVerificationError("Encrypted backup envelope metadata values are invalid")
        if expected_backup_id is not None and header.get("backup_id") != expected_backup_id:
            raise BackupVerificationError("Backup ID inside encrypted envelope does not match manifest")

        try:
            ephemeral_pub = x25519.X25519PublicKey.from_public_bytes(ephemeral_raw)
            shared_secret = private_key.exchange(ephemeral_pub)
        except ValueError as exc:
            raise BackupVerificationError("Invalid ephemeral backup key") from exc
        dek = _derive_dek(shared_secret, salt=salt, header_bytes=header_bytes)
        aead = AESGCM(dek)

        out_handle = destination_path.open("wb") if destination_path is not None else None
        try:
            chunk_index = 0
            while True:
                length_raw = src.read(4)
                if not length_raw:
                    raise BackupVerificationError("Encrypted backup ended unexpectedly without final chunk")
                if len(length_raw) != 4:
                    raise BackupVerificationError("Encrypted backup chunk framing is truncated")
                (cipher_len,) = struct.unpack(">I", length_raw)
                if cipher_len < 16:
                    raise BackupVerificationError("Encrypted backup chunk length is invalid")
                cipher_chunk = src.read(cipher_len)
                if len(cipher_chunk) != cipher_len:
                    raise BackupVerificationError("Encrypted backup chunk payload is truncated")

                peek = src.read(1)
                is_last = len(peek) == 0
                if peek:
                    src.seek(-1, os.SEEK_CUR)

                aad = _chunk_aad(header_bytes, chunk_index, is_last=is_last)
                try:
                    plain_chunk = aead.decrypt(_chunk_nonce(base_nonce, chunk_index), cipher_chunk, aad)
                except InvalidTag as exc:
                    raise BackupVerificationError(
                        "Encrypted backup authentication failed (wrong key or tampered ciphertext)"
                    ) from exc

                if len(leading_bytes) < len(PG_CUSTOM_DUMP_MAGIC):
                    needed = len(PG_CUSTOM_DUMP_MAGIC) - len(leading_bytes)
                    leading_bytes.extend(plain_chunk[:needed])
                plain_hash.update(plain_chunk)
                plain_size += len(plain_chunk)
                if out_handle is not None:
                    out_handle.write(plain_chunk)
                if is_last:
                    break
                chunk_index += 1

            if out_handle is not None:
                out_handle.flush()
                os.fsync(out_handle.fileno())
        finally:
            if out_handle is not None:
                out_handle.close()

    return plain_hash.hexdigest(), plain_size, bytes(leading_bytes)


def _atomic_write_json(tmp_path: Path, destination_path: Path, payload: dict[str, object]) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    with tmp_path.open("wb") as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, destination_path)


def backup_postgresql(
    *,
    database_url: str,
    output_dir: Path,
    encryption_public_key: x25519.X25519PublicKey,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    pg_dump_path: Path | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> BackupResult:
    """Create an atomic, encrypted PostgreSQL custom-format logical backup + SHA-256 manifest."""
    parsed_url = validate_backup_database_url(
        database_url,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
    )
    resolved_ssl_mode: str | None = None
    resolved_ssl_cert: Path | None = None
    if target_mode == "container":
        resolved_ssl_mode, resolved_ssl_cert = _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_BACKUP_SSL_MODE",
            cert_env_name="P072_BACKUP_SSL_ROOT_CERT_FILE",
        )
    pg_dump_exe = resolve_pg_dump_executable(pg_dump_path)
    resolved_output = output_dir.resolve()
    resolved_output.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    backup_id = f"pg-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    artifact_name = f"{backup_id}.pgdump.enc"
    manifest_name = f"{backup_id}.manifest.json"
    final_artifact = resolved_output / artifact_name
    final_manifest = resolved_output / manifest_name

    temp_root = Path(tempfile.mkdtemp(prefix=".p072-backup-tmp-", dir=str(resolved_output)))
    committed_artifact = False
    committed_manifest = False
    pgpass_dir = Path(tempfile.mkdtemp(prefix=".p072-pgpass-"))
    try:
        pgpass_file = pgpass_dir / ".pgpass"
        _write_pgpass_file(pgpass_file, parsed_url)
        raw_dump = temp_root / "dump.pgdump"
        tmp_encrypted = temp_root / artifact_name
        tmp_manifest = temp_root / manifest_name

        cmd = [
            str(pg_dump_exe),
            "--format=custom",
            "--no-password",
            f"--host={parsed_url.host}",
            f"--port={parsed_url.port}",
            f"--username={parsed_url.username}",
            f"--dbname={parsed_url.database}",
            f"--file={raw_dump}",
        ]
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                env=_sanitized_subprocess_env(
                    pgpass_path=pgpass_file,
                    ssl_mode=resolved_ssl_mode,
                    ssl_root_cert_file=resolved_ssl_cert,
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
        except OSError as exc:
            raise BackupToolError(f"Failed to execute pg_dump ({type(exc).__name__})") from exc
        except subprocess.TimeoutExpired as exc:
            raise BackupToolError("pg_dump timed out before completing backup") from exc
        finally:
            pgpass_file.unlink(missing_ok=True)

        if proc.returncode != 0:
            detail = _scrub_secret_text(proc.stderr or proc.stdout or "", parsed_url.password)
            raise BackupToolError(
                f"pg_dump failed with exit code {proc.returncode}"
                + (f": {detail}" if detail else "")
            )
        if not raw_dump.is_file() or raw_dump.stat().st_size == 0:
            raise BackupToolError("pg_dump completed without producing a valid dump file")

        cipher_sha, plain_sha, cipher_size, plain_size = encrypt_file_authenticated(
            raw_dump,
            tmp_encrypted,
            public_key=encryption_public_key,
            backup_id=backup_id,
            chunk_size=chunk_size,
        )
        raw_dump.unlink(missing_ok=True)

        pub_fingerprint = key_fingerprint(encryption_public_key)
        manifest: dict[str, object] = {
            "version": 1,
            "backup_id": backup_id,
            "created_at_utc": now.isoformat().replace("+00:00", "Z"),
            "database": {
                "dialect": "postgresql",
                "host": parsed_url.host,
                "port": parsed_url.port,
                "name": parsed_url.database,
            },
            "format": "pg_dump_custom",
            "encryption": {
                "algorithm": BACKUP_ENCRYPTION_ALGORITHM,
                "key_fingerprint": pub_fingerprint,
                "chunk_size": chunk_size,
            },
            "artifact_filename": artifact_name,
            "ciphertext_size_bytes": cipher_size,
            "ciphertext_sha256": cipher_sha,
            "plaintext_size_bytes": plain_size,
            "plaintext_sha256": plain_sha,
        }

        os.replace(tmp_encrypted, final_artifact)
        committed_artifact = True
        _atomic_write_json(tmp_manifest, final_manifest, manifest)
        committed_manifest = True

        return BackupResult(
            backup_id=backup_id,
            artifact_path=final_artifact,
            manifest_path=final_manifest,
            ciphertext_sha256=cipher_sha,
            plaintext_sha256=plain_sha,
            ciphertext_size_bytes=cipher_size,
            plaintext_size_bytes=plain_size,
            key_fingerprint=pub_fingerprint,
        )
    except BaseException:
        if committed_artifact and not committed_manifest:
            final_artifact.unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(pgpass_dir, ignore_errors=True)
        shutil.rmtree(temp_root, ignore_errors=True)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_manifest_payload(manifest: object, manifest_path: Path) -> tuple[dict[str, object], Path]:
    if not isinstance(manifest, dict) or set(manifest) != _TOP_LEVEL_MANIFEST_KEYS:
        raise BackupVerificationError("Backup manifest contains missing or unexpected fields")
    if not _is_strict_int(manifest["version"]) or manifest["version"] != 1:
        raise BackupVerificationError("Unsupported backup manifest version")
    if manifest["format"] != "pg_dump_custom":
        raise BackupVerificationError("Unsupported backup format")

    backup_id = manifest["backup_id"]
    if not isinstance(backup_id, str) or not _BACKUP_ID_RE.fullmatch(backup_id):
        raise BackupVerificationError("Backup manifest backup_id is invalid")

    created_at = manifest["created_at_utc"]
    if not isinstance(created_at, str) or not created_at.endswith("Z"):
        raise BackupVerificationError("Backup manifest timestamp must be UTC")
    try:
        parsed_created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BackupVerificationError("Backup manifest timestamp is invalid") from exc
    if parsed_created.tzinfo is None or parsed_created.utcoffset() != timezone.utc.utcoffset(parsed_created):
        raise BackupVerificationError("Backup manifest timestamp must be timezone-aware UTC")

    expected_manifest_name = f"{backup_id}.manifest.json"
    if manifest_path.name != expected_manifest_name:
        raise BackupVerificationError("Backup manifest filename does not match backup_id")

    artifact_name = manifest["artifact_filename"]
    expected_artifact_name = f"{backup_id}.pgdump.enc"
    if (
        not isinstance(artifact_name, str)
        or "/" in artifact_name
        or "\\" in artifact_name
        or Path(artifact_name).name != artifact_name
        or artifact_name != expected_artifact_name
    ):
        raise BackupVerificationError("Backup manifest artifact_filename is invalid or inconsistent")

    database = manifest["database"]
    if not isinstance(database, dict) or set(database) != _DATABASE_MANIFEST_KEYS:
        raise BackupVerificationError("Backup manifest database metadata is invalid")
    if (
        database["dialect"] != "postgresql"
        or not isinstance(database["host"], str)
        or not database["host"]
        or not _is_strict_int(database["port"])
        or not 1 <= database["port"] <= 65535
        or not isinstance(database["name"], str)
        or not database["name"]
    ):
        raise BackupVerificationError("Backup manifest database metadata values are invalid")

    encryption = manifest["encryption"]
    if not isinstance(encryption, dict) or set(encryption) != _ENCRYPTION_MANIFEST_KEYS:
        raise BackupVerificationError("Backup manifest encryption metadata is invalid")
    if (
        encryption["algorithm"] != BACKUP_ENCRYPTION_ALGORITHM
        or not isinstance(encryption["key_fingerprint"], str)
        or not _SHA256_HEX_RE.fullmatch(encryption["key_fingerprint"])
        or not _is_strict_int(encryption["chunk_size"])
        or encryption["chunk_size"] < 1024
    ):
        raise BackupVerificationError("Backup manifest encryption metadata values are invalid")

    for size_field in ("ciphertext_size_bytes", "plaintext_size_bytes"):
        if not _is_strict_int(manifest[size_field]) or manifest[size_field] <= 0:
            raise BackupVerificationError(f"Backup manifest {size_field} is invalid")
    for sha_field in ("ciphertext_sha256", "plaintext_sha256"):
        value = manifest[sha_field]
        if not isinstance(value, str) or not _SHA256_HEX_RE.fullmatch(value):
            raise BackupVerificationError(f"Backup manifest {sha_field} is invalid")

    artifact_path = manifest_path.parent / artifact_name
    if artifact_path.is_symlink():
        raise BackupVerificationError("Encrypted backup artifact must not be a symbolic link")
    if not artifact_path.is_file():
        raise BackupVerificationError("Encrypted backup artifact is missing")
    return manifest, artifact_path


def _commit_new_file_exclusively(staged_path: Path, destination_path: Path) -> None:
    """Commit staged_path to destination_path without overwriting an existing target."""
    if destination_path.is_symlink() or destination_path.exists():
        raise BackupVerificationError("Refusing to overwrite existing decrypted output path")
    try:
        os.link(staged_path, destination_path)
    except FileExistsError as exc:
        raise BackupVerificationError("Refusing to overwrite existing decrypted output path") from exc
    except OSError:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(destination_path, flags, 0o600)
        except FileExistsError as exc:
            raise BackupVerificationError("Refusing to overwrite existing decrypted output path") from exc
        with os.fdopen(fd, "wb") as dst, staged_path.open("rb") as src:
            shutil.copyfileobj(src, dst, length=DEFAULT_CHUNK_SIZE)
            dst.flush()
            os.fsync(dst.fileno())
    else:
        staged_path.unlink(missing_ok=True)


def verify_backup(
    manifest_path: Path,
    *,
    private_key: x25519.X25519PrivateKey | None = None,
    decrypted_output_path: Path | None = None,
) -> VerificationResult:
    """Verify backup manifest, ciphertext SHA-256, and optionally decrypt + verify plaintext SHA-256."""
    if manifest_path.is_symlink():
        raise BackupVerificationError("Backup manifest must not be a symbolic link")
    resolved_manifest = manifest_path.resolve()
    if resolved_manifest.is_symlink() or not resolved_manifest.is_file():
        raise BackupVerificationError("Backup manifest file is missing")
    try:
        raw_manifest = json.loads(resolved_manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupVerificationError("Backup manifest could not be read or parsed") from exc

    manifest, artifact_path = _validate_manifest_payload(raw_manifest, resolved_manifest)
    resolved_artifact = artifact_path.resolve()

    actual_cipher_hash = hashlib.sha256()
    actual_cipher_size = 0
    with resolved_artifact.open("rb") as handle:
        while chunk := handle.read(DEFAULT_CHUNK_SIZE):
            actual_cipher_hash.update(chunk)
            actual_cipher_size += len(chunk)

    expected_cipher_sha = str(manifest["ciphertext_sha256"])
    if actual_cipher_size != manifest["ciphertext_size_bytes"]:
        raise BackupVerificationError("Encrypted backup file size does not match manifest")
    if not hmac.compare_digest(actual_cipher_hash.hexdigest(), expected_cipher_sha):
        raise BackupVerificationError("Encrypted backup checksum does not match manifest")

    if private_key is None:
        if decrypted_output_path is not None:
            raise BackupVerificationError("Decrypted output requires a backup private key")
        return VerificationResult(
            backup_id=str(manifest["backup_id"]),
            ciphertext_sha256=expected_cipher_sha,
            plaintext_sha256=None,
            decrypted_verified=False,
            decrypted_output_path=None,
            database=dict(manifest["database"]),
        )

    expected_fingerprint = str(manifest["encryption"]["key_fingerprint"])
    actual_fingerprint = key_fingerprint(private_key.public_key())
    if not hmac.compare_digest(actual_fingerprint, expected_fingerprint):
        raise BackupVerificationError("Backup private key fingerprint does not match manifest")

    out_target: Path | None = None
    temp_out_dir: Path | None = None
    if decrypted_output_path is not None:
        if decrypted_output_path.is_symlink():
            raise BackupVerificationError("Decrypted output path must not be a symbolic link")
        out_target = decrypted_output_path.resolve()
        if out_target == resolved_manifest or out_target == resolved_artifact:
            raise BackupVerificationError("Decrypted output path cannot overwrite backup files")
        if out_target.exists() or out_target.is_symlink():
            raise BackupVerificationError("Refusing to overwrite existing decrypted output path")
        out_target.parent.mkdir(parents=True, exist_ok=True)
        temp_out_dir = Path(tempfile.mkdtemp(prefix=".p072-verify-tmp-", dir=str(out_target.parent)))

    try:
        staging_out = (temp_out_dir / out_target.name) if temp_out_dir and out_target else None
        plain_sha, plain_size, leading_magic = decrypt_file_authenticated(
            resolved_artifact,
            private_key=private_key,
            expected_backup_id=str(manifest["backup_id"]),
            destination_path=staging_out,
        )
        if plain_size != manifest["plaintext_size_bytes"]:
            raise BackupVerificationError("Decrypted backup size does not match manifest")
        if not hmac.compare_digest(plain_sha, str(manifest["plaintext_sha256"])):
            raise BackupVerificationError("Decrypted backup checksum does not match manifest")
        if leading_magic != PG_CUSTOM_DUMP_MAGIC:
            raise BackupVerificationError("Decrypted payload is not a valid PostgreSQL custom dump")
        if staging_out is not None and out_target is not None:
            _commit_new_file_exclusively(staging_out, out_target)
    finally:
        if temp_out_dir is not None:
            shutil.rmtree(temp_out_dir, ignore_errors=True)

    return VerificationResult(
        backup_id=str(manifest["backup_id"]),
        ciphertext_sha256=expected_cipher_sha,
        plaintext_sha256=plain_sha,
        decrypted_verified=True,
        decrypted_output_path=out_target,
        database=dict(manifest["database"]),
    )


def audit_backup_directory(
    backup_dir: Path,
    *,
    private_key: x25519.X25519PrivateKey | None = None,
) -> list[VerificationResult]:
    """Verify every backup pair in backup_dir and fail closed on orphaned, partial, or stray entries."""
    if backup_dir.is_symlink():
        raise BackupVerificationError("Backup directory must not be a symbolic link")
    resolved_dir = backup_dir.resolve()
    if resolved_dir.is_symlink() or not resolved_dir.is_dir():
        raise BackupVerificationError("Backup directory does not exist")

    manifests: dict[str, Path] = {}
    artifacts: dict[str, Path] = {}
    for entry in sorted(resolved_dir.iterdir(), key=lambda item: item.name):
        if entry.is_symlink():
            raise BackupVerificationError(f"Backup directory contains forbidden symlink: {entry.name}")
        if entry.is_dir():
            raise BackupVerificationError(f"Backup directory contains unexpected subdirectory: {entry.name}")
        if not entry.is_file():
            raise BackupVerificationError(f"Backup directory contains non-regular entry: {entry.name}")
        if entry.name.endswith(".manifest.json"):
            backup_id = entry.name[: -len(".manifest.json")]
            if not _BACKUP_ID_RE.fullmatch(backup_id):
                raise BackupVerificationError(f"Invalid manifest backup_id in filename: {entry.name}")
            manifests[backup_id] = entry
        elif entry.name.endswith(".pgdump.enc"):
            backup_id = entry.name[: -len(".pgdump.enc")]
            if not _BACKUP_ID_RE.fullmatch(backup_id):
                raise BackupVerificationError(f"Invalid artifact backup_id in filename: {entry.name}")
            artifacts[backup_id] = entry
        else:
            raise BackupVerificationError(f"Backup directory contains unexpected or partial file: {entry.name}")

    missing_artifacts = sorted(set(manifests) - set(artifacts))
    if missing_artifacts:
        raise BackupVerificationError(f"Missing encrypted artifact(s) for backup(s): {', '.join(missing_artifacts)}")
    orphaned_artifacts = sorted(set(artifacts) - set(manifests))
    if orphaned_artifacts:
        raise BackupVerificationError(f"Orphaned encrypted artifact(s) without manifest: {', '.join(orphaned_artifacts)}")

    return [
        verify_backup(manifests[backup_id], private_key=private_key)
        for backup_id in sorted(manifests)
    ]


class BackupRestoreError(BackupError):
    """Raised when encrypted backup restoration or recovery verification fails."""


@dataclass(frozen=True, slots=True)
class RestoreResult:
    backup_id: str
    database: dict[str, object]
    alembic_revision: str
    alembic_checked: bool
    table_row_counts: dict[str, int]
    audit_chain_verified: bool | None
    audit_chain_message: str | None


_MIGRATION_ENV_LOCK = threading.Lock() if False else None


def _get_migration_env_lock():
    global _MIGRATION_ENV_LOCK
    if _MIGRATION_ENV_LOCK is None:
        import threading

        _MIGRATION_ENV_LOCK = threading.Lock()
    return _MIGRATION_ENV_LOCK


def resolve_pg_restore_executable(explicit_path: Path | None = None) -> Path:
    """Resolve pg_restore executable safely without shell lookup surprises."""
    import shutil

    if explicit_path is not None:
        candidate = Path(explicit_path)
        if not candidate.is_file():
            raise BackupToolError(f"Configured pg_restore executable was not found: {candidate}")
        return candidate

    env_path = os.getenv("P072_PG_RESTORE_BIN")
    if env_path:
        candidate = Path(env_path)
        if not candidate.is_file():
            raise BackupToolError(f"P072_PG_RESTORE_BIN does not exist: {candidate}")
        return candidate

    binary_name = "pg_restore.exe" if os.name == "nt" else "pg_restore"
    try:
        dump_exe = resolve_pg_dump_executable()
        sibling = dump_exe.with_name(binary_name)
        if sibling.is_file():
            return sibling
    except BackupToolError:
        pass

    discovered = shutil.which("pg_restore")
    if discovered:
        return Path(discovered)

    if os.name == "nt":
        for version in ("18", "17", "16", "15"):
            candidate = Path(rf"C:\Program Files\PostgreSQL\{version}\bin\pg_restore.exe")
            if candidate.is_file():
                return candidate

    raise BackupToolError(
        "pg_restore executable was not found; install PostgreSQL client tools or set P072_PG_RESTORE_BIN"
    )


def validate_restore_database_url(
    database_url: str,
    *,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_non_disposable_restore: bool | str | None = None,
) -> URL:
    """Strictly validate that restore destination is disposable or explicitly authorized empty container DB."""
    if target_mode == "disposable":
        parsed = validate_backup_database_url(database_url, target_mode="disposable")
        db_name = parsed.database or ""
        if db_name == PROJECT072_POSTGRES_DATABASE or parsed.port in {5432, 55432} or not db_name.startswith("p072_migration_tmp_"):
            raise BackupTargetError("Refusing non-disposable PostgreSQL restore target")
        return parsed

    if target_mode != "container":
        raise BackupTargetError("Restore operations require target_mode='disposable' or 'container'")

    if not database_url or not database_url.strip():
        raise BackupTargetError("Restore database URL must be explicitly provided")
    try:
        parsed = make_url(database_url.strip())
    except Exception as exc:
        raise BackupTargetError("Restore database URL is invalid") from exc

    if parsed.get_backend_name() != "postgresql":
        raise BackupTargetError("PostgreSQL restores require a postgresql URL")
    if parsed.query:
        raise BackupTargetError("Arbitrary PostgreSQL URL query parameters are not permitted")
    if not parsed.host or parsed.port is None or not parsed.database or not parsed.username or not parsed.password:
        raise BackupTargetError("Container restore PostgreSQL URL must include host, port, database, username, and password")

    effective_host = (
        container_host if container_host is not None else (os.getenv("P072_RESTORE_CONTAINER_HOST") or None)
    )
    if not effective_host or not effective_host.strip():
        raise BackupTargetError("P072_RESTORE_CONTAINER_HOST is required for container restore targets")
    try:
        validated_host = validate_private_container_db_host(
            effective_host, env_name="P072_RESTORE_CONTAINER_HOST"
        )
        if isinstance(container_port, int):
            if not 1 <= container_port <= 65535:
                raise ValueError("P072_RESTORE_CONTAINER_PORT must be between 1 and 65535")
            effective_port = container_port
        else:
            raw_port = container_port if container_port is not None else os.getenv("P072_RESTORE_CONTAINER_PORT")
            effective_port = parse_bounded_port(
                raw_port, default=5432, env_name="P072_RESTORE_CONTAINER_PORT"
            )
    except ValueError as exc:
        raise BackupTargetError(str(exc)) from exc

    _resolve_container_ssl_settings(
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
        mode_env_name="P072_RESTORE_SSL_MODE",
        cert_env_name="P072_RESTORE_SSL_ROOT_CERT_FILE",
    )

    if (parsed.host or "").strip().lower() != validated_host or parsed.port != effective_port:
        raise BackupTargetError("Container restore target does not match configured PostgreSQL service endpoint")

    db_name = parsed.database or ""
    if db_name.startswith("p072_migration_tmp_"):
        return parsed

    if db_name == PROJECT072_POSTGRES_DATABASE:
        authorized = (
            _parse_truthy_flag(allow_non_disposable_restore)
            if allow_non_disposable_restore is not None
            else _parse_truthy_flag(os.getenv("P072_RESTORE_ALLOW_NON_DISPOSABLE"))
        )
        if not authorized:
            raise BackupTargetError(
                "Non-disposable container restore into project072 requires explicit allow_non_disposable_restore approval"
            )
        if (parsed.username or "") not in ALLOWED_CONTAINER_MIGRATION_USERS:
            raise BackupTargetError("Container non-disposable restore username is not authorized")
        return parsed

    raise BackupTargetError(
        "Container restore database name must be 'p072_migration_tmp_*' or explicitly authorized 'project072'"
    )


def _assert_empty_postgresql_target(
    database_url: str,
    parsed: URL,
    *,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
) -> None:
    """Verify connectivity to destination and refuse restoring into non-empty databases."""
    from sqlalchemy import inspect, text
    from permission_monitor.storage.db import make_engine

    engine = (
        make_engine(database_url, ssl_mode=ssl_mode, ssl_root_cert_file=ssl_root_cert_file)
        if ssl_mode is not None
        else make_engine(database_url)
    )
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        inspector = inspect(engine)
        existing_tables = sorted(
            set(inspector.get_table_names()) | set(inspector.get_table_names(schema="public"))
        )
        if existing_tables:
            raise BackupRestoreError(
                f"Refusing to overwrite non-empty PostgreSQL database {parsed.database!r}: "
                f"found {len(existing_tables)} existing table(s)"
            )
    except BackupError:
        raise
    except Exception as exc:
        detail = _scrub_secret_text(str(exc), parsed.password)
        raise BackupRestoreError(f"Unable to inspect restore target database: {detail}") from exc
    finally:
        engine.dispose()


def _scoped_migration_env(
    database_url: str,
    *,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_container_production: bool = False,
):
    from contextlib import contextmanager

    @contextmanager
    def _ctx():
        lock = _get_migration_env_lock()
        with lock:
            names = (
                "P072_MIGRATION_DATABASE_URL",
                "P072_MIGRATION_TARGET",
                "P072_MIGRATION_CONTAINER_HOST",
                "P072_MIGRATION_CONTAINER_PORT",
                "P072_MIGRATION_SSL_MODE",
                "P072_MIGRATION_SSL_ROOT_CERT_FILE",
                "P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION",
            )
            previous = {name: os.environ.get(name) for name in names}
            os.environ["P072_MIGRATION_DATABASE_URL"] = database_url
            os.environ["P072_MIGRATION_TARGET"] = target_mode
            if target_mode == "container":
                if container_host:
                    os.environ["P072_MIGRATION_CONTAINER_HOST"] = container_host
                if container_port is not None:
                    os.environ["P072_MIGRATION_CONTAINER_PORT"] = str(container_port)
                if ssl_mode:
                    os.environ["P072_MIGRATION_SSL_MODE"] = ssl_mode
                if ssl_root_cert_file is not None:
                    os.environ["P072_MIGRATION_SSL_ROOT_CERT_FILE"] = str(ssl_root_cert_file)
                os.environ["P072_MIGRATION_ALLOW_CONTAINER_PRODUCTION"] = (
                    "true" if allow_container_production else "false"
                )
            try:
                yield
            finally:
                for name, value in previous.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value

    return _ctx()


def verify_restored_database(
    *,
    database_url: str,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_non_disposable_restore: bool | str | None = None,
    expected_tables: set[str] | list[str] | tuple[str, ...] | None = None,
    alembic_ini_path: Path | None = None,
    checkpoint_store: object | None = None,
) -> tuple[str, bool, dict[str, int], bool | None, str | None]:
    """Verify PostgreSQL connectivity, schema tables, FK validity, Alembic head/check, row counts, and optional audit chain."""
    import io
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import inspect, text
    from permission_monitor.audit.chain import verify_chain
    from permission_monitor.storage import models as _models  # noqa: F401
    from permission_monitor.storage.db import Base, make_engine, make_session_factory

    parsed = validate_restore_database_url(
        database_url,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
        allow_non_disposable_restore=allow_non_disposable_restore,
    )
    resolved_ssl_mode: str | None = None
    resolved_ssl_cert: Path | None = None
    if target_mode == "container":
        resolved_ssl_mode, resolved_ssl_cert = _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_RESTORE_SSL_MODE",
            cert_env_name="P072_RESTORE_SSL_ROOT_CERT_FILE",
        )
    required_tables = (
        set(expected_tables)
        if expected_tables is not None
        else (set(Base.metadata.tables.keys()) | {"alembic_version"})
    )

    table_row_counts: dict[str, int] = {}
    audit_verified: bool | None = None
    audit_message: str | None = None

    engine = (
        make_engine(database_url, ssl_mode=resolved_ssl_mode, ssl_root_cert_file=resolved_ssl_cert)
        if resolved_ssl_mode is not None
        else make_engine(database_url)
    )
    try:
        with engine.connect() as conn:
            probe = conn.execute(text("SELECT 1")).scalar_one()
            if probe != 1:
                raise BackupRestoreError("Restored PostgreSQL connectivity probe returned unexpected result")
            inspector = inspect(engine)
            actual_tables = sorted(inspector.get_table_names())
            missing_tables = sorted(required_tables - set(actual_tables))
            if missing_tables:
                raise BackupRestoreError(
                    f"Restored database {parsed.database!r} is missing expected table(s): {', '.join(missing_tables)}"
                )
            for table_name in actual_tables:
                if not all(ch.isalnum() or ch == "_" for ch in table_name):
                    raise BackupRestoreError(f"Unexpected table identifier in restored database: {table_name!r}")
                count = conn.execute(text(f'SELECT COUNT(*) FROM "{table_name}"')).scalar_one()
                table_row_counts[table_name] = int(count)

            fk_total = conn.execute(
                text(
                    "SELECT COUNT(*) FROM pg_constraint c "
                    "JOIN pg_namespace n ON n.oid = c.connamespace "
                    "WHERE n.nspname = 'public' AND c.contype = 'f'"
                )
            ).scalar_one()
            fk_invalid = conn.execute(
                text(
                    "SELECT COUNT(*) FROM pg_constraint c "
                    "JOIN pg_namespace n ON n.oid = c.connamespace "
                    "WHERE n.nspname = 'public' AND c.contype = 'f' AND NOT c.convalidated"
                )
            ).scalar_one()
            if int(fk_total) <= 0 or int(fk_invalid) > 0:
                raise BackupRestoreError(
                    f"Foreign-key integrity check failed (total={fk_total}, invalid={fk_invalid})"
                )

        if checkpoint_store is not None:
            session_factory = make_session_factory(engine)
            with session_factory() as db:
                ok, reason = verify_chain(db, checkpoint_store)
            audit_verified = bool(ok)
            audit_message = str(reason)
            if not ok:
                raise BackupRestoreError(f"Post-restore audit chain verification failed: {reason}")
    except BackupError:
        raise
    except Exception as exc:
        detail = _scrub_secret_text(str(exc), parsed.password)
        raise BackupRestoreError(f"Restored database verification failed: {detail}") from exc
    finally:
        engine.dispose()

    ini_path = alembic_ini_path or (Path(__file__).resolve().parents[3] / "alembic.ini")
    if not ini_path.is_file():
        raise BackupRestoreError(f"Alembic configuration file was not found: {ini_path}")

    with _scoped_migration_env(
        database_url,
        target_mode=target_mode,
        container_host=parsed.host,
        container_port=parsed.port,
        ssl_mode=resolved_ssl_mode,
        ssl_root_cert_file=resolved_ssl_cert,
        allow_container_production=(parsed.database == PROJECT072_POSTGRES_DATABASE),
    ):
        stdout_buf = io.StringIO()
        cfg = Config(str(ini_path), stdout=stdout_buf)
        cfg.set_main_option("script_location", str(ini_path.parent / "alembic"))
        try:
            heads = ScriptDirectory.from_config(cfg).get_heads()
            command.current(cfg)
            current_output = stdout_buf.getvalue().strip()
            if not current_output:
                raise BackupRestoreError("Alembic current returned no active revision on restored database")
            if heads and not any(head in current_output for head in heads):
                raise BackupRestoreError(
                    f"Restored database Alembic revision {current_output!r} does not match expected head {heads!r}"
                )
            command.check(cfg)
        except BackupError:
            raise
        except Exception as exc:
            detail = _scrub_secret_text(str(exc), parsed.password)
            raise BackupRestoreError(f"Alembic verification failed after restore: {detail}") from exc

    return current_output, True, table_row_counts, audit_verified, audit_message


def restore_postgresql(
    *,
    manifest_path: Path,
    database_url: str,
    private_key: x25519.X25519PrivateKey,
    target_mode: str = "disposable",
    container_host: str | None = None,
    container_port: int | str | None = None,
    ssl_mode: str | None = None,
    ssl_root_cert_file: Path | None = None,
    allow_non_disposable_restore: bool | str | None = None,
    pg_restore_path: Path | None = None,
    verify_after_restore: bool = True,
    expected_tables: set[str] | list[str] | tuple[str, ...] | None = None,
    alembic_ini_path: Path | None = None,
    checkpoint_store: object | None = None,
) -> RestoreResult:
    """Verify, decrypt, and restore an encrypted PostgreSQL backup into an empty authorized target database."""
    import shutil
    import subprocess
    import tempfile

    if private_key is None:
        raise BackupRestoreError("X25519 private key is required for backup restoration")

    parsed = validate_restore_database_url(
        database_url,
        target_mode=target_mode,
        container_host=container_host,
        container_port=container_port,
        ssl_mode=ssl_mode,
        ssl_root_cert_file=ssl_root_cert_file,
        allow_non_disposable_restore=allow_non_disposable_restore,
    )
    resolved_ssl_mode: str | None = None
    resolved_ssl_cert: Path | None = None
    if target_mode == "container":
        resolved_ssl_mode, resolved_ssl_cert = _resolve_container_ssl_settings(
            ssl_mode=ssl_mode,
            ssl_root_cert_file=ssl_root_cert_file,
            mode_env_name="P072_RESTORE_SSL_MODE",
            cert_env_name="P072_RESTORE_SSL_ROOT_CERT_FILE",
        )
    restore_exe = resolve_pg_restore_executable(pg_restore_path)

    tmp_dir = Path(tempfile.mkdtemp(prefix=".p072-restore-tmp-"))
    try:
        decrypted_dump = tmp_dir / "restore.pgdump"
        verified = verify_backup(
            manifest_path,
            private_key=private_key,
            decrypted_output_path=decrypted_dump,
        )
        if not verified.decrypted_verified or not decrypted_dump.is_file():
            raise BackupRestoreError("Backup decryption verification did not produce a verified dump")

        if resolved_ssl_mode is not None:
            _assert_empty_postgresql_target(
                database_url,
                parsed,
                ssl_mode=resolved_ssl_mode,
                ssl_root_cert_file=resolved_ssl_cert,
            )
        else:
            _assert_empty_postgresql_target(database_url, parsed)

        pgpass_path = tmp_dir / ".pgpass"
        _write_pgpass_file(pgpass_path, parsed)

        cmd = [
            str(restore_exe),
            "--exit-on-error",
            "--single-transaction",
            "--no-password",
            "--no-owner",
            "--no-privileges",
            "--host", parsed.host or "127.0.0.1",
            "--port", str(parsed.port),
            "--username", parsed.username or "",
            "--dbname", parsed.database or "",
            str(decrypted_dump),
        ]
        try:
            proc = subprocess.run(
                cmd,
                env=_sanitized_subprocess_env(
                    pgpass_path=pgpass_path,
                    ssl_mode=resolved_ssl_mode,
                    ssl_root_cert_file=resolved_ssl_cert,
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                shell=False,
                timeout=300,
            )
        except subprocess.TimeoutExpired as exc:
            raise BackupRestoreError("pg_restore timed out while restoring target database") from exc
        except OSError as exc:
            detail = _scrub_secret_text(str(exc), parsed.password)
            raise BackupRestoreError(f"Failed to execute pg_restore: {detail}") from exc
        finally:
            pgpass_path.unlink(missing_ok=True)

        if proc.returncode != 0:
            raw_err = (proc.stderr or proc.stdout or "").strip()
            detail = _scrub_secret_text(raw_err, parsed.password)
            raise BackupRestoreError(
                f"pg_restore failed with exit code {proc.returncode}: {detail or 'no stderr output'}"
            )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    alembic_revision = ""
    alembic_checked = False
    table_row_counts: dict[str, int] = {}
    audit_verified: bool | None = None
    audit_message: str | None = None

    if verify_after_restore:
        verify_kwargs: dict[str, object] = {
            "database_url": database_url,
            "expected_tables": expected_tables,
            "alembic_ini_path": alembic_ini_path,
            "checkpoint_store": checkpoint_store,
        }
        if target_mode != "disposable":
            verify_kwargs.update(
                {
                    "target_mode": target_mode,
                    "container_host": container_host,
                    "container_port": container_port,
                    "ssl_mode": ssl_mode,
                    "ssl_root_cert_file": ssl_root_cert_file,
                    "allow_non_disposable_restore": allow_non_disposable_restore,
                }
            )
        (
            alembic_revision,
            alembic_checked,
            table_row_counts,
            audit_verified,
            audit_message,
        ) = verify_restored_database(**verify_kwargs)

    return RestoreResult(
        backup_id=verified.backup_id,
        database={
            "dialect": "postgresql",
            "host": parsed.host or "127.0.0.1",
            "port": int(parsed.port or 0),
            "name": parsed.database or "",
        },
        alembic_revision=alembic_revision,
        alembic_checked=alembic_checked,
        table_row_counts=table_row_counts,
        audit_chain_verified=audit_verified,
        audit_chain_message=audit_message,
    )


def write_operation_status_file(status_path: Path, payload: dict[str, object]) -> None:
    """Atomically write scrubbed backup/restore status JSON without following symlinks."""
    if status_path.is_symlink():
        raise BackupError("Status output path must not be a symbolic link")
    resolved = status_path.resolve()
    if resolved.is_symlink():
        raise BackupError("Resolved status output path must not be a symbolic link")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved.parent / f".{resolved.name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        _atomic_write_json(tmp_path, resolved, payload)
    finally:
        tmp_path.unlink(missing_ok=True)
