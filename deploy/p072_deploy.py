"""Safe operator CLI for Permission Monitor production Compose packaging, migration, backup verification, and rollback."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
DEPLOY_DIR = REPO_ROOT / "deploy"
BACKEND_APP = REPO_ROOT / "backend" / "app"
if str(BACKEND_APP) not in sys.path:
    sys.path.insert(0, str(BACKEND_APP))

from permission_monitor.api.proxy import (  # noqa: E402
    parse_trusted_proxy_networks,
    validate_allowed_hosts,
)

DEFAULT_COMPOSE_FILE = DEPLOY_DIR / "docker-compose.yml"
DEFAULT_ROLLOVER_FILE = DEPLOY_DIR / "docker-compose.rollover.yml"
DEFAULT_NGINX_TEMPLATE = REPO_ROOT / "frontend" / "nginx-reverse-proxy.conf"

FORBIDDEN_PROJECT_NAMES = frozenset({"project072", "project072_db_network", "default"})
REQUIRED_SECRET_FILES = (
    "postgres_superuser_password",
    "postgres_bootstrap_password",
    "postgres_app_password",
    "postgres_backup_password",
    "postgres_pitr_password",
    "migration_database_url",
    "database_url",
    "backup_database_url",
    "pitr_database_url",
    "redis_password",
    "redis_url",
    "mfa_encryption.key",
    "csrf_secret",
    "rate_limit_identity_secret",
    "smtp_password",
    "cp_password",
    "jwt_private.pem",
    "jwt_public.pem",
    "pg_backup_public.pem",
    "ledger_backup_public.pem",
    "cp_private.pem",
    "cp_trusted_keys.json",
    "api_tls.crt",
    "api_tls.key",
    "ca.pem",
)
REQUIRED_CONFIDENTIAL_SECRETS = frozenset({
    "postgres_superuser_password",
    "postgres_bootstrap_password",
    "postgres_app_password",
    "postgres_backup_password",
    "postgres_pitr_password",
    "migration_database_url",
    "database_url",
    "backup_database_url",
    "pitr_database_url",
    "redis_password",
    "redis_url",
    "mfa_encryption.key",
    "csrf_secret",
    "rate_limit_identity_secret",
    "smtp_password",
    "cp_password",
    "jwt_private.pem",
    "cp_private.pem",
    "api_tls.key",
})
_REDACT_PATTERNS = (
    re.compile(r"(p072_(?:access|refresh|csrf)=)[^\s;\"']+", re.IGNORECASE),
    re.compile(r"(Authorization:\s*Bearer\s+)[^\s\"']+", re.IGNORECASE),
    re.compile(r"(postgres(?:ql(?:\+psycopg2)?)?://[^:\s]+:)[^@\s]+(@)", re.IGNORECASE),
    re.compile(r"(rediss?://[^:\s]*:)[^@\s]+(@)", re.IGNORECASE),
    re.compile(r"(password\s*[=:]\s*)[^\s,;\"']+", re.IGNORECASE),
)


class DeploymentValidationError(RuntimeError):
    """Raised when deployment configuration, secrets, or safety checks fail closed."""


def parse_env_file(env_file: Path) -> dict[str, str]:
    """Parse a KEY=VALUE env file safely without shell evaluation."""
    if not env_file.is_file() or env_file.is_symlink():
        raise DeploymentValidationError(f"Env file must be an existing regular file: {env_file}")
    values: dict[str, str] = {}
    for line_no, raw_line in enumerate(env_file.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise DeploymentValidationError(f"Malformed env entry at line {line_no} in {env_file.name}")
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key or any(ch.isspace() for ch in key):
            raise DeploymentValidationError(f"Invalid env key at line {line_no} in {env_file.name}")
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        values[key] = val
    return values


def _is_https_url(value: str) -> bool:
    try:
        parsed = urlsplit(value.strip())
    except ValueError:
        return False
    return parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password


def render_nginx_reverse_proxy_config(
    env: dict[str, str],
    *,
    template_path: Path = DEFAULT_NGINX_TEMPLATE,
    output_path: Path | None = None,
) -> Path:
    """Render nginx-reverse-proxy.conf with canonical host, port suffix, and HTTPS API upstream."""
    canonical_host = env.get("P072_CANONICAL_HOST", "").strip()
    if not canonical_host:
        raise DeploymentValidationError("P072_CANONICAL_HOST is required to render Nginx reverse-proxy config")
    validate_allowed_hosts((canonical_host,))
    suffix = env.get("P072_HTTPS_PORT_SUFFIX", "").strip()
    if suffix and not re.fullmatch(r":[0-9]{1,5}", suffix):
        raise DeploymentValidationError("P072_HTTPS_PORT_SUFFIX must be empty or ':<port>'")
    upstream = env.get("P072_API_UPSTREAM", "https://api:8000").strip()
    parsed_upstream = urlsplit(upstream)
    if parsed_upstream.scheme not in {"http", "https"} or not parsed_upstream.hostname:
        raise DeploymentValidationError("P072_API_UPSTREAM must be a valid http:// or https:// URL")

    rendered = (
        template_path.read_text(encoding="utf-8")
        .replace("${P072_CANONICAL_HOST}", canonical_host)
        .replace("${P072_HTTPS_PORT_SUFFIX}", suffix)
        .replace("${P072_API_UPSTREAM}", upstream.rstrip("/"))
    )
    target = output_path or Path(env.get("P072_NGINX_PROXY_CONF", "")).expanduser()
    if not str(target):
        raise DeploymentValidationError("P072_NGINX_PROXY_CONF must be configured")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8", newline="\n")
    return target


def validate_deployment_config(
    env: dict[str, str],
    *,
    check_files: bool = True,
    render_nginx: bool = False,
) -> None:
    """Fail closed on unsafe Compose env, wildcard proxy/hosts, missing files, or live project collisions."""
    project_name = env.get("COMPOSE_PROJECT_NAME", "").strip().lower()
    if not project_name:
        raise DeploymentValidationError("COMPOSE_PROJECT_NAME must be configured")
    if project_name in FORBIDDEN_PROJECT_NAMES:
        raise DeploymentValidationError(f"Refusing forbidden COMPOSE_PROJECT_NAME={project_name!r}")

    for banned_secret_env in (
        "P072_DATABASE_URL",
        "P072_REDIS_URL",
        "P072_MFA_ENCRYPTION_KEY",
        "P072_CSRF_SECRET",
        "P072_RATE_LIMIT_IDENTITY_SECRET",
        "P072_SMTP_PASSWORD",
        "P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD",
        "P072_MIGRATION_DATABASE_URL",
        "P072_BACKUP_DATABASE_URL",
        "P072_RESTORE_DATABASE_URL",
        "P072_PITR_DATABASE_URL",
    ):
        if banned_secret_env in env and env[banned_secret_env]:
            raise DeploymentValidationError(
                f"Plaintext {banned_secret_env} must not be stored in deployment env; use /run/secrets/* files"
            )

    for required_var in (
        "P072_CANONICAL_HOST",
        "P072_FRONTEND_BASE_URL",
        "P072_CORS_ORIGINS",
        "P072_TRUSTED_PROXY_IPS",
        "P072_ALLOWED_HOSTS",
        "P072_SMTP_HOST",
        "P072_SMTP_USERNAME",
        "P072_SMTP_FROM_EMAIL",
        "P072_SECRETS_DIR",
        "P072_PG_CERTS_DIR",
        "P072_REDIS_CERTS_DIR",
        "P072_PROXY_CERTS_DIR",
        "P072_NGINX_PROXY_CONF",
    ):
        if not env.get(required_var, "").strip():
            raise DeploymentValidationError(f"Missing required deployment setting: {required_var}")

    if not _is_https_url(env["P072_FRONTEND_BASE_URL"]):
        raise DeploymentValidationError("P072_FRONTEND_BASE_URL must use HTTPS")
    cors_origins = [o.strip() for o in env["P072_CORS_ORIGINS"].split(",") if o.strip()]
    if not cors_origins or any(not _is_https_url(origin) for origin in cors_origins):
        raise DeploymentValidationError("P072_CORS_ORIGINS must list explicit HTTPS origins")

    try:
        parse_trusted_proxy_networks([x.strip() for x in env["P072_TRUSTED_PROXY_IPS"].split(",")])
        validate_allowed_hosts([x.strip() for x in env["P072_ALLOWED_HOSTS"].split(",")])
    except ValueError as exc:
        raise DeploymentValidationError(str(exc)) from exc

    if render_nginx:
        render_nginx_reverse_proxy_config(env)

    if not check_files:
        return

    secrets_dir = Path(env["P072_SECRETS_DIR"])
    if not secrets_dir.is_dir() or secrets_dir.is_symlink():
        raise DeploymentValidationError("P072_SECRETS_DIR must be an existing non-symlink directory")
    for fname in REQUIRED_SECRET_FILES:
        fpath = secrets_dir / fname
        if fpath.is_symlink() or not fpath.is_file() or fpath.stat().st_size == 0:
            raise DeploymentValidationError(f"Required secret file is missing, empty, or symlink: {fname}")
        if os.name != "nt" and fname in REQUIRED_CONFIDENTIAL_SECRETS:
            mode = stat.S_IMODE(fpath.stat().st_mode)
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise DeploymentValidationError(f"Secret file permissions are too broad: {fname}")

    for cert_dir_key, expected_files in (
        ("P072_PG_CERTS_DIR", ("server.crt", "server.key", "ca.pem")),
        ("P072_REDIS_CERTS_DIR", ("redis.crt", "redis.key", "ca.pem")),
        ("P072_PROXY_CERTS_DIR", ("tls.crt", "tls.key", "upstream-ca.pem")),
    ):
        cdir = Path(env[cert_dir_key])
        if not cdir.is_dir() or cdir.is_symlink():
            raise DeploymentValidationError(f"{cert_dir_key} must be an existing directory")
        for item in expected_files:
            cpath = cdir / item
            if cpath.is_symlink() or not cpath.is_file() or cpath.stat().st_size == 0:
                raise DeploymentValidationError(f"Missing certificate file {item} in {cert_dir_key}")

    nginx_conf = Path(env["P072_NGINX_PROXY_CONF"])
    if nginx_conf.is_symlink() or not nginx_conf.is_file() or nginx_conf.stat().st_size == 0:
        raise DeploymentValidationError("P072_NGINX_PROXY_CONF must name an existing non-empty file")


def scrub_log_text(text: str) -> str:
    """Redact credentials, JWT cookies, and authorization tokens from operator log views."""
    cleaned = text
    for pattern in _REDACT_PATTERNS:
        if pattern.groups == 2:
            cleaned = pattern.sub(r"\1[REDACTED]\2", cleaned)
        else:
            cleaned = pattern.sub(r"\1[REDACTED]", cleaned)
    return cleaned


def _compose_cmd(
    compose_files: list[Path],
    env_file: Path,
    *args: str,
) -> list[str]:
    docker_exe = shutil.which("docker") or r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
    cmd = [docker_exe, "compose"]
    for cf in compose_files:
        cmd.extend(["-f", str(cf)])
    cmd.extend(["--env-file", str(env_file), *args])
    return cmd


def _subprocess_env(env: dict[str, str]) -> dict[str, str]:
    merged = os.environ.copy()
    if os.name == "nt":
        merged["PATH"] = r"C:\Program Files\Docker\Docker\resources\bin;" + merged.get("PATH", "")
    merged.update(env)
    return merged


def _run_compose(
    compose_files: list[Path],
    env_file: Path,
    env_map: dict[str, str],
    *args: str,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    cmd = _compose_cmd(compose_files, env_file, *args)
    return subprocess.run(
        cmd,
        cwd=str(DEPLOY_DIR),
        env=_subprocess_env(env_map),
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
    )


def _selected_compose_files(compose_file: Path, env: dict[str, str], extra_files: list[Path] | None = None) -> list[Path]:
    files = [compose_file]
    if env.get("P072_JWT_PREVIOUS_KEY_ID", "").strip():
        files.append(DEFAULT_ROLLOVER_FILE)
    if extra_files:
        files.extend(extra_files)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True, type=Path, help="Deployment .env file (non-secret values)")
    parser.add_argument("--compose-file", type=Path, default=DEFAULT_COMPOSE_FILE, help="Base Compose definition")
    parser.add_argument(
        "--extra-compose-file",
        action="append",
        type=Path,
        default=[],
        help="Optional Compose override file",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    val = sub.add_parser("validate", help="Validate env, secrets, certificates, and Compose syntax")
    val.add_argument("--skip-file-checks", action="store_true", help="Validate env/Compose schema without checking host files")
    val.add_argument("--render-nginx", action="store_true", help="Render nginx-reverse-proxy.conf from template before validating")

    sub.add_parser("migrate", help="Start postgres if needed and run explicit Alembic migration before rollout")
    sub.add_parser("backup", help="Run least-privilege coordinated container backup via Compose backup profile")
    sub.add_parser("basebackup", help="Run pg_basebackup PITR snapshot via Compose backup profile")
    sub.add_parser("wal-verify", help="Verify PostgreSQL WAL archive inventory and SHA-256 sidecars")

    dep = sub.add_parser("deploy", help="Validate, optionally migrate, and start/update production services")
    dep.add_argument("--skip-migrate", action="store_true", help="Skip running pre-rollout migration step")
    dep.add_argument("--render-nginx", action="store_true", help="Render nginx-reverse-proxy.conf before deploy")

    sub.add_parser("status", help="Show container status and health checks")

    lg = sub.add_parser("logs", help="Display bounded, secret-redacted service logs")
    lg.add_argument("--tail", type=int, default=100, help="Trailing lines per service (1-1000)")
    lg.add_argument("--service", default=None, help="Optional single Compose service name")

    bv = sub.add_parser("backup-verify", help="Verify coordinated encrypted backup manifests and archives")
    bv.add_argument("--staging-root", required=True, type=Path, help="Backup staging root directory")
    bv.add_argument("--coordination-manifest", required=True, type=Path, help="Path to *.coord.json")
    bv.add_argument("--pg-private-key-file", type=Path, default=None, help="Optional PG X25519 private key PEM")
    bv.add_argument("--ledger-private-key-file", type=Path, default=None, help="Optional Ledger X25519 private key PEM")

    bs = sub.add_parser("backup-status", help="Inspect scrubbed backup scheduling, WAL, and retention monitoring JSON")
    bs.add_argument("--staging-root", required=True, type=Path, help="Backup staging root directory")
    bs.add_argument("--status-json-out", type=Path, default=None)

    br = sub.add_parser("backup-retention", help="Evaluate or execute GFS backup retention (dry-run default)")
    br.add_argument("--staging-root", required=True, type=Path, help="Backup staging root directory")
    br.add_argument("--daily-keep-days", type=int, default=30)
    br.add_argument("--weekly-keep-weeks", type=int, default=12)
    br.add_argument("--monthly-keep-months", type=int, default=12)
    br.add_argument("--ledger-keep-days", type=int, default=365)
    br.add_argument("--min-keep-sets", type=int, default=1)
    br.add_argument("--execute", action="store_true", default=False)
    br.add_argument("--confirm-expire", action="store_true", default=False)

    rb = sub.add_parser("rollback", help="Roll back api and reverse_proxy images without touching data volumes")
    rb.add_argument("--backend-image", required=True, help="Target rollback backend Docker image tag")
    rb.add_argument("--frontend-image", required=True, help="Target rollback frontend Docker image tag")

    sub.add_parser("stop", help="Gracefully stop services without deleting persistent volumes")

    args = parser.parse_args(argv)
    try:
        env_map = parse_env_file(args.env_file)
        compose_files = _selected_compose_files(args.compose_file, env_map, args.extra_compose_file)

        if args.command == "validate":
            validate_deployment_config(
                env_map,
                check_files=not args.skip_file_checks,
                render_nginx=args.render_nginx,
            )
            _run_compose(compose_files, args.env_file, env_map, "config", "-q", capture=True)
            print("VALIDATE_OK")
            return 0

        if args.command == "migrate":
            validate_deployment_config(env_map, check_files=True, render_nginx=False)
            _run_compose(compose_files, args.env_file, env_map, "up", "-d", "--wait", "postgres")
            _run_compose(compose_files, args.env_file, env_map, "--profile", "migrate", "run", "--rm", "migrate")
            print("MIGRATE_OK")
            return 0

        if args.command == "backup":
            validate_deployment_config(env_map, check_files=True, render_nginx=False)
            _run_compose(compose_files, args.env_file, env_map, "up", "-d", "--wait", "postgres")
            _run_compose(compose_files, args.env_file, env_map, "--profile", "backup", "run", "--rm", "backup")
            print("BACKUP_OK")
            return 0

        if args.command == "basebackup":
            validate_deployment_config(env_map, check_files=True, render_nginx=False)
            _run_compose(compose_files, args.env_file, env_map, "up", "-d", "--wait", "postgres")
            _run_compose(
                compose_files,
                args.env_file,
                env_map,
                "--profile",
                "backup",
                "run",
                "--rm",
                "backup",
                "python",
                "/app/backend/scripts/backup_pitr.py",
                "basebackup",
                "--output-dir",
                "/var/lib/project072/backups/basebackups",
                "--public-key-file",
                "/run/secrets/pg_backup_public_key",
                "--target-mode",
                "container",
                "--status-json-out",
                "/var/lib/project072/backups/status/latest-basebackup-status.json",
            )
            print("BASEBACKUP_OK")
            return 0

        if args.command == "wal-verify":
            validate_deployment_config(env_map, check_files=True, render_nginx=False)
            _run_compose(
                compose_files,
                args.env_file,
                env_map,
                "--profile",
                "backup",
                "run",
                "--rm",
                "--no-deps",
                "backup",
                "python",
                "/app/backend/scripts/backup_pitr.py",
                "verify-wal",
                "--wal-archive-dir",
                "/var/lib/project072/wal_archive",
                "--status-json-out",
                "/var/lib/project072/backups/status/latest-wal-verify-status.json",
            )
            return 0

        if args.command == "deploy":
            validate_deployment_config(env_map, check_files=True, render_nginx=args.render_nginx)
            _run_compose(compose_files, args.env_file, env_map, "config", "-q", capture=True)
            _run_compose(compose_files, args.env_file, env_map, "up", "-d", "--wait", "postgres", "redis")
            if not args.skip_migrate:
                _run_compose(compose_files, args.env_file, env_map, "--profile", "migrate", "run", "--rm", "migrate")
            _run_compose(compose_files, args.env_file, env_map, "up", "-d", "--wait", "api", "reverse_proxy")
            _run_compose(compose_files, args.env_file, env_map, "ps")
            print("DEPLOY_OK")
            return 0

        if args.command == "status":
            proc = _run_compose(compose_files, args.env_file, env_map, "ps", "--format", "json", capture=True)
            rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            summary = [
                {
                    "service": row.get("Service"),
                    "state": row.get("State"),
                    "health": row.get("Health"),
                }
                for row in rows
            ]
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "logs":
            if not 1 <= args.tail <= 1000:
                raise DeploymentValidationError("--tail must be between 1 and 1000")
            cmd_args = ["logs", "--no-color", "--tail", str(args.tail)]
            if args.service:
                cmd_args.append(args.service)
            proc = _run_compose(compose_files, args.env_file, env_map, *cmd_args, capture=True)
            print(scrub_log_text(proc.stdout + proc.stderr))
            return 0

        if args.command == "backup-verify":
            script = REPO_ROOT / "backend" / "scripts" / "backup_coordinated.py"
            cmd = [
                sys.executable,
                str(script),
                "verify",
                "--staging-root",
                str(args.staging_root),
                "--coordination-manifest",
                str(args.coordination_manifest),
            ]
            if args.pg_private_key_file:
                cmd.extend(["--pg-private-key-file", str(args.pg_private_key_file)])
            if args.ledger_private_key_file:
                cmd.extend(["--ledger-private-key-file", str(args.ledger_private_key_file)])
            subprocess.run(cmd, check=True)
            return 0

        if args.command == "backup-status":
            script = REPO_ROOT / "backend" / "scripts" / "backup_scheduler.py"
            cmd = [
                sys.executable,
                str(script),
                "status",
                "--staging-root",
                str(args.staging_root),
            ]
            if args.status_json_out:
                cmd.extend(["--status-json-out", str(args.status_json_out)])
            subprocess.run(cmd, check=True)
            return 0

        if args.command == "backup-retention":
            script = REPO_ROOT / "backend" / "scripts" / "backup_scheduler.py"
            cmd = [
                sys.executable,
                str(script),
                "retention",
                "--staging-root",
                str(args.staging_root),
                "--daily-keep-days",
                str(args.daily_keep_days),
                "--weekly-keep-weeks",
                str(args.weekly_keep_weeks),
                "--monthly-keep-months",
                str(args.monthly_keep_months),
                "--ledger-keep-days",
                str(args.ledger_keep_days),
                "--min-keep-sets",
                str(args.min_keep_sets),
            ]
            if args.execute:
                cmd.append("--execute")
            if args.confirm_expire:
                cmd.append("--confirm-expire")
            subprocess.run(cmd, check=True)
            return 0

        if args.command == "rollback":
            validate_deployment_config(env_map, check_files=True, render_nginx=False)
            rollback_env = dict(env_map)
            rollback_env["P072_BACKEND_IMAGE"] = args.backend_image
            rollback_env["P072_FRONTEND_IMAGE"] = args.frontend_image
            _run_compose(
                compose_files,
                args.env_file,
                rollback_env,
                "up",
                "-d",
                "--wait",
                "--no-deps",
                "api",
                "reverse_proxy",
            )
            print(f"ROLLBACK_OK backend={args.backend_image} frontend={args.frontend_image}")
            return 0

        if args.command == "stop":
            _run_compose(compose_files, args.env_file, env_map, "stop")
            print("STOP_OK")
            return 0

        return 1
    except (DeploymentValidationError, subprocess.CalledProcessError, ValueError) as exc:
        print(f"DEPLOY_ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
