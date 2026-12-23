# Task 5D.12B — Container-Aware PostgreSQL Backup and Restore

**Project:** Permission Monitor (`AI Tool Permission Monitoring Engine`)  
**Task:** Task 5D.12B (Container-Aware PostgreSQL Backup & Restore Compatibility)  

---

## 1. Architecture Summary

Task 5D.12B resolves the Docker Compose execution, target-validation, and PostgreSQL TLS compatibility deadlocks identified in Task 5D.12A while keeping the API runtime image minimal and preserving all existing encrypted backup, manifest, and disposable restore guarantees.

### Key Architectural Decisions
1. **Isolated Backup Runtime Image Stage (`backend/Dockerfile` -> `backup_runtime`):**
   - Adds a dedicated `backup_runtime` stage on top of `runtime` installing `postgresql-client-18` (`pg_dump`, `pg_restore`, `pg_basebackup`, `libpq5`) from PGDG using the signed keyring from `postgres:18`, running as non-root `USER 10001:10001` with `/var/lib/project072/backups` owned `10001:10001` (`0750`).
   - Preserves the API runtime (`FROM runtime AS api` final stage) **free of PostgreSQL client binaries**.
2. **Compose Profile-Gated Backup Service (`deploy/docker-compose.yml` -> `backup`):**
   - Joins `internal_net` only (`internal: true`, no host ports, no `edge_net`), `profiles: ["backup"]`, `read_only: true`, `user: "10001:10001"`, `cap_drop: [ALL]`, `no-new-privileges:true`, `/tmp` `tmpfs` (`noexec,nosuid,nodev`).
   - Mounts `backup_staging:/var/lib/project072/backups:rw`, `audit_ledger:/var/lib/project072/audit_ledger:ro` (read-only), and Docker secrets `backup_database_url`, `ca_cert`, `pg_backup_public_key`, `ledger_backup_public_key`, `cp_trusted_keys`.
   - Passes `P072_BACKUP_DATABASE_URL_FILE=/run/secrets/backup_database_url` — zero database passwords in environment variables or CLI arguments.
3. **Subprocess & Linux `pg_wrapper` / `tmpfs` `.pgpass` Hardening (`backup.py`):**
   - `resolve_pg_dump_executable()` avoids dereferencing Debian's `/usr/bin/pg_dump -> pg_wrapper` symlink blindly and uses direct PostgreSQL 18 client paths (`/usr/lib/postgresql/18/bin/pg_dump` when `pg_wrapper` is present).
   - `backup_postgresql()` stages the temporary `0600` `.pgpass` file inside OS temp (`tmpfs` under `/tmp`) rather than the staging volume directory, ensuring strict `0600` mode enforcement by `libpq` even across virtualized/bind-mounted storage.
   - `_sanitized_subprocess_env()` explicitly sets `PGPASSFILE`, `PGCONNECT_TIMEOUT=10`, `PGAPPNAME=p072_backup`, and (for container mode) `PGSSLMODE=verify-full` and `PGSSLROOTCERT=<ca_path>`, stripping all `P072_*` runtime secrets.

---

## 2. Database Target Safety & TLS Controls

| Mode | Scope | Security Rules Enforced (`backup.py`) |
| :--- | :--- | :--- |
| **`disposable`** (backup & restore default) | Local ephemeral tests | Loopback host only, non-5432/55432 port, `p072_migration_tmp_*` DB name only; refuses `project072` |
| **`approved-local`** (backup only) | Exact local Project 072 DB | Exact `127.0.0.1:55432/project072`, no query string; **rejected for restore** |
| **`container` (backup)** | Isolated Compose / internal container PG | PostgreSQL only (SQLite rejected); private container hostname/IP matching `P072_BACKUP_CONTAINER_HOST`/`PORT` (public hosts, `localhost`, loopback, query params rejected); mandatory `ssl_mode=verify-full` + non-empty non-symlink `ssl_root_cert_file`; `project072` restricted to least-privilege `ALLOWED_CONTAINER_BACKUP_USERS = {"p072_backup_ro"}` |
| **`container` (restore)** | Isolated empty container PG recovery | Requires private container host/port + `ssl_mode=verify-full` + CA cert; **live loopback `127.0.0.1:55432/project072` always refused**; defaults to disposable `p072_migration_tmp_*` only; non-disposable `project072` refused unless explicit `allow_non_disposable_restore=True` (`P072_RESTORE_ALLOW_NON_DISPOSABLE=true`) AND authorized role (`project072_bootstrap`/`project072_app`, rejecting `p072_backup_ro`) AND `_assert_empty_postgresql_target()` confirms zero existing tables |

### Post-Restore Integrity Checks (`verify_restored_database`)
- Connectivity probe (`SELECT 1`), expected table presence & row counts.
- Foreign-key validation check against `pg_constraint` (`contype = 'f'`, failing closed if `fk_total <= 0` or any `NOT convalidated`).
- Scoped Alembic verification (`alembic current` matches head and `alembic check` over `verify-full` TLS via `_scoped_migration_env`).
- Optional `AuditCheckpointStore` cryptographic chain verification (`verify_chain`).
- Structured secret-scrubbed JSON status & failure output via `--status-json-out` on both `backup_postgres.py` and `backup_coordinated.py`.

---

## 3. Changed Files

- `backend/app/permission_monitor/storage/backup.py`
- `backend/app/permission_monitor/storage/backup_orchestrator.py`
- `backend/scripts/backup_postgres.py`
- `backend/scripts/backup_coordinated.py`
- `backend/Dockerfile`
- `deploy/docker-compose.yml`
- `deploy/.env.production.example`
- `deploy/p072_deploy.py`
- `backend/tests/api/test_deployment_packaging.py`
- `backend/tests/unit/test_container_backup_target.py` *(new)*
- `documentation/TASK_5D12B_CONTAINER_AWARE_BACKUP_AND_RESTORE.md` *(new)*

---

## 4. Verification & Test Evidence

### A. Focused Backup, Orchestration, Migration & Packaging Suites
Command:
`pytest backend\tests\unit\test_container_backup_target.py backend\tests\unit\test_audit_ledger_backup.py backend\tests\api\test_deployment_packaging.py backend\tests\integration\test_postgres_backup.py backend\tests\integration\test_unified_backup_orchestration.py backend\tests\integration\test_migrations.py -v`
- Result: **44 passed, 0 failed, 4 skipped** (the 4 skipped require external `P072_TEST_POSTGRES_URL` env gating).
- Full backend suite (`PYTHONPATH=backend;backend\app pytest backend\tests -q`, run concurrently with Docker builds): **265 passed, 1 failed, 16 skipped** (`test_api_workflows.py::test_evaluation_run_history_and_single_run_report` hit HTTP `429 Too Many Requests` while polling under concurrent Docker CPU load). Standalone `pytest backend\tests\api\test_api_workflows.py -v`: **8 passed, 0 failed**.
- Includes 4 new unit tests in `test_container_backup_target.py` and updated `test_deployment_packaging.py` Compose security assertions (3 passed).
- Compose schema check (`docker compose -f deploy/docker-compose.yml --env-file deploy/.env.production.example config -q`): **PASSED (`COMPOSE_CONFIG_RC=0`)**.

### B. Isolated Disposable PostgreSQL 18 Docker TLS Drill
Executed post-final-edit in hardened `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--user 10001:10001` containers connected over an isolated `--internal` Docker network (`p072_5d12b_net_56fb0c`) with PostgreSQL 18 `ssl=on` (`wal_level=replica`, `init-roles.sh`):
- **Image separation:** `p072-backend-test:5d12b` (`target: api`) confirmed free of `pg_dump`; `p072-backup-test:5d12b` (`target: backup_runtime`) confirmed `pg_dump`, `pg_restore`, and `pg_basebackup` v18.7.
- **Least-privilege backup role:** `p072_backup_ro` verified able to `SELECT` across tables and rejected on `CREATE TABLE`.
- **Encrypted container backup (`verify-full` + `P072_BACKUP_DATABASE_URL_FILE`):**
  - Coordinated backup ID: `coord-20261219T061804Z-8fa3a5bf` (`pg-20261219T061804Z-fa5c859b` + `audit-ledger-20261219T061805Z-116e70eb`), `status: succeeded`, `ssl_mode: verify-full`.
  - Standalone backup ID: `pg-20261219T061818Z-5546fe62`, plus `audit-dir` verification.
- **Negative security controls verified inside container:**
  - Wrong CA certificate rejected cleanly (scrubbed `BACKUP_ERROR`, status JSON `status: failed`).
  - Wrong hostname (`pg5d12b-wrong` SAN mismatch under `verify-full`) rejected cleanly.
  - Missing `P072_BACKUP_DATABASE_URL_FILE` rejected cleanly without password leakage.
  - Non-backup role (`project072_app`) rejected for `project072` container backup.
  - Unapproved non-disposable `project072` restore rejected cleanly.
- **Disposable container restore (`verify-full`):**
  - Both coordinated (`p072_migration_tmp_5d12b`) and standalone (`p072_migration_tmp_pgonly`) restores succeeded (`status: succeeded`, `alembic_checked: true`, `audit_chain_verified: true`, foreign-key `pg_constraint` checks valid).

### C. Cleanup & Environment Preservation
- Removed temporary drill container (`p072_5d12b_pg_56fb0c`), isolated network (`p072_5d12b_net_56fb0c`), temp directories, and temporary test images (`p072-backend-test:5d12b`, `p072-backup-test:5d12b`).
- Verified live containers (`project072_postgres`, `project072_redis`) and other project containers remained untouched.
- Original SQLite database (`backend/data/project072.db`) SHA-256 unchanged: `39A91025D2464C0CD4AF3BC4F0B478E7F1692541ABBC46FF66B9D3988C6D02DC`.

---

## 5. Operational Instructions

1. Populate non-secret settings (including `P072_BACKUP_IMAGE=permission-monitor-backup:1.0.0`) in your deployment `.env` based on `deploy/.env.production.example`.
2. Provide required secret files under `P072_SECRETS_DIR`:
   - `backup_database_url`: `postgresql+psycopg2://p072_backup_ro:<password>@postgres:5432/project072`
   - `pg_backup_public.pem` and `ledger_backup_public.pem`: distinct X25519 public keys (private decryption keys remain offline in the Offline Master Vault).
3. Validate deployment configuration & Compose syntax:
   `python deploy/p072_deploy.py --env-file <deploy.env> validate`
4. Run an isolated container backup:
   `python deploy/p072_deploy.py --env-file <deploy.env> backup`
5. Verify staged backup manifests/archives:
   `python deploy/p072_deploy.py --env-file <deploy.env> backup-verify --staging-root <staging_dir> --coordination-manifest <coord.json>`

---

## 6. Remaining Limitations (Out of Task 5D.12B Scope)
- Real remote `OffHostBackupTarget` WORM storage adapter (S3 Object Lock / GCS / Azure), continuous WAL archiving (`archive_mode=on`), `pg_basebackup` PITR orchestration, scheduled backup execution/restore drills, and automated monitoring/alerting remain for subsequent tasks (`5D.12C+`).
