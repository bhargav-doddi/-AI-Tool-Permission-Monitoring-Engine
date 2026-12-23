# Task 5D.13 — Backup Scheduling, Retention Automation and Operational Monitoring

**Project:** Permission Monitor (`AI Tool Permission Monitoring Engine`)  
**Scope:** Automated backup scheduling (disabled by default), GFS retention automation with WAL/PITR and audit-ledger protections, structured operational monitoring, CLI tooling, and admin API observability.

---

## 1. Architecture Overview

Task 5D.13 layers operational automation cleanly over the existing backup, coordinated orchestration, audit-ledger archive, and WAL/PITR modules without introducing external scheduler dependencies:

| Component | Module | Responsibility |
|---|---|---|
| **Operational Monitoring & Shared Locking** | `backend/app/permission_monitor/storage/backup_monitoring.py` | Cross-process OS + thread locking (`acquire_backup_operation_lock`), containment/symlink path guards (`resolve_contained_path`), secret redaction (`sanitize_monitoring_text`), persistent state (`monitoring_state.json`) & history (`execution_history.jsonl`), SLA health evaluation (`evaluate_backup_health`), and sanitized API renderers. |
| **GFS Retention Automation** | `backend/app/permission_monitor/storage/backup_retention.py` | Integrity-verified daily/weekly/monthly GFS classification (`GfsRetentionPolicy`), latest known-good protection, WAL/PITR basebackup dependency protection, audit-ledger protection, remote WORM immutability protection, dry-run default (`dry_run=True`), and explicit destructive approval (`approve_destructive=True`). |
| **Disabled-by-Default Scheduler** | `backend/app/permission_monitor/storage/backup_scheduler.py` | Deterministic `ZoneInfo`-aware scheduling (`ScheduleRule`, `BackupScheduler`), duplicate prevention, overlap prevention, bounded exponential backoff retries, persistent slot/history ledger (`scheduler_state.json`), and graceful shutdown. |
| **Operator CLI** | `backend/scripts/backup_scheduler.py` & `deploy/p072_deploy.py` | CLI commands for `schedule-run`, `retention`, `status` plus `backup-status` and `backup-retention` wrappers in `p072_deploy.py`. |
| **API & Readiness Observability** | `backend/app/permission_monitor/api/{settings,routes,auth_routes}.py` | Optional `P072_BACKUP_MONITORING_STATUS_FILE`, minimal unauthenticated `GET /api/v1/health/backups` probe, and Admin-only `GET /api/v1/admin/backups/status` endpoint (`require_roles("admin")`). |

---

## 2. Configuration

### Scheduler & Monitoring Settings
- **Scheduler Activation (Disabled by Default):**
  - `BackupScheduler(..., enabled=False)` by default.
  - CLI `backup_scheduler.py schedule-run` prints `"status": "disabled"` and exits cleanly without running jobs unless `--enable-scheduler` is passed or `P072_BACKUP_SCHEDULER_ENABLED=true`.
- **Database Target & Credentials:**
  - Read via `P072_BACKUP_DATABASE_URL` or `P072_BACKUP_DATABASE_URL_FILE` inside the Python process via `resolve_database_url_from_env()` — never passed on CLI arguments or written to monitoring logs.
- **API Status File Integration (Optional):**
  - `P072_BACKUP_MONITORING_STATUS_FILE`: absolute non-symlink path pointing to an operator/scheduler-emitted scrubbed status JSON file. In `APP_ENV=production`, must live outside the repository root.

### Lock Separation
- Backup execution, coordinated orchestration, scheduled job execution, and retention expiration serialize on `<staging_root>/.p072-backup-ops.lock`.
- Monitoring and scheduler metadata persistence serializes separately on `<staging_root>/monitoring/.p072-backup-ops.lock`, preventing self-deadlock while maintaining cross-process mutual exclusion on Windows (`msvcrt.locking`) and Linux (`fcntl.flock`).

---

## 3. Schedule Configuration Examples

Example JSON schedule configuration passed to `backup_scheduler.py schedule-run --schedule-config <file>`:

```json
{
  "timezone": "UTC",
  "jobs": [
    {
      "name": "daily-coordinated-backup",
      "job_type": "coordinated_backup",
      "cadence": "daily",
      "timezone": "UTC",
      "hour": 2,
      "minute": 0,
      "max_retries": 2,
      "initial_backoff_seconds": 30.0,
      "max_backoff_seconds": 600.0,
      "backoff_multiplier": 2.0
    },
    {
      "name": "wal-continuity-check",
      "job_type": "wal_verify",
      "cadence": "interval",
      "interval_seconds": 300,
      "max_retries": 1,
      "initial_backoff_seconds": 15.0,
      "max_backoff_seconds": 60.0
    },
    {
      "name": "daily-inventory-verify",
      "job_type": "inventory_verify",
      "cadence": "daily",
      "timezone": "UTC",
      "hour": 3,
      "minute": 15
    }
  ]
}
```

Supported `job_type` values:
- `postgres_backup`
- `coordinated_backup`
- `wal_verify`
- `inventory_verify`
- `restore_drill` (requires explicit disposable target callback in `BackupScheduler`)
- `retention_evaluate`

Supported `cadence` values:
- `interval` (`interval_seconds >= 1`, deterministic UTC epoch slot)
- `daily` (`hour`, `minute` in configured IANA `timezone`, e.g. `UTC`, `America/New_York`, `Asia/Kolkata`)
- `weekly` (`weekday` `0`..`6`, `hour`, `minute`)
- `monthly` (`day_of_month` `1`..`28`, `hour`, `minute`)

---

## 4. Retention Rules (`GfsRetentionPolicy`)

Default policy parameters:
- `daily_keep_days = 30`
- `weekly_keep_weeks = 12` (most recent verified snapshot per ISO week `YYYY-Www`)
- `monthly_keep_months = 12` (most recent verified snapshot per calendar month `YYYY-MM`)
- `ledger_keep_days = 365`
- `min_keep_sets = 1`
- `protect_latest_verified = True`

Mandatory non-overridable protections enforced before any deletion:
1. **Known-Good Protection:** The most recent verified coordinated set, standalone PostgreSQL dump, ledger archive, and basebackup are always retained (`known_good_protected=True`).
2. **Integrity Pre-Check & Hold Unverified:** Every manifest/artifact is verified via `verify_coordinated_backup()`, `verify_backup()`, `verify_ledger_backup()`, or `verify_basebackup()` prior to expiry evaluation. Failed/tampered items are placed in `hold_unverified` and never auto-deleted.
3. **WAL / PITR Dependency Protection:** When `wal_archive_dir` is supplied, `verify_wal_archive()` and `validate_basebackup_consistency()` determine active timeline and segment boundaries (`earliest_segment..latest_segment`), protecting all basebackups intersecting or anchoring active WAL recovery (`pitr_dependency_protected=True`).
4. **Audit-Ledger Protection:** Ledger archives inside `ledger_keep_days` (`365`), any ledger archive linked to a retained/held coordinated set, and the newest verified ledger backup remain retained (`ledger_protected=True`); external live `audit_ledger` directories are never targeted.
5. **WORM Immutability Protection:** Remote `OffHostBackupTarget` objects marked `immutable=True` are inventoried as `retain_worm_immutable` (`worm_protected=True`) and never deleted.
6. **Dry-Run Default & Explicit Approval:** `dry_run=True` is the default. Setting `dry_run=False` without `approve_destructive=True` raises `BackupRetentionApprovalError`. Every removal target is checked via `resolve_contained_path()` to ensure zero symlinks and strict containment under `staging_root`.

---

## 5. Operational Commands

> Keep scheduling disabled unless explicitly intended for an authorized deployment target, and use `dry-run` retention before any destructive approval.

1. **Dry-run retention evaluation (safe default):**
   ```powershell
   .\.venv\Scripts\python.exe backend\scripts\backup_scheduler.py retention `
     --staging-root C:\Path\To\staging `
     --wal-archive-dir C:\Path\To\wal_archive `
     --status-json-out C:\Path\To\status\retention.json
   ```
2. **Explicitly approved retention expiration (staging root only):**
   ```powershell
   .\.venv\Scripts\python.exe backend\scripts\backup_scheduler.py retention `
     --staging-root C:\Path\To\staging `
     --execute --confirm-expire
   ```
3. **Operational health & readiness report:**
   ```powershell
   .\.venv\Scripts\python.exe backend\scripts\backup_scheduler.py status `
     --staging-root C:\Path\To\staging `
     --status-json-out C:\Path\To\status\backup_health.json
   ```
4. **Single-tick scheduler execution (requires explicit enable gate):**
   ```powershell
   .\.venv\Scripts\python.exe backend\scripts\backup_scheduler.py schedule-run `
     --staging-root C:\Path\To\staging `
     --schedule-config C:\Path\To\schedule.json `
     --enable-scheduler --once
   ```
5. **Deployment CLI wrappers:**
   ```powershell
   python deploy\p072_deploy.py --env-file deploy\.env.production.example backup-status --staging-root C:\Path\To\staging
   python deploy\p072_deploy.py --env-file deploy\.env.production.example backup-retention --staging-root C:\Path\To\staging
   ```

---

## 6. Monitoring Metrics, Health Endpoints & Failure Recovery

### Tracked Operational Fields
- `last_successful_backup` (IDs, timestamp, duration, size, verification flag, calculated age)
- `last_failed_backup` (job name/type, failure timestamp, scrubbed error type/message)
- `last_backup_duration_seconds` & `last_backup_size_bytes`
- `backup_verification_status` (verified/failed counts)
- `wal_archive_health` (`segment_count`, `earliest_segment`, `latest_segment`, `contiguous`, `total_bytes`)
- `audit_ledger_replication_status` (`status`, `last_backup_id`, `uploaded_keys`, `worm_immutable_count`)
- `retention_status` (`dry_run`, `retained_count`, `expired_count`, `held_unverified_count`, `pitr_protected_count`, `worm_protected_count`)
- `restore_drill_status` (`last_run_at_utc`, `status`, `duration_seconds`, `alembic_checked`, `audit_chain_verified`, `target`)
- `scheduler_health` (`enabled`, `running`, `timezone`, `last_tick_at_utc`, `registered_jobs`, `active_jobs`, `consecutive_failures`, `shutdown_requested`)
- `pending_retries` (`attempt`, `max_retries`, `next_retry_at_utc`, scrubbed `last_error`)

### Failure Recovery Behavior
- Failed scheduled runs enter `pending_retries` with bounded exponential backoff up to `max_retries` without changing the deterministic `slot_key`, preventing duplicate runs once a retry succeeds.
- Exhausted retries mark the failed slot sealed until the next scheduled window while raising a critical/warning alert in `evaluate_backup_health()`.
- Concurrent manual CLI retention runs or overlapping scheduled runs fail closed cleanly on `acquire_backup_operation_lock(..., non_blocking=True)` (`skipped_overlap`) without corrupting staging manifests.

---

## 7. Security Considerations & Verification

- **No credentials on command line or logs:** Passwords, DSNs, Redis URLs, and PEM private keys are redacted via `sanitize_monitoring_text()` before persisting `monitoring_state.json`, `execution_history.jsonl`, CLI output, or API status payloads.
- **Unauthenticated vs Admin Separation:**
  - `GET /api/v1/health` and `GET /api/v1/health/ready` contracts remain unchanged.
  - `GET /api/v1/health/backups` returns only `{"status": ..., "ready": bool}` (`200` / `503`), exposing no filenames, backup IDs, or error text.
  - `GET /api/v1/admin/backups/status` requires valid cookie-authenticated session + `admin` role (`401`/`403` enforced).
- **Path & Symlink Containment:** `validate_safe_directory()` and `resolve_contained_path()` block symlinks, intermediate directory symlinks, and `..` traversal outside `staging_root`.

---

## 8. Test Results & Limitations

- **Unit & API Suite (`tests/unit/test_backup_scheduling_retention_monitoring.py`):** **`7 passed, 0 failed, 0 skipped`** covering disabled-by-default gating, duplicate prevention, DST/timezone slots, overlap locking, exponential backoff retry recovery, graceful shutdown, GFS/PITR/ledger/WORM/known-good/approval protections, traversal/symlink guards, secret redaction, monitoring health alerts, Admin RBAC, and CLI safety flags.
- **Focused Backup/PITR/Audit/Packaging Run:** **`38 passed, 1 skipped, 0 failed`** (`test_unified_backup_orchestration.py` live dual-DB test skipped when `P072_TEST_RESTORE_URL` is unset).
- **Disposable PostgreSQL 18 Container Integration Test (`tests/integration/test_postgres_backup_automation.py`):** **`1 passed, 0 failed`** against isolated disposable container `p072_5d13_tmp_pg` (`127.0.0.1:55444/p072_migration_tmp_5d13`, torn down cleanly via `docker rm -fv`).
- **Complete Backend Suite (`pytest tests -q` from `backend/`):** **`284 passed, 17 skipped, 22 warnings`** in `193.45s` (`0` failures; `17` skipped tests are env-gated on `P072_TEST_POSTGRES_URL` / `P072_TEST_REDIS_URL`).

### Known Limitations
- Production scheduling daemon is disabled by default (`enabled=False`) and has not been enabled on live services (per cutover rules).
- Off-host replication remains backed by the provider-neutral `OffHostBackupTarget` interface (`LocalSimulatedOffHostStore` for local/test drills); external cloud S3 Object-Lock / GCS Bucket-Lock drivers remain external prerequisites prior to production SLA activation.
- Automated `restore_drill` inside `backup_scheduler.py schedule-run` CLI requires an operator-provided disposable drill callback or external wrapper (`run_5d12c_pitr_drill.py` / Compose drill) so automated scheduling cannot target live PostgreSQL instances.
