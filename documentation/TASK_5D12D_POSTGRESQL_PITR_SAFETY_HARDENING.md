# Task 5D.12D — PostgreSQL PITR Safety Hardening

## Scope & Context

Task 5D.12D hardens the PostgreSQL Point-in-Time Recovery (PITR) implementation introduced in Task 5D.12C across correctness, recovery configuration precedence, consistency bounds, LSN/timeline validation, archive traversal safety, promoted database validation ordering, and CLI audit checkpoint verification.

- **Status:** Core PITR hardening, CLI audit checkpoint integration, and focused unit/packaging tests complete (`17 passed, 0 failed, 0 skipped`).
- **Remaining Operational Blocker (inherited from Task 5D.12C):** End-to-end Docker container PITR cluster drill (`pg_basebackup` -> WAL archive -> promoted isolated cluster verification) remains unexecuted on this host due to constrained `C:` free disk space (`400.94 MB` measured before Task 5D.12D edits) and no Docker Desktop mutation performed during this task.
- **Safety Preservation:** Live PostgreSQL (`127.0.0.1:55432/project072`), production secrets under `C:\ProgramData\Project072\secrets`, and original SQLite database (`backend/data/project072.db`) were never modified or targeted by any write/test run.

---

## Implemented Priority Fixes

### 1. Recovery Configuration Precedence & Conflict Detection
- Added `_reject_conflicting_pg_conf()` in `backend/app/permission_monitor/storage/pitr.py` to scan extracted `postgresql.auto.conf` and `postgresql.conf` for pre-existing conflicting PITR/replication parameters (`restore_command`, `recovery_end_command`, `recovery_min_apply_delay`, `recovery_target*`, `primary_conninfo`, `primary_slot_name`) and fail closed with `PitrTargetError`.
- Rejected extracted `standby.signal` and `recovery.signal` files prior to staging new PITR state.
- Preserved primary WAL-archiving configs (`archive_mode = on` in `postgresql.conf`) by explicitly overriding `archive_mode = off` and `archive_command = ''` alongside the full PITR recovery block in both `p072_pitr_recovery.conf` (`include_if_exists` appended to `postgresql.conf`) and `postgresql.auto.conf` (highest PostgreSQL configuration precedence).
- Enforced live `/var/lib/postgresql/data` path protection and non-empty directory rejection.

### 2. Base Backup Consistency Boundary & WAL Coverage
- Added `BackupConsistencyInfo` and `validate_basebackup_consistency()` in `backend/app/permission_monitor/storage/pitr.py`.
- Parses and validates PostgreSQL `backup_manifest` (`PostgreSQL-Backup-Manifest-Version` `1` or `2`) and requires non-empty `WAL-Ranges` (`Timeline >= 1`, valid non-zero `Start-LSN`, `End-LSN >= Start-LSN`).
- Cross-checks matching `.backup` history files in `wal_archive_dir` (`LABEL`, `START WAL LOCATION`, `STOP WAL LOCATION`, `STOP TIME`).
- Computes required WAL segments via `_lsn_to_wal_segment()` and rejects recovery targets (`recovery_target_lsn` or `recovery_target_time`) earlier than the backup consistency boundary (`end_lsn_int` / `stop_time_utc` / `created_at_utc`).
- Passes `min_start_segment` and `min_end_segment` (extended up to `recovery_target_lsn` when specified) into `verify_wal_archive()`.

### 3. Strict LSN Validation (`0/0` Rejection)
- Added `_parse_lsn_int()` enforcing canonical PostgreSQL `HI/LO` hexadecimal LSN syntax and rejecting zero LSN representations such as `0/0` and `00000000/00000000` in both `validate_recovery_target()` and `validate_basebackup_consistency()`.

### 4. Recovery Target Timeline Validation
- Added `validate_recovery_target_timeline()` supporting explicit valid positive integer timeline IDs, explicit `'current'`, or `'latest'` only when verified WAL archive timelines exist, while rejecting unsafe implicit defaults (`None` resolves to `basebackup_timeline` when present or `'current'`, never defaulting blindly to `'latest'`).
- Integrated `--recovery-target-timeline` and `--segment-size` into `backend/scripts/backup_pitr.py prepare-recovery`.

### 5. Promoted Database URL Validation Before Connecting
- Updated `verify_pitr_promoted_database()` in `backend/app/permission_monitor/storage/pitr.py` to call `validate_restore_database_url(...)` **before** calling `make_engine(...)` or executing `SELECT pg_is_in_recovery()`.
- Preserves live `project072` protection and disposable `p072_migration_tmp_*` / explicitly authorized restore target rules.

### 6. WAL Archive `min_end_segment` Validation
- Hardened `verify_wal_archive()` to strictly validate `min_end_segment` against `_WAL_SEGMENT_RE`, enforce timeline consistency and ordering against `min_start_segment`, verify contiguous archived WAL segments across `[min_start_segment, min_end_segment]`, and raise controlled `PitrWalError` exceptions cleanly.

### 7. Symlink & Hardlink Tar Extraction Hardening
- Hardened `_safe_extract_tar_gz()` using `_normalize_posix_member_parts()` to reject backslashes, Windows drive prefixes, empty/`.`, `..` segments, special file types (FIFO/device), intermediate symlink directory traversal, chained symlinks, escaping symlinks, and hardlinks targeting symlinks or paths outside the extraction root.

### 8. Promoted CLI Audit Checkpoint Verification
- Extended `backend/scripts/backup_pitr.py verify-recovered` with `--ledger-dir`, `--checkpoint-signing-key-file`, and `--checkpoint-trusted-keys-file` (validated as all-or-none).
- Resolves checkpoint unlock password securely from `P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD` / `_FILE` via `resolve_database_url_from_env()` without printing or writing secrets/passwords in stderr or `--status-json-out`.
- Passes `AuditCheckpointStore` to `verify_pitr_promoted_database(..., checkpoint_store=...)` and reports `audit_chain_verified` in both structured JSON output and stdout.

---

## Modified Files

- `backend/app/permission_monitor/storage/pitr.py`
- `backend/scripts/backup_pitr.py`
- `backend/tests/unit/test_pitr_wal_and_recovery.py`
- `documentation/TASK_5D12D_POSTGRESQL_PITR_SAFETY_HARDENING.md`

---

## Verification Results

Focused test run executed against isolated temporary directories and mocked DB/CLI checks (no live database or Docker containers touched):

```powershell
& ".venv\Scripts\python.exe" -m pytest backend\tests\unit\test_pitr_wal_and_recovery.py backend\tests\unit\test_container_backup_target.py backend\tests\api\test_deployment_packaging.py -v
```

- **Result:** `17 passed, 0 failed, 0 skipped` (`2 warnings` in `12.13s`), exit code `0`.
  - `backend/tests/unit/test_pitr_wal_and_recovery.py`: `10 passed`
  - `backend/tests/unit/test_container_backup_target.py`: `4 passed`
  - `backend/tests/api/test_deployment_packaging.py`: `3 passed`
- **Database Integrity Check:** `backend/data/project072.db` SHA-256 unchanged (`39A91025D2464C0CD4AF3BC4F0B478E7F1692541ABBC46FF66B9D3988C6D02DC`).
