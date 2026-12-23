# Task 5D.12C — PostgreSQL PITR Execution Evidence Report

**Project:** Permission Monitor (`AI Tool Permission Monitoring Engine`)  
**Execution Date:** `2026-12-19`  
**Environment:** Isolated Docker network `p072_5d12c_net_0d4ff4` (`--internal`), `postgres:18`, freshly rebuilt `p072-backend-test:5d12c` and `p072-backup-test:5d12c` (no live `project072` DB/Redis touched).

---

## 1. Pre-Drill Host & Cleanup Verification

1. **Host Free Space:** `15.06 GB` (`15,421.91 MB`) free on `C:` prior to drill.
2. **Verified Stale 5D.12C Artifact Removal:** Inspected leftover `c75a2f` artifacts (`p072_5d12c_pg_src_c75a2f` Status=`Created` with empty anonymous PGDATA volume, plus empty named volumes `p072_5d12c_walvol_c75a2f`, `p072_5d12c_stagevol_c75a2f`, `p072_5d12c_rec_t1_c75a2f`, `p072_5d12c_rec_lsn_c75a2f` and network `p072_5d12c_net_c75a2f`) and removed only those exact `c75a2f` items using `docker rm -fv` / `docker volume rm` / `docker network rm`.
3. **Anonymous Volume Cleanup Fix:** Added `cleanup_disposable_docker_resources()` in `backend/app/permission_monitor/storage/pitr.py`, rejecting any non-`p072_5d12*` or protected project name (`project072`, `etasp`, `xotic`, etc.) before executing `docker rm -fv` (capturing anonymous `/var/lib/postgresql` volumes), `docker volume rm`, and `docker network rm` without any prune commands. Updated `scratch/run_5d12c_pitr_drill.py` to use this helper.

---

## 2. Isolated PostgreSQL 18 PITR Drill Metrics (`task-4095`)

- **Total Drill Duration:** **`77.06 s`** (exit code `0`)
- **Base Backup ID:** `bb-20261219T103352Z-a86a6ff5` (`encrypted: true`, created at `2026-12-19T10:33:54.083179Z`, verified over `verify-full` TLS using `p072_pitr_repl`)
- **WAL Archive Inventory Verification:**
  - `segment_count`: `4` (`000000010000000000000001` .. `000000010000000000000004`)
  - `backup_history_count`: `1`
  - `contiguous`: `true`
  - `total_bytes`: `67,109,205`
  - `switched_wal_segment`: `000000010000000000000004`
  - `measured_switch_archive_latency_ms`: **`1241.5 ms` (`1.24 s`)**
- **Negative Security Checks:**
  - Wrong CA rejected: `true`
  - Hostname SAN mismatch rejected: `true`
  - Insufficient role (`p072_backup_ro` `NOREPLICATION`) rejected: `true`
  - Corrupted WAL checksum mismatch detected: `true`
  - Credential redaction verified: `true`

### Timestamp Recovery Result (`T1`)
- **Target Parameter:** `recovery_target_time = 2026-12-19T10:34:00.576568+00:00` (`t1_lsn = 0/4004CA8`)
- **Measured Recovery Duration:** **`14.66 s`**
- **Promoted State:** `pg_is_in_recovery() == false`, `promoted_lsn = 0/4020240`, `archive_mode = 'off'`
- **Database State:** `users = ['before-pitr@example.test']` (`after-pitr@example.test` excluded), `audit_events = 2`, `max_sequence = 2`, `tables = 29`
- **Schema & Audit Integrity:** `alembic_revision = 'e4a7c9b12d05 (head)'`, `alembic_checked = true`, `audit_chain_verified = true`, `chain_ok = true` (verified via `backup_pitr.py verify-recovered` with `AuditCheckpointStore` and via `verify_chain(db, cp_store)`).

### LSN Recovery Result (`T2`)
- **Target Parameter:** `recovery_target_lsn = 0/405B1B8` (`t2_ts = 2026-12-19T10:34:04.561402+00:00`)
- **Measured Recovery Duration:** **`16.84 s`**
- **Promoted State:** `pg_is_in_recovery() == false`, `promoted_lsn = 0/50000A0`, `archive_mode = 'off'`
- **Database State:** `users = ['after-pitr@example.test', 'before-pitr@example.test']`, `audit_events = 3`, `max_sequence = 3`, `tables = 29`
- **Schema & Audit Integrity:** `alembic_revision = 'e4a7c9b12d05 (head)'`, `alembic_checked = true`, `audit_chain_verified = true`, `chain_ok = true` (verified via `backup_pitr.py verify-recovered` with `AuditCheckpointStore` and via `verify_chain(db, cp_store)`).

---

## 3. RPO Measurement Clarification

- **Measured WAL switch archival latency:** **`1241.5 ms` (`1.24 s`)** following explicit `pg_switch_wal()` after transaction `T2`; transaction separation (`T1` -> `T2`) was `3.98 s` (`10:34:00.58Z` to `10:34:04.56Z`), and recovery execution durations (RTO for the small drill dataset) were **`14.66 s`** (`T1`) and **`16.84 s`** (`T2`).
- **Configured idle WAL timeout:** `archive_timeout=300` (5 minutes) is configured in PostgreSQL (`deploy/docker-compose.yml` and the drill container). Because this drill forced an immediate switch with `pg_switch_wal()` rather than waiting 300 seconds idly, an empirically timed 5-minute idle RPO run was not measured; five-minute RPO remains a configured `archive_timeout=300` setting rather than an observed idle-wait measurement.

---

## 4. Test Suites & Non-Interference Checks

1. **Focused PITR & Packaging Tests:**
   - Command: `& ".venv\Scripts\python.exe" -m pytest backend\tests\unit\test_pitr_wal_and_recovery.py backend\tests\unit\test_container_backup_target.py backend\tests\api\test_deployment_packaging.py -v`
   - Result: **`18 passed, 0 failed, 0 skipped`** (`2 warnings` in `18.64s`).
2. **Complete Backend Test Suite (executed from `backend/`):**
   - Command: `Set-Location backend ; & "..\.venv\Scripts\python.exe" -m pytest tests -q`
   - Result: **`277 passed, 16 skipped, 20 warnings`** in `179.46s (0:02:59)` (`0` failures; the `16` skipped tests are live-URL PostgreSQL/Redis integration tests gated by `P072_TEST_POSTGRES_URL` / `P072_TEST_REDIS_URL`).
3. **Post-Drill Disposable Cleanup Verified:** `docker ps -a --filter name=p072_5d12`, `docker volume ls --filter name=p072_5d12`, and `docker network ls --filter name=p072_5d12` all returned empty output (`0` remaining drill containers, anonymous volumes, named volumes, or networks).
4. **Live Environment & Original SQLite Integrity:**
   - `project072_postgres` and `project072_redis` remained continuously `Up` (`Up 19 minutes` post-drill, untouched).
   - `backend/data/project072.db` SHA-256 verified unchanged: `39A91025D2464C0CD4AF3BC4F0B478E7F1692541ABBC46FF66B9D3988C6D02DC`.
