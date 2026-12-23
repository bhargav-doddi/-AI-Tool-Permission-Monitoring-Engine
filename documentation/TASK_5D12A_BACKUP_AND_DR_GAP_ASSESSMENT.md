# Task 5D.12A — Production Backup and Disaster Recovery Gap Assessment

**Project:** Permission Monitor (`AI Tool Permission Monitoring Engine`)  
**Task:** Task 5D.12A (Read-Only Assessment)  
**Assessment Scope:** PostgreSQL logical & physical backups, WAL/PITR readiness, off-host storage & WORM immutability, audit checkpoint ledger durability, scheduling, monitoring/alerting, secret/vault recovery, and Compose deployment compatibility.  

---

## 1. Executive Summary & Production Readiness Verdict

**Overall Verdict: NOT READY for production backup/DR SLA compliance.**

Permission Monitor has a **strong cryptographic and verification core** for coordinated logical backups (`pg_dump -Fc`) and external audit checkpoint ledger archives (`audit_ledger_tar_v1`), proven in isolated disposable drills across Tasks 5D.5A–5D.5E and Task 5D.10B. However, those capabilities remain **local, manual, and constrained to local/disposable endpoints**. Key production disaster-recovery pillars — **PostgreSQL WAL archiving/PITR (`pg_basebackup`), a real remote `OffHostBackupTarget` with immutable WORM storage, Compose/TLS container compatibility inside `backup.py` and `backend/Dockerfile`, automated backup scheduling, automated restore-drill verification, and monitoring/alerting** — are either **simulated** or **not implemented**.

### Read-Only Safety & Integrity Verification
- **Zero modifications** were made to code, Compose definitions, secrets, certificates, containers, or databases.
- Original SQLite database (`backend/data/project072.db`) remains untouched (verified SHA-256: `39A91025D2464C0CD4AF3BC4F0B478E7F1692541ABBC46FF66B9D3988C6D02DC`).
- Note on repository artifacts: `documentation/TASK_5D3_BACKUP_RECOVERY_READINESS.md` does not exist under `documentation/`, and no `.github/` CI/CD workflow directory exists in the workspace.

---

## 2. Files Inspected

| Category | File Path | Relevance |
| :--- | :--- | :--- |
| Architecture & Runbooks | `documentation/TASK_5D4_BACKUP_ARCHITECTURE.md` | Target 2-stage backup, PITR, WORM ledger, RPO/RTO design |
| Operational Runbook | `documentation/TASK_5D5E_UNIFIED_BACKUP_OPERATIONS.md` | Coordinated backup/restore workflow, retention targets, escalation tiers |
| Baseline Audit | `documentation/TASK_5D6_PRODUCTION_READINESS_ASSESSMENT.md` | Prior readiness baseline (confirmed `.github/` and off-host/WAL gaps) |
| Secrets & Vault Drill | `documentation/TASK_5D10B_SECRETS_VAULT_AND_STAGING_PROVISIONING.md` | Offline Master Vault design and `p072_backup_ro` staging drill |
| Packaging Docs | `documentation/TASK_5D11B_PRODUCTION_DEPLOYMENT_PACKAGING.md` | Production Compose packaging scope and `backup-verify` operator CLI |
| Core PG Backup/Restore | `backend/app/permission_monitor/storage/backup.py` | Encrypted `pg_dump -Fc`, manifest validation, disposable restore, target guards |
| Coordinated Orchestrator | `backend/app/permission_monitor/storage/backup_orchestrator.py` | Staging store, `OffHostBackupTarget` protocol, `LocalSimulatedOffHostStore`, retention evaluation |
| Audit Ledger Backup | `backend/app/permission_monitor/audit/ledger_backup.py` | PAX-tar backup/restore for `trusted_keys.json` + `ledger/checkpoint-*.json` |
| Audit Retention | `backend/app/permission_monitor/audit/retention.py` | 90-day DB archive move, `AuditChainState` `FOR UPDATE` locking, checkpoint pruning |
| Backup CLIs | `backend/scripts/backup_postgres.py`, `backup_audit_ledger.py`, `backup_coordinated.py` | Standalone and coordinated CLI entry points |
| Deployment & Runtime | `backend/Dockerfile`, `deploy/docker-compose.yml`, `deploy/postgres/init-roles.sh`, `deploy/p072_deploy.py` | Runtime image packages, PostgreSQL/Redis flags, least-privilege DB roles, `backup-verify` hook |

---

## 3. Capability Classification Matrix

| Capability | Status | Observed Evidence | Production Gap |
| :--- | :--- | :--- | :--- |
| Encrypted `pg_dump -Fc` logical backup & AEAD verification (`X25519-HKDF-SHA256-AES-256-GCM`) | **Implemented** | `storage/backup.py` (`BACKUP_MAGIC = b"P072BAK1"`, 1 MiB chunk AEAD, strict manifest schema, `0600` temp `PGPASSFILE`, secret scrubbing) | Restricted to `disposable` or `approved-local` (`127.0.0.1:55432`) targets without TLS query params |
| Independent audit checkpoint ledger + trusted-keyring backup/restore | **Implemented** | `audit/ledger_backup.py` (`audit_ledger_tar_v1`, symlink/traversal protection, key fingerprint validation) | Manual CLI trigger only; not wired to automated retention or off-host WORM replication |
| Coordinated backup orchestration, pair binding, retry & integrity JSON report | **Implemented** | `storage/backup_orchestrator.py` (`run_coordinated_backup`, distinct PG/ledger X25519 keys, `--reuse-pg-manifest`, `build_integrity_report`) | `backup_coordinated.py` exposes no off-host flags; `report` has no alerting/exporter sink |
| End-to-end disposable DR verification (`alembic check` + `verify_chain`) | **Implemented** | `backup.py:verify_restored_database`, `backup_orchestrator.py:restore_coordinated_backup` | Strictly disposable local targets (`p072_migration_tmp_*`); not runnable in Compose `internal_net` or automatically scheduled |
| Audit-retention DB locking & checkpoint reconciliation | **Implemented** | `audit/retention.py` (`_lock_chain_state`, `reconcile_external_suffix`, `AUDIT_RETENTION_INTERVAL_SECONDS = 86400`) | Archives rows internally in PostgreSQL and writes local checkpoints; does not trigger backup/off-host sync |
| Compose `wal_level=replica` & `p072_backup_ro` role provisioning | **Partially Implemented** | `deploy/docker-compose.yml:30` sets `wal_level=replica`; `deploy/postgres/init-roles.sh:17` creates `p072_backup_ro` (`pg_read_all_data`) | `init-roles.sh` grants `NOREPLICATION` (blocks `pg_basebackup`); `archive_mode` off; Compose DB unreachable from host and `backend/Dockerfile` lacks `pg_dump`/`pg_restore` |
| Compose `backup-verify` operator integration | **Partially Implemented** | `deploy/p072_deploy.py:332-336,401-417` wraps `backup_coordinated.py verify` | Verifies pre-existing staging manifests only; no `backup`, `restore-drill`, or container service |
| Retention policy lifecycle evaluation | **Partially Implemented** | `backup_orchestrator.py:929-982` (`evaluate_retention_policy` returns `retain` / `hold_unverified` / `eligible_for_archive_expiry`) | Evaluative only — performs zero physical cleanup, pruning, or off-host lifecycle execution |
| Off-host replication & WORM immutability | **Simulated** | `backup_orchestrator.py:208-320` (`LocalSimulatedOffHostStore` writes to a local directory with `_worm_ledger` overwrite guard) | **No real off-host target exists** (no S3 Object-Lock, GCS Bucket-Lock, Azure Immutable Blob, or SSH/SFTP adapter) |
| Offline Master Vault secret backup/recovery | **Simulated (Drill Only)** | Documented in `TASK_5D4` and validated in `TASK_5D10B` staging drill | No automated production vault packaging/verification script or scheduled vault audit exists |
| PostgreSQL `pg_basebackup`, WAL archiving (`archive_mode=on`), and PITR | **Not Implemented** | Absent across `deploy/docker-compose.yml`, `backup.py`, `backend/scripts/`, and `p072_deploy.py` | Cannot achieve `<= 5 min` PITR RPO or recover intra-day transactions after disaster |
| Automated backup & restore-drill scheduling, monitoring & alerting | **Not Implemented** | No cron/systemd/Compose scheduler service, no Prometheus/metrics endpoint, no age/failure alerts | Zero unattended RPO enforcement; P1/P2/P3 alerts exist in docs only |

---

## 4. Detailed Findings by Domain

### 4.1 Container & Deployment Packaging Deadlock (`backup.py`, `backend/Dockerfile`, `deploy/docker-compose.yml`)
Inspection of the production Compose deployment reveals an architectural deadlock preventing logical backups (`pg_dump -Fc`) and restores (`pg_restore`) from running against the containerized production PostgreSQL service:
1. **Network Isolation:** `deploy/docker-compose.yml` places `postgres` solely on `internal_net` (`internal: true`) with no published host port. Host-side Windows/Linux scripts therefore cannot connect to PostgreSQL directly over loopback.
2. **Missing Client Binaries in Runtime Image:** Although `backend/Dockerfile:52` copies `scripts/` (including `backup_coordinated.py`, `backup_postgres.py`, and `backup_audit_ledger.py`) into `/app/backend/scripts`, `backend/Dockerfile:1,17` builds on `python:3.14-slim` without installing `postgresql-client` (`pg_dump`, `pg_restore`, `pg_basebackup`). Running backup scripts inside the `api` container fails with `BackupToolError`.
3. **Target Guard Rejection (`backup.py:177-211`, `926-934`):** Unlike `migration_safety.py` (which supports `P072_MIGRATION_TARGET=container` with explicit host/port and TLS verification), `validate_backup_database_url()` only accepts:
   - `target_mode="disposable"` (loopback `p072_migration_tmp_*`, rejecting port `5432`/`55432` and DB `project072`), or
   - `target_mode="approved-local"` (`127.0.0.1:55432/project072` with **`not parsed.query`**).
   Consequently, `backup.py` rejects Compose hostnames such as `postgres:5432` and rejects TLS URL query parameters (`sslmode=verify-full`). Similarly, `validate_restore_database_url()` hardcodes `target_mode == "disposable"` and rejects port `5432` and database `project072`, meaning no controlled production/staging recovery mode exists in `backup.py`.
4. **Subprocess TLS Gap (`backup.py:231-241`):** `_sanitized_subprocess_env()` injects `PGPASSFILE`, `PGCONNECT_TIMEOUT=10`, and `PGAPPNAME=p072_backup`, and passes no `PGSSLMODE` or `PGSSLROOTCERT`. `deploy/docker-compose.yml:22-28` enforces `ssl=on` on `postgres`, creating a TLS configuration gap for `pg_dump` and `pg_restore` subprocesses.

### 4.2 PostgreSQL Physical Backups & WAL/PITR Gap
- `deploy/docker-compose.yml:30` sets `-c wal_level=replica`, establishing only the prerequisite WAL level.
- The following PITR components are **missing**:
  - `archive_mode=on`, `archive_command` (e.g., encrypted/checksummed ship to off-host archive), and `archive_timeout=300` (documented target in `TASK_5D4`).
  - Persistent `wal_archive` volume or object-store WAL uploader.
  - `pg_basebackup` invocation, encryption, and basebackup+WAL manifest verification.
  - **Role privilege constraint:** `deploy/postgres/init-roles.sh:17` explicitly creates `p072_backup_ro` with `NOREPLICATION`. While ideal for least-privilege `pg_dump -Fc`, physical streaming backups via `pg_basebackup` require `REPLICATION` (necessitating either a dedicated `p072_pitr_repl` replication role or explicitly scoped replication credentials).
  - Additionally, `deploy/postgres/init-roles.sh` only runs when the `pgdata` volume is first initialized, and the live local Windows PostgreSQL runtime does not share Compose's init script automatically.

### 4.3 Off-Host Storage & WORM Audit Ledger Immutability
- `backup_orchestrator.py:133-155` defines a clean `OffHostBackupTarget` Protocol (`upload_artifact`, `download_artifact`, `list_objects`, `get_metadata`), and `run_coordinated_backup` supports optional off-host uploads with `immutable=True` for ledger bundles.
- However, the **only concrete implementation** in the repository is `LocalSimulatedOffHostStore` (`backup_orchestrator.py:208-320`), which writes artifacts to a local directory (`self.root_dir`) and simulates WORM immutability via overwrite checks inside `self.worm_ledger_dir` (`_worm_ledger`).
- **Critical Consequence:**
  - Zero real cloud/remote storage drivers (S3 Object Lock in Compliance/Governance mode, GCS Bucket Lock, Azure Immutable Blob Storage, or hardened off-host SSH/SFTP) exist.
  - `backend/scripts/backup_coordinated.py` defines no `--offhost-*` CLI options, so CLI runs never invoke `offhost_target`.
  - In `deploy/docker-compose.yml:169,207`, `audit_ledger` is stored on a single-host Docker named volume (`audit_ledger:/var/lib/project072/audit_ledger`). Without automated external ledger replication + off-host WORM upload, host disk failure or privileged local host compromise endangers both `pgdata` and `audit_ledger` simultaneously.

### 4.4 Backup Scheduling, Retention Execution & Restore Drills
- **No Automated Scheduling:** Neither `deploy/docker-compose.yml` nor host deployment artifacts define a scheduler container, cron job, systemd timer, or Windows Scheduled Task to invoke `backup_coordinated.py backup`. All backups today require manual operator invocation.
- **Advisory Retention Only:** `evaluate_retention_policy()` (`backup_orchestrator.py:929-982`) computes retention classifications (`retain`, `hold_unverified`, `eligible_for_archive_expiry`) against `RetentionPolicy(daily_keep_days=30, ledger_keep_days=365, min_keep_sets=1)` without pruning expired staging artifacts or enforcing cloud lifecycle rules.
- **DB-Internal vs Off-Host Audit Retention Disconnect:** `audit/retention.py:216-326` (`run_audit_retention`) locks `AuditChainState`, reconciles checkpoints, archives 90-day rows to `audit_event_archive`, and prunes expired archive prefixes only when `checkpoint_store` is configured (`checkpoint_not_configured` otherwise). It does not trigger `backup_audit_ledger` or sync new checkpoints off-host.
- **No Automated Restore Drills:** `restore_coordinated_backup()` provides rigorous verification (`alembic check` + `verify_chain`), and `deploy/p072_deploy.py backup-verify` performs manifest/archive integrity checks, but there is no scheduled weekly job restoring the latest off-host coordinated bundle into an ephemeral container database to prove recoverability continuously.

### 4.5 Monitoring, Alerting & Operational Observability
- `backup_coordinated.py report` emits structured JSON (`build_integrity_report`), and `TASK_5D5E` defines escalation targets (P1 backup failure / chain mismatch, P2 restore drill failure / age threshold, P3 non-fatal warning).
- No runtime implementation exists to:
  - Emit metrics (last successful PG backup age, last successful ledger backup age, last WAL ship timestamp, last verified restore-drill timestamp, failure counters).
  - Alert when backup age exceeds `26 hours` (documented threshold) or WAL archiving lags beyond `archive_timeout`.
  - Ship failure/drift notifications to Slack, email, PagerDuty, or Windows Event/syslog monitoring.

### 4.6 Secrets, Encryption Custody & Redis Recovery
- **Key Separation (Strong Design, Incomplete Production Tooling):** `run_coordinated_backup` enforces distinct X25519 keys for PostgreSQL (`--pg-public-key-file`) and Ledger (`--ledger-public-key-file`) backups. `TASK_5D10B` documents and staging-tested an Offline Master Vault containing JWT keys, `mfa_encryption.key` (required for TOTP decryption after DB restore), CSRF/rate-limit secrets, DB/Redis credentials, Ed25519 checkpoint signing key + unlock password, `trusted_keys.json`, X25519 backup private keys, and TLS CA/keys. However, production Offline Master Vault creation and air-gapped custody remain manual operational prerequisites rather than verified automation.
- **Redis Recovery (`deploy/docker-compose.yml:90-91`):** Redis enables AOF persistence (`--appendonly yes --appendfsync everysec`) on the `redis_data` volume. Because Redis holds rate-limit counters rather than durable audit/user state, disaster recovery relies on Compose recreation plus `redis_password` and TLS certs from the Offline Master Vault. Loss of `redis_data` causes only transient rate-limit counter reset (acceptable if vault secret/cert restoration works cleanly).

---

## 5. RPO and RTO Gap Analysis

| Scope | Documented Target (`TASK_5D4` / `TASK_5D5E`) | Current Actual Capability | Gap Summary |
| :--- | :--- | :--- | :--- |
| **PostgreSQL Database RPO** | `<= 24h` (logical daily) / `<= 5m` (WAL/PITR) | **Unbounded in Compose/Prod** (manual `pg_dump` works only locally on `127.0.0.1:55432` or disposable DBs) | No automated scheduling, no container/TLS target support in `backup.py`, no `pg_basebackup`, no `archive_mode=on` WAL shipping, no off-host upload |
| **Audit Checkpoint Ledger RPO** | `0` data loss (off-host WORM) | **Single-host volume durability only** (`audit_ledger` Docker volume or local dir; manual PAX archive) | Not automatically triggered on checkpoint creation; no real WORM remote upload |
| **Offline Secrets & Keys RPO** | `0` loss (Offline Master Vault + backup) | **Documented + Staging-drilled only** (`TASK_5D10B`) | Live production vault custody and key-rotation vault updates not automated |
| **PostgreSQL Recovery RTO** | `<= 30 min` (automated restore + verification) | **Blocked for Compose/Prod** (`target_mode="disposable"` hard-locked in `validate_restore_database_url`) | `restore_postgresql` refuses `project072` / port `5432` and host `postgres`; no PITR automation; no `postgresql-client` in backend image |
| **Full-Stack + Audit Verification RTO** | `<= 60 min` | **Manual staging drill only** | Manual vault extraction, manual Compose rebuild, no PITR replay, no automated smoke test after restore |

---

## 6. Prioritized Remediation Roadmap & Recommended Implementation Sequence

### P0 — Critical Blockers (Required Before Production Cutover)
1. **Make `backup.py` Container- & TLS-Aware (`Task 5D.12B`):**
   - Add `target_mode="container"` (mirroring `migration_safety.py`) with explicit allowed host/port config, TLS support (`sslmode=verify-full`, `sslrootcert` passed safely to `PGSSLMODE`/`PGSSLROOTCERT` inside `_sanitized_subprocess_env()`), and an explicitly authorized empty-target `restore` mode distinct from live overwrite protection.
2. **Resolve Compose Backup Execution Deadlock (`Task 5D.12B`):**
   - Either provide a dedicated hardened `backup` service/image containing Python + `postgresql-client-18` (with `pg_dump`, `pg_restore`, `pg_basebackup`) joined to `internal_net`, or include matched `postgresql-client` in a dedicated backup tooling target, mounting a dedicated backup staging volume and read-only `audit_ledger` / secrets access.
3. **Implement Concrete Off-Host WORM Storage Adapter (`Task 5D.12C`):**
   - Implement a real `OffHostBackupTarget` (e.g., S3-compatible Object Lock Compliance/Governance adapter, or GCS Bucket Lock / Azure Immutable Blob) with dedicated write-once IAM credentials, retry/checksum verification, and CLI integration in `backup_coordinated.py` (`--offhost-*` options). Retain `LocalSimulatedOffHostStore` strictly for offline unit tests.
4. **Provision Offline Master Vault & Production Backup Roles (`Task 5D.12C`):**
   - Execute Offline Master Vault generation for production secrets (`mfa_encryption.key`, JWT keys, checkpoint signing key + `trusted_keys.json`, backup private keys, TLS CA/keys) in separated encrypted custody, and verify `p072_backup_ro` (and PITR role if separate) on target PostgreSQL instances.

### P1 — High Priority (Required for `<= 5m` RPO & Automated Recovery SLA)
5. **Implement Physical Base Backups & Continuous WAL/PITR (`Task 5D.12D`):**
   - Add dedicated replication role (`p072_pitr_repl` with `REPLICATION`, leaving `p072_backup_ro` at `NOREPLICATION` for least-privilege logical dumps) in `deploy/postgres/init-roles.sh`.
   - Configure `archive_mode=on`, `archive_command` (encrypted/hashed WAL segment upload to off-host archive), and `archive_timeout=300` in `deploy/docker-compose.yml`.
   - Add `pg_basebackup` orchestration, manifest verification, and scripted PITR recovery (`recovery_target_time`) tested end-to-end against disposable PostgreSQL 18 containers.
6. **Add Backup Scheduling, Retention Execution & Weekly Automated Restore Drills (`Task 5D.12E`):**
   - Deploy scheduled daily coordinated backups, continuous WAL shipping, retention pruning for staging artifacts (respecting `hold_unverified` and `min_keep_sets`), and automated weekly disposable restore drills (`restore_coordinated_backup` + `alembic check` + `verify_chain`) integrated with `deploy/p072_deploy.py`.

### P2 — Medium Priority (Operational Observability & Hardening)
7. **Implement Backup & DR Monitoring and Alerting (`Task 5D.12F`):**
   - Emit structured metrics/logs for last successful backup age (`> 26h` threshold), WAL archive lag (`> 10m`), off-host upload failures, audit checkpoint reconciliation state, and restore-drill staleness (`> 7d`), hooked into P1/P2/P3 alerting channels.
8. **CI/CD & Documentation Hygiene:**
   - Add automated CI checks (when `.github/` CI is provisioned) for backup/restore regression suites and reconcile historical `TASK_5D3` documentation references if needed.
