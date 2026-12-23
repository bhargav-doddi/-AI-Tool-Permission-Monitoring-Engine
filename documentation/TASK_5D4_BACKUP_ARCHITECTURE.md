# Task 5D.4 — Backup Architecture and Secure Provisioning Plan

**System:** Permission Monitor (`AI Tool Permission Monitoring Engine`)  
**Status:** Architecture & Provisioning Specification (Design Only — Not Yet Provisioned)  
**Scope:** PostgreSQL database, WAL/PITR, external audit checkpoint ledger & trusted keyring, permanent application secrets, Redis rate-limit backend, and preserved legacy SQLite database.

---

## 1. Verified Existing Capabilities vs. Proposed Capabilities

This design builds strictly on capabilities verified in Phases 3–5 and Task 5D.1–5D.3:

| Component | Verified Existing Capabilities | Proposed Capabilities (Task 5D.5+) |
|---|---|---|
| **PostgreSQL (`project072_postgres`)** | `postgres:18` bound to `127.0.0.1:55432`, persistent volume `project072_pgdata`, `wal_level = replica` (default), `fsync = on`, `full_page_writes = on`, `synchronous_commit = on`, `archive_mode = off`, read-only secret mount `/run/secrets/postgres_password`, `pool_pre_ping=True`, `pool_recycle=1800`, `connect_timeout=10`, exception rollback in `get_db()`. | Least-privilege `p072_backup_ro` role; scheduled encrypted `pg_dump -Fc`; `pg_basebackup` + `archive_mode = on` WAL archiving (`archive_timeout = 300`); off-host encrypted replication; disposable `p072_migration_tmp_*` restore verification drills. |
| **External Audit Checkpoint Ledger** | Ed25519 signing/verification, SHA-256 trusted keyring, monotonic `checkpoint-NNNNNNNNNNNNNNNNNNNN.json` chaining, `msvcrt`/`fcntl` file locking, atomic `"xb"` writes + `os.fsync`, `AuditChainState` row locking (`FOR UPDATE`), `reconcile_external_suffix()`, `verify_writable()`, and startup integrity validation (`checkpoints.py`, `retention.py`, `settings.py`). | Host-external production ledger directory outside repo and `project072_pgdata`; immediate post-checkpoint replication to independent off-host WORM/Object-Lock storage with append-only credentials. |
| **Permanent Secrets & Keys** | Restrictive Windows ACLs on `C:\ProgramData\Project072\secrets` (JWT RSA pair, AES-GCM `mfa_encryption.key`, `csrf_secret.txt`, `rate_limit_identity_secret.txt`, DB/Redis passwords); `bootstrap_first_admin` secret files. | Provisioned TLS certs & Ed25519 checkpoint keypair; independent offline/vaulted envelope-encrypted secrets backup bundle kept physically separate from DB dumps and `project072_pgdata`. |
| **Redis (`project072_redis`)** | `redis:7.4-alpine` bound to `127.0.0.1:16379`, read-only `redis.conf` with `requirepass`, `project072_redis_data` volume containing `appendonlydir/` and `dump.rdb`, atomic Lua rate limits (`60s–3600s` TTL), `/api/v1/health/ready`, fail-closed HTTP `503`. | Documented container/secret recreation runbook; `redis.conf` and `redis_password.txt` included in encrypted secrets backup. No heavy PITR required for ephemeral TTL counters. |
| **Original SQLite (`backend/data/project072.db`)** | Frozen at SHA-256 `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc` alongside pre-restructure backup (`3d9c7d34...`); protected from startup, Alembic, and `init_db.py` by `ApiSettings` & `migration_safety.py`. | Periodic read-only hash check in integrity verification runs; kept immutable and excluded from write paths. |

---

## 2. Backup Storage & Custody Architecture

### 2.1 Storage Option Comparison

| Option | Confidentiality | Ransomware / Host Compromise Resistance | Availability & Operational Fit (Windows/Docker) | Verdict |
|---|---|---|---|---|
| **Unencrypted Local Volume / Folder** | Low (relies on host ACLs only) | None (same host as `project072_pgdata`) | Simple but unsafe | **Reject** |
| **Encrypted Local Staging Only** | High (envelope encryption with offline decryption key) | Low (local deletion/ransomware can still erase staging) | Useful as transient buffer before off-host upload | **Stage 1 Buffer Only** |
| **Cloud Object Storage (SSE + Customer Key)** | High (TLS in transit + client-side + server-side encryption) | Medium (mutable unless versioning + lock enabled) | High durability; requires internet/cloud credentials | **Good for DB Backups with Versioning** |
| **Immutable / WORM Storage (S3 Object Lock Compliance or Append-Only Vault)** | High | **High** (compromised host credentials with `PutObject`-only cannot delete or overwrite committed checkpoints/WAL/backups) | Ideal for audit checkpoint ledger and retention compliance | **Required for Audit Ledger & Off-Host DR Tier** |

### 2.2 Recommended Architecture (Windows / Docker Hybrid Two-Stage Model)

1. **Stage 1 — Local Encrypted Staging (Transient Only):**
   - Path outside repository and outside Docker volumes (e.g., `C:\ProgramData\Project072\backup_staging\` with `Administrators` + `SYSTEM` + dedicated backup service account ACLs only).
   - Never shares a filesystem directory with `C:\ProgramData\Project072\secrets` or `project072_pgdata`.
   - Every PostgreSQL dump, basebackup, and WAL archive batch is client-side encrypted using an **asymmetric public wrapping key** (AES-256-GCM data encryption key wrapped by an off-host RSA-3072/X25519 public key) **before** leaving staging. The host holds **only the public encryption key**; the **private decryption key stays offline** (or in an isolated KMS requiring MFA/operator quorum), so reading staging files on a compromised host cannot decrypt backups.
2. **Stage 2 — Separate Off-Host Destinations:**
   - **Destination A (Encrypted Database & Secrets Vault):** Off-host encrypted object bucket or physically detached encrypted volume storing `pg_dump -Fc`, `pg_basebackup`, WAL segments, and (in a **distinct encrypted prefix/key**) secrets backups. Upload identity holds **write/list-prefix only** (no `delete` or `retention-bypass` permission).
   - **Destination B (Independent WORM Audit-Checkpoint Replica):** Separate off-host Object-Lock (`COMPLIANCE`/`GOVERNANCE`) bucket or append-only remote host storing `checkpoint-NNNNNNNNNNNNNNNNNNNN.json`, `trusted_keys.json`, and signed SHA-256 manifests. Uses a separate append-only credential that cannot overwrite or delete existing checkpoint objects.

### 2.3 Architecture Diagram

```mermaid
flowchart LR
    subgraph Host["Windows Host & Docker Desktop Runtime"]
        PG["project072_postgres (postgres:18)<br/>127.0.0.1:55432<br/>Vol: project072_pgdata"]
        RD["project072_redis (redis:7.4-alpine)<br/>127.0.0.1:16379<br/>Vol: project072_redis_data (AOF+RDB)"]
        SEC["C:\\ProgramData\\Project072\\secrets<br/>JWT, MFA Key, Passwords"]
        CP["External Audit Checkpoint Ledger<br/>checkpoint-*.json + trusted_keys.json"]
        STG["Encrypted Local Staging<br/>Encrypts with Public Backup Key Only"]
        SQL["Frozen Legacy SQLite<br/>backend/data/project072.db"]
    end

    subgraph OffHost["Off-Host & Custody-Separated Targets"]
        OBJ["Off-Host Encrypted DB Store<br/>pg_dump -Fc + Basebackups + WAL<br/>(Put-Only Credential)"]
        WORM["Independent WORM Ledger Store<br/>Object-Lock Checkpoints + Keyring<br/>(Separate Put-Only Credential)"]
        VAULT["Offline / HSM Secret Vault<br/>Encrypted MFA/JWT/Signing Keys<br/>+ Backup Private Decryption Key"]
    end

    subgraph Drill["Isolated Verification Target"]
        TMP["Disposable PG Cluster<br/>127.0.0.1:non-55432<br/>DB: p072_migration_tmp_*<br/>alembic check + verify_chain()"]
    end

    PG -- "p072_backup_ro (Logical + Basebackup + WAL)" --> STG
    STG -- "AES-256-GCM + Public KEK" --> OBJ
    CP -- "Immediate SHA-256 + Sync" --> WORM
    SEC -- "Separate Encrypted Bundle" --> VAULT
    OBJ -. "Restore Drill (Offline Decryption Key)" .-> TMP
    WORM -. "Copy Ledger + Keyring" .-> TMP
```

### 2.4 Least-Privilege Backup and Restore Identities

| Identity | Scope | Privileges Granted | Privileges Explicitly Denied |
|---|---|---|---|
| `project072_app` (existing) | Live API runtime | DML on `project072` tables only | DDL, superuser, `pg_read_server_files`, role creation |
| `project072_bootstrap` (existing) | Alembic schema migrations | Schema owner DDL during controlled migrations | Runtime API usage; routine backup jobs |
| `p072_backup_ro` (proposed) | Automated backup jobs | `CONNECT` on `project072`, `pg_read_all_data`, `pg_checkpoint` / `EXECUTE` on `pg_backup_start`/`pg_backup_stop` (or `REPLICATION` for `pg_basebackup`) | `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, DDL, `SUPERUSER`, `BYPASSRLS` modification |
| `p072_restore_op` (proposed) | Operator restore & DR drills | Full owner privileges **strictly** on newly provisioned empty target or `p072_migration_tmp_*` validated by `validate_migration_target()` | Never authorized against live `project072` without maintenance freeze + explicit operator approval; never touches `backend/data/project072.db` |
| Off-host DB Uploader | Stage 2 DB & WAL sync | `PutObject` / write new keys only | `DeleteObject`, bucket policy edits, Object-Lock bypass |
| Off-host Ledger Uploader | Stage 2 Checkpoint sync | `PutObject` to WORM ledger prefix only | `PutObject` overwrite, `DeleteObject`, lock retention reduction |

---

## 3. Component Backup Strategies

### 3.1 PostgreSQL Logical Backups (`pg_dump -Fc`)
- **Tooling:** PostgreSQL 18 `pg_dump` using `--format=custom` (`-Fc`), `--blobs`, `--verbose`, connecting via `127.0.0.1:55432` as `p072_backup_ro` (credentials passed via `PGPASSFILE` / environment, never CLI arguments).
- **Coverage:** All 21 application tables plus `alembic_version`, sequences, indexes, and constraints.
- **Manifest & Encryption:** Generate `.sha256` manifest over the `.dump` file, capture `alembic current` revision + table row counts, encrypt with AES-256-GCM wrapped under the off-host public key, upload to Stage 2, verify remote checksum/ETag, and remove plain staging copy.

### 3.2 PostgreSQL Physical Base Backups & WAL Archiving (PITR)
- **Container Configuration Change (for Task 5D.5, requires controlled reload/restart):**
  - Mount a persistent WAL archive staging path or `pgBackRest` repository into `project072_postgres`.
  - Set `wal_level = replica` (already default), `archive_mode = on`, `archive_timeout = 300` (5-minute worst-case WAL flush RPO), and an atomic `archive_command` pushing verified/encrypted WAL segments (`%p`).
  - Run periodic physical base backups (`pg_basebackup -Ft -z` or `pgBackRest`), retaining the matching WAL continuity chain for the full PITR window.

### 3.3 External Audit Checkpoint Ledger & Trusted Keyring
- **Frequency:** Immediate sync after every `run_audit_retention` run that creates a `checkpoint-*.json` file, plus periodic reconciliation checks (`hourly`/`daily`).
- **Artifacts Replicated:** All `checkpoint-*.json` files, `trusted_keys.json`, and a SHA-256 manifest verified against `AuditCheckpoint` counts.
- **Critical Rule:** **Never purge historical public keys** from `trusted_keys.json`; older checkpoints remain valid only while their historical `key_id` entries stay trusted (`checkpoints.py:210`).

### 3.4 Permanent Application Secrets & Cryptographic Keys
- **Included Artifacts:** `mfa_encryption.key` (**non-rotatable** once Admin TOTP secrets are encrypted without re-encryption migration), `jwt_private.pem`, `jwt_public.pem`, `audit_checkpoint_private_key.pem`, checkpoint unlock passphrase, `csrf_secret.txt`, `rate_limit_identity_secret.txt`, `project072_app.txt`, `postgres_bootstrap.txt`, `redis_password.txt`, `redis.conf`, and production TLS private key/cert.
- **Storage Rule:** Encrypted separately using the offline master vault / passphrase and stored **independently** of PostgreSQL dumps (`pg_dump` alone must never allow recovery of `mfa_encryption.key` or JWT/checkpoint private keys).

### 3.5 Redis Recovery Strategy
- Redis (`project072_redis`) holds **only** ephemeral `60s–3600s` rate-limit keys.
- Active durability is handled by `appendonlydir/` + `dump.rdb` on `project072_redis_data`.
- On volume loss, provisioning a clean `redis:7.4-alpine` container bound to `127.0.0.1:16379` with restored `redis.conf` / `redis_password.txt` restores full API readiness immediately; no point-in-time Redis snapshot recovery is needed.

### 3.6 Original SQLite Preservation (`backend/data/project072.db`)
- Remains frozen (`39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc`) alongside `project072.pre-restructure.backup.db` (`3d9c7d34bfe8a072a8cb8c0bbafe7b2f6faa73fac3405a0c82098e7991190fa8`).
- Excluded from production write/restore targets by code guards and periodically checked read-only via SHA-256 comparison.

---

## 4. Recovery Design & Verification

### 4.1 Backup and Restore Workflows

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator / DR Runbook
    participant Vault as Offline Secret Vault + WORM Ledger
    participant Obj as Off-Host Encrypted DB Store
    participant TmpPG as Disposable Target (p072_migration_tmp_*)
    participant Ver as Alembic + Audit Verifier

    Op->>Obj: Fetch basebackup + WAL (or pg_dump -Fc) + SHA-256 manifest
    Op->>Op: Verify SHA-256 & decrypt with Offline Private Key
    Op->>Vault: Fetch external checkpoint ledger + trusted_keys.json (+ secrets if full host loss)
    Op->>TmpPG: Restore into isolated target (validate_migration_target enforced)
    Op->>Ver: Run `alembic current` & `alembic check`
    Op->>Ver: Run `AuditCheckpointStore.from_files` + `validate_external_ledger()` + `verify_chain(db, store)`
    alt Ledger has unmirrored suffix matching DB events
        Ver->>TmpPG: `reconcile_external_suffix(db)` reconciles mirror safely
    else Ledger behind DB or tampered
        Ver-->>Op: FAIL CLOSED (`AuditCheckpointError` / halt promotion)
    end
    Op->>TmpPG: Run authenticated API `/api/v1/health/ready` + Admin MFA smoke check
```

### 4.2 Scenario A — Database-Only Recovery
- **When Applicable:** `project072_pgdata` corruption or logical data loss while the host/WORM external checkpoint ledger and `C:\ProgramData\Project072\secrets` remain intact.
- **Procedure:**
  1. Stop API instances cleanly so no evaluation workers or retention jobs write partial state.
  2. Decrypt latest clean basebackup + WAL up to target timestamp (`recovery_target_time`, PITR) or latest verified `pg_dump -Fc` into a clean target cluster/database.
  3. Point `AuditCheckpointStore` at the verified checkpoint ledger. If the ledger has checkpoints newer than the restored DB snapshot whose boundary events still exist in `audit_events` / `audit_event_archive`, `reconcile_external_suffix()` heals the mirror; if the restored DB is ahead of the ledger or boundary events were purged, `verify_chain()` fails closed and **must not** be overridden.
  4. Verify `alembic check`, `verify_chain(db, store) == (True, "ok")`, and Admin MFA decryption using preserved `mfa_encryption.key`.

### 4.3 Scenario B — Coordinated PostgreSQL + Audit-Ledger Recovery (Full Host Loss)
- **When Applicable:** Complete host disk failure requiring reconstruction of PostgreSQL, external audit ledger, secrets, and Redis.
- **Procedure:**
  1. Restore permanent secrets bundle (`mfa_encryption.key`, JWT keys, Ed25519 checkpoint signing key + keyring, DB/Redis passwords) onto hardened host secrets directory with restrictive ACLs.
  2. Restore WORM checkpoint ledger (`checkpoint-*.json` + `trusted_keys.json`) to `P072_AUDIT_CHECKPOINT_DIR` and verify all signatures offline (`validate_external_ledger()`).
  3. Restore PostgreSQL basebackup + WAL (or latest logical dump) into `project072_postgres`. Ensure restored DB `audit_checkpoints` is never ahead of restored external ledger.
  4. Provision `project072_redis` (`redis:7.4-alpine` + restored `redis.conf`), verify `/api/v1/health/ready` (`200`), run `alembic check`, run `verify_chain(db, store)`, and validate Admin TOTP MFA login.

### 4.4 Safe Disposable Restore Testing Protocol
- All automated/scheduled restore tests MUST run against a dedicated disposable PostgreSQL 18 cluster or `p072_migration_tmp_*` database on loopback with `port != 5432` and `port != 55432`, validated by `validate_migration_target(url, "disposable")`.
- Never test `pg_restore` or PITR against live `project072` (`55432`) or `backend/data/project072.db`.

---

## 5. Operational Policies

| Policy Area | Recommended Target / Standard |
|---|---|
| **RPO (PostgreSQL w/ PITR)** | **<= 5 minutes** (`archive_timeout = 300`); **<= 24 hours** during interim Stage-1 `pg_dump` phase prior to WAL archiving activation |
| **RTO (PostgreSQL + API)** | **<= 60 minutes** for full coordinated host restore; **<= 30 minutes** for DB-only restore |
| **RPO / RTO (Audit Checkpoint Ledger)** | **RPO = 0** for committed checkpoints (replicated immediately post-creation + verified); **RTO <= 15 minutes** |
| **RPO / RTO (Redis Rate Limiter)** | **RPO <= 1s** (AOF) / **Ephemeral tolerance**; **RTO <= 5 minutes** (container recreate) |
| **Daily / Weekly / Monthly Retention** | **Daily:** Encrypted `pg_dump -Fc` + continuous WAL retained **30 days**; **Weekly:** Full basebackup/snapshot retained **12 weeks**; **Monthly:** Verified archive snapshot retained **12 months**; **Audit Checkpoints + Keyring:** Retained **indefinitely** (>= `P072_AUDIT_ARCHIVE_RETENTION_DAYS`, 365–3650 days) |
| **Integrity Checks** | SHA-256 checksum on every dump/WAL/checkpoint bundle at creation, after upload, and before decryption; `verify_writable()` and `validate_external_ledger()` at API startup |
| **Monitoring & Alerting** | Alert immediately on: backup job non-zero exit; backup age > 26h; WAL archive lag > 15m; off-host ledger sync failure; `AuditCheckpointError` / `AuditRetentionIntegrityError`; `RateLimitUnavailable`; `project072.db` hash drift |
| **Restore Drill Frequency** | **Weekly:** Automated disposable `pg_restore` + `alembic check` + `verify_chain()` smoke drill on `p072_migration_tmp_*`; **Quarterly:** Manual full coordinated DB + WORM Ledger + Secrets + Redis DR drill |
| **Off-Host Replication** | Mandatory before production sign-off; DB backups and WORM audit-checkpoint ledger replicated to separate storage accounts/fault domains with distinct append-only credentials |

---

## 6. Security Threat Analysis

| Threat | Impact | Mitigation in Architecture |
|---|---|---|
| **Host Ransomware / OS Compromise** | Host attacker deletes `project072_pgdata`, staging backups, and local checkpoint ledger | Off-host Stage-2 replication with `PutObject`-only + Object-Lock WORM prevents attacker credentials from deleting/overwriting historical backups or committed checkpoints. |
| **Privileged DB Admin Rewrites Audit History** | Attacker alters DB rows and recomputes `audit_events` hashes | Independent WORM checkpoint ledger holds Ed25519-signed sequence/head anchors; any DB divergence fails closed (`AuditCheckpointError`). |
| **Theft of Backup Media / Object Bucket** | Exfiltration of user records, email addresses, approval logs | Client-side AEAD encryption before upload with offline private decryption key renders stolen dumps unreadable without the separate offline KEK. |
| **Backup Decryption Key Co-Located with Dumps** | Single breach decrypts all historical snapshots | Private decryption key stays offline/outside the Windows host; host holds only the public wrapping key. |
| **Loss of `mfa_encryption.key` or Historical Ed25519 Public Key** | Admins locked out of TOTP MFA; historical checkpoints fail verification | Permanent keys backed up in separate encrypted secrets vault; key rotation appends new keys to `trusted_keys.json` without removing historical public keys. |
| **Accidental Restore Over Live `project072` or Preserved SQLite** | Overwrites live production data or legacy SQLite artifact | Restore scripts enforce `validate_migration_target(..., "disposable")` for drills (`port != 55432`, `p072_migration_tmp_*`) and explicit maintenance-lock confirmation for live recovery; `project072.db` rejected unconditionally. |

---

## 7. Implementation Sequence for Task 5D.5 (Await Approval)

1. **Provision Backup Identities & Storage Paths:** Create least-privilege PostgreSQL role (`p072_backup_ro`), dedicated encrypted staging directory outside the repository, and backup public/private keypair (keeping private decryption key offline/test-isolated).
2. **Implement Non-Destructive Backup & Verification Tooling:** Add `pg_dump -Fc` + SHA-256 + AEAD encryption script and independent checkpoint-ledger + keyring packaging/verification script (supporting isolated disposable test mode).
3. **Verify End-to-End Restore Drill on Disposable Target:** Back up a populated disposable PostgreSQL + checkpoint ledger state, restore into a fresh `p072_migration_tmp_*` database, and verify `alembic check`, `verify_chain(db, store)`, record integrity, and encrypted secrets recovery without touching live `project072`.
4. **Enable & Validate PITR WAL Archiving (Controlled Plan):** Document/stage `archive_mode = on` configuration and test WAL segment archival + timestamp recovery against a disposable PostgreSQL 18 cluster.
5. **Finalize Operational Runbook & Alert Hooks:** Record concrete restore commands, RPO/RTO verification logs, and monitoring checks for pre-production sign-off.

---

## 8. Acceptance Criteria

Task 5D.5 / Backup Readiness reaches production sign-off only when all criteria pass with recorded evidence:
1. Encrypted `pg_dump -Fc` + SHA-256 manifest generated using least-privilege `p072_backup_ro` without storing credentials in CLI arguments or plaintext logs.
2. Backup archive cannot be decrypted on the host using only host runtime secrets (`mfa_encryption.key` / `jwt_private.pem`), proving custody separation of the backup decryption key.
3. WAL archiving (`archive_mode = on`) verified on PostgreSQL 18 with successful PITR timestamp restore onto a disposable target.
4. External audit-checkpoint ledger + `trusted_keys.json` backed up independently and proven recoverable via coordinated DB + Ledger restore passing `alembic check` and `verify_chain(db, store) == (True, "ok")`.
5. Secrets backup bundle verified to restore `mfa_encryption.key` and decrypt an enrolled Admin TOTP secret on a disposable restored instance.
6. Automated restore drill script passes against `p072_migration_tmp_*` while live `project072`, `project072_redis`, and `backend/data/project072.db` (`39a91025...`) remain 100% untouched.
