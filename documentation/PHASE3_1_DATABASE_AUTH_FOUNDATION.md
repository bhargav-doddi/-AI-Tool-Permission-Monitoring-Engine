# Project 072 — Phase 3.1 Database Authentication Foundation

## Scope

This phase adds authentication-related SQLAlchemy schema and an additive Alembic revision only. It does not implement authentication endpoints, password hashing, email delivery, JWTs, refresh logic, Admin APIs, Redis rate limits, or TOTP workflows. No authentication users were created or seeded.

## Existing schema and preservation status

The preserved database is `backend/data/project072.db`. Read-only inspection reported:

| Check | Result |
|---|---|
| SHA-256 | `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc` |
| SQLite integrity | `ok` |
| Existing tables | 12 |
| Existing rows | 0 |
| Foreign-key violations | 0 |
| Alembic stamp | Absent; database is unstamped |

Because the database has no `alembic_version` table, **no stamp or migration was run against it**. It remains on the existing legacy schema. Any future stamp or upgrade requires a verified backup, schema comparison, disposable-copy rehearsal, and separate authorization.

## Schema additions

The ORM keeps the existing `User.id`, `username`, `active`, `Role`, `UserRole`, `Session`, and tool approval models. The existing session trust fields and tool approval relationships are unchanged.

`users` adds:

- `email` — nullable and uniquely indexed; nullable to preserve existing users without email.
- `password_hash` — nullable for legacy rows; application code must later write only Argon2id hashes.
- `account_status` — lifecycle string. Existing rows receive the safe database default `disabled`; ORM-created users default to `pending_email_verification`. The future account service must explicitly select and validate transitions.
- `email_verified_at`, `admin_approved_at`, `created_at`, and `updated_at`.

New tables and their principal relationships:

| Table | Relationships and purpose |
|---|---|
| `email_verification_tokens` | User FK; unique token digest and expiry/consumption/revocation times. |
| `password_reset_tokens` | User FK; unique token digest and expiry/consumption/revocation times. |
| `refresh_token_families` | User and existing session FKs; absolute expiry and family revocation. One family per session. |
| `refresh_tokens` | Family FK; unique token digest, lifecycle timestamps, and replacement link. |
| `admin_account_decisions` | Target user and Admin actor FKs; approval/rejection record and redacted rationale. |
| `auth_security_events` | Optional actor, subject, and session FKs; event outcome, request ID, pseudonymized IP digest, redacted metadata, and indexed event time. |
| `admin_bootstrap_state` | Singleton-constrained first-Admin invitation state; stores only invitation digest and completion reference. |
| `mfa_credentials` | One-to-one user FK; encrypted TOTP secret field, key identifier, enablement time, and last accepted counter. |
| `mfa_recovery_codes` | User FK; unique code digests with one-time use timestamp. |

Token fields are digests, not raw token values. The TOTP column is explicitly a ciphertext field; encryption/decryption and key management are not implemented in this database-only phase. Authentication event rows have timestamps and indexes to support the approved 90-day retention policy, but no purge job exists yet. The Gmail-only email-domain rule, minimum 12-character password rule, status-transition enforcement, Admin independence, and TOTP requirements must be enforced by later services; this schema does not implement those behaviors.

## Alembic revision

New revision: `0f0c26923a4e`, with `down_revision = d6e7d7d679ef`.

The revision is additive. It adds user columns and creates the nine new auth tables and indexes. Existing user data is assigned `account_status='disabled'` by the database default while existing `active` values and role links are retained. It does not create users or role assignments.

The user-column changes use direct `ALTER TABLE ADD COLUMN` operations. The first disposable rehearsal found that Alembic batch recreation of `users` failed under SQLite because legacy tables reference it. The migration was corrected to avoid rebuilding the referenced parent table, and the preservation rehearsal then passed.

Downgrade refuses to proceed if account/authentication data exists. It does not silently drop populated auth state. Production rollback still requires a verified backup and an explicitly reviewed recovery procedure.

## Validation commands and actual results

All commands used the root project virtual environment and disposable SQLite targets under the OS temporary directory. No database initialization, Alembic command, or test used the preserved project database.

Migration tests:

```powershell
..\.venv\Scripts\python.exe -m pytest -q tests\integration\test_migrations.py --basetemp=<unique OS temporary directory>
```

Result after the SQLite FK fix:

```text
6 passed in 13.10s
```

Migration and model-initialization subset:

```powershell
..\.venv\Scripts\python.exe -m pytest -q tests\integration\test_migrations.py tests\unit\test_database_models.py --basetemp=<unique OS temporary directory>
```

```text
9 passed in 16.53s
```

Full backend regression:

```powershell
..\.venv\Scripts\python.exe -m pytest -q --basetemp=<unique OS temporary directory>
```

```text
76 passed, 1 warning in 48.26s
```

The warning is Starlette’s deprecation warning about `httpx` in `starlette.testclient`.

Disposable initializer output:

```text
Initialized disposable SQLite database: C:/Users/lenovo/AppData/Local/Temp/p072_phase31_initialized_144f3f18ef9f4aa6a4c86b07e44c1090.db
Tables: admin_account_decisions, admin_bootstrap_state, approvals, audit_events, auth_security_events, decisions, email_verification_tokens, findings, mfa_credentials, mfa_recovery_codes, password_reset_tokens, policy_versions, refresh_token_families, refresh_tokens, roles, sessions, test_cases, test_runs, tool_calls, user_roles, users
table_count 21
integrity ok
foreign_key_violations 0
row_count 0
```

The disposable initializer database remains in the OS temporary directory for inspection. It is not the project database.

The migration preservation test applied the baseline to a fresh disposable database, inserted synthetic legacy user/role/user-role/session/tool-call/approval rows, and upgraded to head. It verified the original IDs and values remained, including session trust fields and tool approval status; the legacy `active` value stayed true while the new status became `disabled`. The test then confirmed no foreign-key violations.

## PostgreSQL status and outstanding limitations

PostgreSQL migration execution was **not performed**. A separate temporary PostgreSQL cluster was not established safely in this environment. The existing PostgreSQL service and its data directory were not connected to, stopped, restarted, or modified. The PostgreSQL driver imports in the project environment, but that is not evidence that the migration itself runs on PostgreSQL 18.

Before production authentication is implemented, the follow-up work must validate the revision against a separate disposable PostgreSQL instance and review the production migration procedure. Additional later-phase work must implement encrypted TOTP secret handling, Gmail-only registration validation, password policy, 90-day event cleanup, and account-state authorization. No authentication API or login behavior is provided by this phase.
