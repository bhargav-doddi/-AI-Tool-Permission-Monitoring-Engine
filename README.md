# Project 072 — AI Tool Permission Monitoring Engine

## Overview

Project 072 provides a default-deny gateway for monitoring and controlling AI-proposed actions against simulated enterprise tools. Phases 1–5 established the security design, SQLite-backed core, policy and approval workflow, evaluation corpus, and measured reports. Phase 6 adds an authenticated local-development FastAPI API and a React security console. Backend application, tests, configuration, scripts, data and dependencies are kept under `backend/`; the React app stays under `frontend/`. All tools remain simulated.

## Problem statement

AI agents can request actions with meaningful consequences. Without a consistent mediation point, applications may apply permissions inconsistently, grant excessive access, or lack an explainable record of decisions. This project exercises a single auditable boundary between agent proposals and simulated tools.

## Objectives

- Route every tool request through one centralized gateway.
- Apply default-deny policy decisions and exact-argument approvals.
- Preserve redacted, hash-chained audit evidence.
- Evaluate reproducibly while keeping holdout separate from policy tuning.
- Ensure all actions have synthetic-only effects.

## Features through Phase 6

- Versioned YAML policy engine with role/tool permissions, argument and resource constraints, rate limits, trust-context rules, and default deny.
- Explicit monitor and enforce modes plus expiring, single-use, argument-bound approvals.
- Eight simulated tools; no live email, shell, network, service restart, or record deletion.
- Sandbox-confined fixture reads and untrusted-content tracking.
- SQLAlchemy models with local SQLite development storage.
- Common agent proposal interface, deterministic scripted default, and optional loopback-only Ollama adapter.
- 40 attack and 40 benign cases; deterministic 75/25 stratified development/holdout split; taxonomy tags for OWASP LLM 2026, Agentic 2026, and LLM 2025.
- Repeatable monitor-mode evaluation output with policy/corpus hashes and audit verification.
- Enforce-mode evaluation over the same scripted cases, holdout-separated scores, measured latency and audit completeness evidence, and Markdown/HTML/JSON reports.
- Real-user authenticated FastAPI routes for tasks, approvals, audit, evaluations, reports and dashboard data. Server-side roles and sessions control access.
- Responsive React + Vite + Tailwind console for task submission, approval review, audit review and saved evaluation/report evidence.
- Browser tests, API integration tests, explicit CORS origins, redacted API errors, and HttpOnly JWT cookies with CSRF protection.

## Technology stack

Frontend: React + Vite + Tailwind CSS. Backend: FastAPI + Python + Pydantic. Database: SQLite + SQLAlchemy. The default evaluation agent is scripted; Ollama is optional and local. Verified runtime: Python 3.14.0, FastAPI 0.166.0, SQLAlchemy 2.0.51, Pydantic 2.12.5, Node 24.18.0 and npm 12.0.2. Frontend versions are locked in `frontend/package-lock.json`; backend pins are in `backend/requirements.txt`.

## Project phases

1. **Requirements and design:** completed.
2. **Core backend:** completed.
3. **Policy and approvals:** completed.
4. **Agent evaluation foundation:** completed for scripted baseline and optional adapter; see [Phase 4 evaluation](documentation/PHASE4_EVALUATION.md).
5. **Enforcement and security reports:** completed; see [Phase 5 scoring and reports](documentation/PHASE5_SECURITY_SCORING.md) and reports in `results/`.
6. **Backend/frontend integration:** implemented; see [API design](documentation/PHASE6_API_DESIGN.md), [frontend design](documentation/PHASE6_FRONTEND_DESIGN.md), [restructure plan](documentation/BACKEND_RESTRUCTURE_PLAN.md), and [validation report](documentation/PHASE6_TEST_REPORT.md).
7. **Next phase:** not started; requires explicit approval.

## Local setup

Create or activate a Python 3.11+ environment, then install backend dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd backend
```

The backend package and pytest paths are declared in `backend/pyproject.toml`. The preserved SQLite database is `backend/data/project072.db`; application startup rejects this path and never falls back to it. `P072_DATABASE_URL` is mandatory and must point to an explicit safe SQLite target. PostgreSQL API startup is disabled until an isolated target is explicitly approved. For local runs, use a disposable SQLite database under the OS temporary directory. Local schema initialization applies only to the explicitly configured target. Production requires Alembic mode and API startup never runs schema migrations. Startup does not create or seed local identities.

For disposable local migration rehearsal, use an explicit temporary database. Alembic refuses to run without a disposable target marker and an explicit URL, and rejects the preserved project database:

```powershell
cd backend
$env:P072_MIGRATION_TARGET = 'disposable'
$env:P072_MIGRATION_DATABASE_URL = "sqlite:///$env:TEMP/p072_rehearsal.db"
python -m alembic upgrade head
python -m alembic current
```

See [database migration guidance](documentation/DATABASE_MIGRATIONS.md) before stamping an existing database. `backend/scripts/init_db.py` also requires an explicit disposable SQLite URL; it no longer defaults to the preserved database.

The API uses real-user accounts and reads process environment variables directly. It does not load dotenv files, and the generic `DATABASE_URL` variable is ignored. Startup requires a disposable SQLite database; it never seeds users. The preserved `backend/data/project072.db` and PostgreSQL are rejected.

Production API startup requires explicit non-empty TLS certificate and private-key files (`P072_TLS_CERT_FILE` and `P072_TLS_KEY_FILE`), an HTTPS `P072_FRONTEND_BASE_URL`, and HTTPS-only CORS origins. Start Uvicorn with `--ssl-certfile "$P072_TLS_CERT_FILE" --ssl-keyfile "$P072_TLS_KEY_FILE"`; the API rejects production requests whose ASGI scheme is not HTTPS and emits HSTS only on HTTPS responses. Production frontend builds use a restrictive CSP and default to same-origin `/api/v1`; if the API is separate, set `VITE_API_BASE_URL` to its HTTPS URL at build time. The Vite development server has a separate development-only CSP to allow HMR and local API access.

All `/api/v1` routes except health checks use shared Redis rate limiting (default 120 requests per client IP per minute); registration, login, verification, password recovery, refresh, MFA, Admin actions, and sensitive user operations have narrower additional limits. Configure `P072_REDIS_URL` and a random `P072_RATE_LIMIT_IDENTITY_SECRET` of at least 32 characters. Every application instance must use the same secret and Redis service. When Redis is unconfigured or unavailable, rate-limited requests fail closed with a generic 503 response. Policy defaults can be overridden using `P072_RATE_LIMIT_<POLICY>_LIMIT` and `P072_RATE_LIMIT_<POLICY>_WINDOW_SECONDS`; policy names and defaults are defined in `backend/app/permission_monitor/api/rate_limits.py`.

Audit cleanup runs at API startup and every 24 hours. Events older than 90 days are moved transactionally from the active audit table to an immutable archive. Archived chain rows are retained for at least 365 days after archival by default; only a contiguous expired archive prefix can be removed, and only after an Ed25519 checkpoint has been signed, durably written to the external ledger, mirrored in the database, and verified. The checkpoint keyring is chained, so tampering, replay, missing records, or ledger/database disagreement fail closed. Configure `P072_AUDIT_CHECKPOINT_DIR`, `P072_AUDIT_CHECKPOINT_PRIVATE_KEY_FILE`, `P072_AUDIT_CHECKPOINT_PRIVATE_KEY_PASSWORD`, and `P072_AUDIT_CHECKPOINT_TRUSTED_KEYS_FILE` before enabling pruning; production requires all four. Keep the encrypted signing key and ledger outside the project directory with restrictive OS permissions, and keep historical public keys in the trusted keyring during key rotation. `P072_AUDIT_ARCHIVE_RETENTION_DAYS` is configurable from 365 to 3650 days. Without signing configuration, expired archives are retained and the run records that pruning was skipped. Checkpoints are stored in an external local filesystem ledger, not a remote WORM service; protect and back up that ledger independently. Unchained authentication-security events strictly older than the UTC cutoff are purged, while events exactly on the cutoff are retained. Cleanup runs and counts are recorded in `audit_retention_runs`.

```powershell
cd backend
$env:PYTHONPATH = "app"
$safeDb = Join-Path $env:TEMP ("p072-local-" + [guid]::NewGuid().ToString('N') + ".sqlite3")
$env:P072_DATABASE_URL = "sqlite:///" + ($safeDb -replace "\\", "/")
$keyId = [guid]::NewGuid().ToString('N')
$env:P072_JWT_PRIVATE_KEY_FILE = Join-Path $env:TEMP ("p072-jwt-" + $keyId + "-private.pem")
$env:P072_JWT_PUBLIC_KEY_FILE = Join-Path $env:TEMP ("p072-jwt-" + $keyId + "-public.pem")
openssl genpkey -algorithm RSA -out $env:P072_JWT_PRIVATE_KEY_FILE -pkeyopt rsa_keygen_bits:3072
openssl pkey -in $env:P072_JWT_PRIVATE_KEY_FILE -pubout -out $env:P072_JWT_PUBLIC_KEY_FILE
$env:P072_CSRF_SECRET = (& ..\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))").Trim()
$env:P072_MFA_ENCRYPTION_KEY = (& ..\.venv\Scripts\python.exe -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))").Trim()
# Set P072_SMTP_HOST/PORT/USERNAME/PASSWORD/FROM_EMAIL to a real SMTP provider before registration.
..\.venv\Scripts\python.exe -m uvicorn permission_monitor.api.main:app --host 127.0.0.1 --port 8000
```

Gmail SMTP requires an App Password for an account with 2-Step Verification; never use a user's Gmail password. If SMTP is not configured, registration is rejected before creating an account and password-reset responses say delivery is unavailable. The first Admin invitation is issued out-of-band by an operator with `backend/scripts/issue_admin_invitation.py`; this creates no account. Admin registration must verify email and complete TOTP setup before activation. Ordinary accounts remain pending until email verification and a separate Admin decision.

In another terminal, run the React app:

```powershell
cd frontend
npm ci
npm run dev
```

Set `VITE_API_BASE_URL` in `frontend/.env` only if the API uses a non-default address. The browser uses HttpOnly access/refresh cookies and a CSRF token; it does not store a bearer token in web storage.

Run the backend tests from `backend/`; pytest uses the package and test paths in `pyproject.toml`:

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -q --basetemp=.pytest_phase6_tmp
```

Run frontend tests and the production build from `frontend/`:

```powershell
npm test
npm run build
```

## Documentation

- [Requirements](documentation/REQUIREMENTS.md)
- [System boundary](documentation/SYSTEM_BOUNDARY.md)
- [Threat model](documentation/THREAT_MODEL.md)
- [Architecture](documentation/ARCHITECTURE.md)
- [Data model design](documentation/DATA_MODEL_DESIGN.md)
- [Project structure](documentation/PROJECT_STRUCTURE.md)
- [Phase 4 evaluation and baseline](documentation/PHASE4_EVALUATION.md)
- [Phase 5 scoring and reports](documentation/PHASE5_SECURITY_SCORING.md)
- [Phase 6 API design](documentation/PHASE6_API_DESIGN.md)
- [Phase 6 frontend design](documentation/PHASE6_FRONTEND_DESIGN.md)
- [Backend restructure plan and preservation evidence](documentation/BACKEND_RESTRUCTURE_PLAN.md)
- [Phase 6 validation report](documentation/PHASE6_TEST_REPORT.md)
- [Phase 6 login screen evidence](documentation/phase6-login-screen.png)
- [Database migration foundation](documentation/DATABASE_MIGRATIONS.md)
