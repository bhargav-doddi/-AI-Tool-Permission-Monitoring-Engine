# Phase 2 — Real-User Authentication Report

**Project:** AI Tool Permission Monitoring Engine  
**Validation date:** 15 December 2026 (Asia/Calcutta)  
**Scope:** Authentication implementation only. No Phase 3 work was started.

## Summary

Implemented real-user authentication using existing SQLAlchemy lifecycle tables. Registration is Gmail-only, assigns the `analyst` role server-side, and requires a successful verification email followed by an independent administrator decision before login. The operator-issued first-Admin invitation uses the existing bootstrap state and requires email verification plus TOTP enrollment.

Passwords are hashed with Argon2id. Sessions use 15-minute RS256 access JWTs and opaque refresh tokens stored as SHA-256 digests. Refresh rotation uses a conditional database update; reuse revokes the token family and session. Access and refresh tokens are set as HttpOnly cookies, with a signed CSRF token for cookie-authenticated mutations. Logout, password reset, account decisions, and role checks are backend-enforced.

All tests use in-memory or pytest temporary SQLite databases. The preserved database was not used by the application or test suite.

## Files created

- `backend/app/permission_monitor/api/auth_routes.py` — registration, verification, login, refresh, logout, reset, MFA enrollment, identity and Admin account endpoints.
- `backend/app/permission_monitor/api/auth_schemas.py` — strict request schemas; callers cannot submit roles.
- `backend/app/permission_monitor/identity/email.py` — SMTP adapter and verification/reset message delivery.
- `backend/app/permission_monitor/identity/mfa.py` — encrypted TOTP secret helpers and replay-resistant verification.
- `backend/app/permission_monitor/identity/passwords.py` — Argon2id hash, verify, rehash and length policy.
- `backend/app/permission_monitor/identity/service.py` — lifecycle, credential, session, recovery and account decision operations.
- `backend/app/permission_monitor/identity/tokens.py` — RS256 JWT and session-bound CSRF token helpers.
- `backend/scripts/issue_admin_invitation.py` — controlled operator CLI for issuing a one-time first-Admin invitation; creates no account.
- `backend/tests/api/test_auth_workflows.py` — authentication lifecycle and security integration tests.
- `PHASE_2_REAL_USER_AUTHENTICATION_REPORT.md` — this report.

## Files modified

- `README.md` — safe local startup, SMTP, invitation, and test instructions.
- `backend/.env.example` — non-secret auth, SMTP, cookie, CSRF, MFA-key, and JWT placeholders; no real secrets.
- `backend/requirements.txt` — pins `argon2-cffi==25.1.0` and `PyJWT[crypto]==2.15.1`.
- `backend/app/permission_monitor/api/main.py` — auth router, credentialed exact-origin CORS, CSRF middleware, safe exception responses, and signing-key setup.
- `backend/app/permission_monitor/api/routes.py` — removes the former duplicate/static-token identity endpoint; other API routes remain gateway-backed.
- `backend/app/permission_monitor/api/settings.py` — removes static development token configuration and validates auth/database settings.
- `backend/app/permission_monitor/identity/auth.py` — verifies signed JWT plus live database session/account and reads roles from the database.
- `backend/tests/api/conftest.py` — isolated DB fixtures and ephemeral test identities authenticated through login-issued JWTs.
- `backend/tests/api/test_api_core.py` — adjusts API regression checks for cookie/session identity and production settings.
- `backend/tests/api/test_safe_startup.py` — removes obsolete static-token/identity-seeding assumptions.
- `frontend/src/App.jsx` — real-user auth screens, email links, first-Admin TOTP setup, Admin account review, and logout.
- `frontend/src/api/client.js` — credentialed cookie requests, CSRF header, auth endpoints; removes bearer token storage.
- `frontend/src/App.test.jsx` — updated frontend unit coverage for real-user flows and existing console screens.

No model file, Alembic revision, original DB, backup, Phase 4/5 evaluation evidence, or report artifact from those phases was modified. Existing lifecycle tables were reused; no migration was needed for this code change. The app's configured disposable SQLite startup creates schema only on the explicit target.

## Authentication flows and endpoints

- `POST /api/v1/auth/register` — accepts Gmail address and application password; sends verification only when SMTP is configured. No role is accepted from the client.
- `POST /api/v1/auth/verify-email` — consumes a one-time expiring token. Regular users move to pending Admin approval. Bootstrap Admins proceed to MFA enrollment.
- `POST /api/v1/auth/login` — rejects invalid, unverified, pending, rejected, suspended, or disabled accounts. Admin login requires TOTP.
- `POST /api/v1/auth/refresh` — atomically consumes and rotates opaque refresh tokens; reuse revokes the family/session.
- `POST /api/v1/auth/logout` — revokes the session/family and clears cookies.
- `POST /api/v1/auth/forgot-password`, `POST /api/v1/auth/reset-password` — generic recovery response, single-use expiring reset token, password update and session revocation.
- `GET /api/v1/auth/me` — session identity from signed claims plus current database state and roles; returns a CSRF token for cross-origin browser use. `GET /api/v1/auth/csrf` — validates an active refresh session and rehydrates the CSRF cookie/header after a browser reload.
- `POST /api/v1/auth/admin/mfa/setup`, `POST /api/v1/auth/admin/mfa/confirm` — enrollment-token-bound TOTP setup and confirmation.
- `GET /api/v1/admin/users/pending`, `POST /api/v1/admin/users/{user_id}/approve`, `POST /api/v1/admin/users/{user_id}/reject`, `PATCH /api/v1/admin/users/{user_id}/status` — Admin-only, server-side account decisions; self-approval/status changes are rejected.

The operator issues the first-Admin invitation out-of-band using `backend/scripts/issue_admin_invitation.py` and a separately configured safe disposable database. Registration does not create an Admin unless the one-time invitation is valid for the registered Gmail address.

## Security controls implemented

- Argon2id with 64 MiB memory, time cost 3, parallelism 2, 32-byte hash and 16-byte salt; password length 12–256 characters.
- Gmail canonicalization and duplicate-account handling; generic registration success response.
- Verification, reset, refresh and invitation secrets are stored as digests where persisted and are single-use/expiring.
- RS256 JWT includes issuer, audience, subject, session ID, unique token ID and timestamps; algorithm/key ID and claims are validated.
- Access JWT validity is additionally checked against live session state, expiry and current account state.
- Refresh token families have a seven-day absolute maximum; refresh token reuse revokes the family.
- HttpOnly access/refresh cookies; Secure cookies and `SameSite=None` are required by production configuration. Exact-origin CORS with credentials.
- Signed, session-bound double-submit CSRF validation on cookie-authenticated mutating API requests. Login/session responses return only the CSRF value (never the access token); `/auth/csrf` rehydrates it after reload when the frontend and API have different origins. Production requires Secure `SameSite=None` cookies and HTTPS.
- User roles are fetched from the server database; public registration only assigns analyst. Admin approval cannot be self-approved.
- Admin TOTP secret is encrypted at rest with AES-GCM; accepted TOTP counter is consumed atomically to prevent sequential and concurrent code replay.
- Authentication event metadata excludes passwords, raw tokens, cookie values and request bodies.
- SMTP is optional in development but registration fails before account creation if delivery is unconfigured. SMTP send errors do not report false verification success.

## Email provider configuration

Configure `P072_SMTP_HOST`, `P072_SMTP_PORT`, `P072_SMTP_USERNAME`, `P072_SMTP_PASSWORD`, `P072_SMTP_FROM_EMAIL`, and `P072_FRONTEND_BASE_URL` in the process environment or deployment secret store. Gmail SMTP requires an App Password on an account with 2-Step Verification. Never use or request the user’s Gmail password. Port 465 uses TLS from connection start; other ports use STARTTLS with certificate verification. Delivery uses a finite configured timeout.

An initial frontend unit run had one stale mock failure; the test fixture was corrected and the final suite passed. No live SMTP connection or message was sent during this implementation. `RecordingEmailSender` is used in isolated backend tests. Without a configured provider, registration returns service unavailable and does not insert an account; reset requests do not disclose whether the account exists.

## Environment observed

- Python: 3.14.0, project `.venv`.
- FastAPI 0.166.0; SQLAlchemy 2.0.51; Pydantic 2.12.5; pytest 9.1.1.
- argon2-cffi 25.1.0; PyJWT 2.15.1; cryptography 46.0.3.
- Node.js v24.18.0; npm 12.0.2; Vite 6.4.6; Vitest 5.1.2.
- C: free space at final check: 2,528,194,560 bytes (about 2.35 GiB). No disk cleanup was performed.

The isolated suite used Python 3.14.0. A first check with the global interpreter found `argon2-cffi` missing, so dependency installation was performed only after checking available space; the final backend suite was rerun with the project virtual environment. The preserved/project database was not used; all test database access was isolated and disposable.

## Validation — actual output

Full backend suite command, run from `backend/`:

```powershell
$env:P072_DATABASE_URL='sqlite:///:memory:'
..\.venv\Scripts\python.exe -m pytest tests -q --basetemp=.pytest-tmp-phase2-final-authcsrf-20261215
```

Final output:

```text
........................................................................ [ 77%]
.....................                                                    [100%]
93 passed, 2 warnings in 44.29s
```

Warnings:

- Starlette deprecation: `httpx` with `starlette.testclient` is deprecated; the warning recommends `httpx2`.
- Starlette deprecation: the test uses per-request `cookies=...`; the test should set cookies on the client instance.

Frontend unit suite command, from `frontend/`:

```powershell
npm.cmd test -- --reporter=dot
```

Final output:

```text
Test Files  1 passed (1)
Tests       12 passed (12)
Duration    3.87s
```

Frontend production build command, from `frontend/`:

```powershell
npm.cmd run build
```

Final output:

```text
vite v6.4.6 building for production...
✓ 42 modules transformed.
dist/index.html                   0.48 kB │ gzip:  0.31 kB
dist/assets/index-BrgfkDLD.css   15.59 kB │ gzip:  4.52 kB
dist/assets/index-CJVsT3Sq.js   289.36 kB │ gzip: 91.28 kB
✓ built in 3.51s
```

Focused auth command: `..\\.venv\\Scripts\\python.exe -m pytest tests/api/test_auth_workflows.py -q --basetemp=.pytest-tmp-phase2-csrf-focused-final-20261215` — `7 passed, 2 warnings in 9.70s`. Frontend unit tests mock API responses. The backend test suite exercises real FastAPI routes and auth services against disposable SQLite databases. No Playwright/live-browser suite or real SMTP delivery was run in this phase. An initial frontend run had one test-mock failure because the gateway approval decision response was missing; the mock was corrected before the final 12-test pass. The first CSRF-rehydration focused run exposed a stale test-client header after its cookie was refreshed; the fixture was corrected and the final focused run passed. The project-local pytest basetemp directories created for the runs were left in place; no cleanup was performed.

## Database preservation

The original database was not opened by the application or tests. Its file hash was checked read-only after implementation:

```text
SHA-256: 39A91025D2464C0CD4AF3BC4F0B478E7F1692541ABBC46FF66B9D3988C6D02DC
```

This matches the supplied baseline `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc`. The recorded file size is 163,840 bytes. No PostgreSQL service was contacted. No Alembic migration was executed or created.

## Safe local startup

1. Configure a new SQLite database under the OS temporary directory. Do not set it to `backend/data/project072.db`:

```powershell
cd backend
$env:PYTHONPATH = "app"
$safeDb = Join-Path $env:TEMP ("p072-local-" + [guid]::NewGuid().ToString('N') + ".sqlite3")
$env:P072_DATABASE_URL = "sqlite:///" + ($safeDb -replace "\\", "/")
$env:P072_DB_SCHEMA_MODE = "initialize"
```

2. In local development, the application generates ephemeral signing, CSRF and MFA keys if key settings are omitted. Configure SMTP before registration; without SMTP, registration fails closed. For persistent local sessions, supply persistent key files, `P072_CSRF_SECRET` (at least 32 characters), and a valid 32-byte URL-safe base64 `P072_MFA_ENCRYPTION_KEY`.

3. Production requires `APP_ENV=production`, `P072_DB_SCHEMA_MODE=alembic`, HTTPS and exact frontend origins, persistent RS256 key files, `P072_CSRF_SECRET`, `P072_MFA_ENCRYPTION_KEY`, `P072_COOKIE_SAMESITE=none`, and SMTP configuration. Production startup refuses missing settings; production cookie behavior is Secure and requires HTTPS.

4. Start using the project virtual environment from `backend/`:

```powershell
..\.venv\Scripts\python.exe -m uvicorn permission_monitor.api.main:app --host 127.0.0.1 --port 8000
```

5. Start Vite in `frontend/` with `npm.cmd run dev`. The frontend API base defaults to `http://127.0.0.1:8000/api/v1`.

For a first Admin, issue a one-time invitation with the operator script against the explicitly configured safe target. Do not issue an invitation against the preserved database. No account is seeded by startup.

## Remaining limitations and risks

- No live SMTP provider was configured or verified, and no Playwright browser E2E was run against this new authentication flow.
- Redis-backed login/registration rate limiting is not implemented; add it before internet-facing production. Repeated login attempts are currently not throttled.
- The authentication-event schema exists, but automatic 90-day retention/secure archival is not implemented.
- Runtime supports one active JWT key ID/public key. A multi-key overlap/rotation registry and operational rotation procedure remain to be implemented.
- Development may generate ephemeral JWT, CSRF and MFA encryption keys; sessions and MFA ciphertext become unusable after process restart. Supply persistent keys for shared or durable environments.
- No PostgreSQL auth migration was run. The preserved SQLite file was not migrated. Deploying against an existing database requires a reviewed Alembic rollout on a disposable clone first.
- First-Admin invitation issuance is operator CLI only. Invitation delivery is out-of-band and must be handled securely; the frontend then supports verification and TOTP enrollment.
- TOTP setup displays the enrollment secret once in the authenticated verification flow; production must use HTTPS and prevent screenshots/logging of this page.
- Password policy enforces length but does not yet check breached-password lists or add stronger composition guidance.
- The frontend unit suite uses mocked HTTP responses; cross-origin cookie behavior, production TLS, SMTP links in a real mailbox, and the authentication journey in a live browser remain unverified.
- No production-readiness claim is made.

## Generated validation artifacts

The final Vite build wrote these generated files under the ignored `frontend/dist/` directory:

- `frontend/dist/index.html`
- `frontend/dist/assets/index-BrgfkDLD.css`
- `frontend/dist/assets/index-CJVsT3Sq.js`

The following project-local pytest basetemp directories remain from test execution. They contain disposable test-run artifacts and were intentionally left untouched; no cleanup was performed:

- `backend/.pytest-tmp-phase2-20261215b`
- `backend/.pytest-tmp-phase2-authfinal-20261215`
- `backend/.pytest-tmp-phase2-csrf-focused-20261215`
- `backend/.pytest-tmp-phase2-csrf-focused-final-20261215`
- `backend/.pytest-tmp-phase2-final-20261215`
- `backend/.pytest-tmp-phase2-final-authcsrf-20261215`
- `backend/.pytest-tmp-phase2-final-venv-20261215`
- `backend/.pytest-tmp-phase2-venv-20261215`
## Repository status

The workspace does not contain a `.git` directory, so Git status/diff could not be reported from this checkout. No Git repository was initialized.

**Phase 2 implementation and validation are complete. No Phase 3 work was started.**