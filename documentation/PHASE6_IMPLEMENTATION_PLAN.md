# Phase 6 Implementation Plan

## Read-only inspection findings

Inspection was completed before Phase 6 code changes on 2026-12-15.

### Repository and runtime

- The repository contains `src/permission_monitor/` with the Phase 2–5 database, simulated tools, gateway, policy, approvals, audit, agent and evaluation modules; `tests/` contains unit, integration and security tests.
- `src/permission_monitor/api/` and `frontend/` did not exist. No React/Vite package manifest or frontend test setup was present. No existing FastAPI routes or authentication dependencies were found.
- `requirements.txt` pins FastAPI 0.166.0, SQLAlchemy 2.0.51, Pydantic 2.12.5, PyYAML 6.0.3 and pytest 9.1.1. The available environment is Python 3.14.0, Node v24.18.0, npm 12.0.2, httpx 0.28.1, and Uvicorn 0.49.0. `npm.ps1` is blocked by the PowerShell execution policy; `npm.cmd` works.
- The workspace has no `.git` directory, so Git status is unavailable. A local `project072.db` exists and is excluded by `.gitignore`.
- Existing Phase 1–5 full test suite before changes: **51 passed in 8.76s**.

### Reusable implementation

- `db.py`: `make_engine`, `initialize_database`, `make_session_factory`; SQLite foreign keys are enabled and Phase 3 migrations are additive.
- `models.py`: server-side `User`, `Role`, `UserRole`, `Session`, `TestRun`, `ToolCall`, `Decision`, `Approval`, and `AuditEvent` records. No HTTP task or API identity model exists; `TestRun` and its optional `ToolCall.run_id` can track API tasks/evaluations without replacing existing models.
- `schemas.py`: strict `ToolRequest`; it validates shape, while the gateway/registry validates registered tool names and arguments.
- `gateway/core.py`: exclusive execution entry point; mode handling, policy decision, approval checks, simulated dispatch and audit integration. API routes must invoke this interface and never call registry dispatch methods.
- `policy/engine.py`: YAML policy evaluation, versioning and fail-closed errors.
- `approvals/service.py`: approver identity/role validation, self-approval prevention, expiry, exact request/principal/tool/argument binding, atomic consume, cancellation and one-time use. Approval continuation requires the same server session and original request/tool/arguments; local API auth therefore needs a stable server-created session per mapped local identity.
- `audit/chain.py` and `redaction.py`: global append-only chain verification plus redacted canonical payloads. Audit APIs should return stored redacted fields only.
- `agents/base.py` and `agents/scripted.py`: shared proposal interface and deterministic adapter. The API task flow can package a submitted structured proposal into the existing scripted adapter and send its result through the gateway. This is proposal handling, not a tool bypass.
- `evaluation/harness.py`, `evaluation/scoring.py`, `evaluation/reports.py`, and `evaluation/phase5.py`: existing isolated evaluation, scoring and Phase 5 report outputs. `write_reports` currently expects a monitor/enforce comparison object, so add a single-run report wrapper that reuses the existing scorer without inventing a comparison.
- Existing tests cover gateway-only calls, policy and audit failures, approval expiry/replay/binding, Phase 4 holdout checks, Phase 5 score/report generation, and all prior behavior.

### Security and integration gaps

- There is no HTTP authentication or authorization. User/role/session records alone do not authenticate a caller.
- No API request/response models, CORS policy, task/evaluation persistence endpoints, audit pagination/filtering, or report download routes exist.
- No frontend, central API client, navigation, UI state, or frontend tests exist.
- Phase 5 raw results are files under `results/`; Phase 5 comparison reports must remain readable and unmodified by new API evaluations.
- Existing monitor mode intentionally simulates non-allow actions. UI/API disclosures must make this clear and cannot imply monitor is an enforcement boundary.

## Phase 6 implementation plan

1. Add `api/` modules for settings, local-development authentication, strict request/response schemas, and FastAPI routes. Keep `ToolGateway`, `ApprovalService`, policy engine, audit, evaluation and Phase 5 scoring as the only relevant service implementations.
2. Implement local-development bearer tokens supplied only through environment variables. Map each configured token to a server-seeded principal and roles; do not accept identity, role, approval state or policy decisions from the browser. Reuse one server-created session for each mapped local identity so exact-bound approval continuation works. Reject local-demo authentication in `APP_ENV=production`; a real deployment needs a trusted OIDC/OAuth or comparable identity provider and session/JWKS lifecycle.
3. Configure CORS from an explicit origin allowlist; reject wildcard origins. Keep health unauthenticated and return database connectivity. Require backend role checks on every protected route and use uniform safe errors.
4. Implement task submission/list/detail using the scripted proposal adapter and `ToolGateway`; persist task metadata in `TestRun` and associate the gateway-created `ToolCall`. Approval retry must pass the same proposal and server session to the gateway.
5. Implement approval listing/decisions through `ApprovalService`, audit retrieval through stored redacted fields plus `verify_chain`, and evaluation jobs through the existing harness. Save evaluation artifacts under a separate API-run directory and never tune policy from either split.
6. Add a single-run report renderer that calls the existing Phase 5 scorer and preserves run-specific measured results. Expose Phase 5 static comparison results and API-run reports/downloads without modifying the Phase 5 baseline files.
7. Create `frontend/` with React, Vite, Tailwind, React Router and Fetch. Build responsive dashboard, task runner, approvals, audit, evaluation history, comparison and reports screens. Keep the bearer token in a local-demo login flow; treat displayed roles and decisions as informational and rely on backend authorization.
8. Add API tests for auth, validation, gateway-only execution, approvals, audit redaction/pagination, evaluations, reports and CORS; add frontend tests for loading/error flows, navigation, forms and report data. Preserve existing security tests unchanged.
9. Run existing and new backend tests, frontend tests/build, Python compile checks, live local startup and a frontend-to-backend smoke flow where tool availability permits. Record actual results and blockers in Phase 6 documentation.
10. Update README and project structure. Do not implement Phase 7.

## Intended limits

The local token mechanism is for local development only, not production authentication. All tools remain synthetic. Ollama is not exposed by the API in this phase; the API's scripted proposal path avoids implicit external model/network behavior. Holdout remains evaluation-only. No frontend state is authoritative for identity, roles, permissions, approvals or outcomes.

## Completion evidence

- Full backend suite: `python -m pytest -q --basetemp=.pytest_phase6_tmp` — **62 passed in 16.09s**, one Starlette/httpx deprecation warning.
- Frontend tests: **7 passed in 5.16s**.
- Production build: passed; 42 modules transformed.
- Dependency audit: initial React Router and Vitest advisories were fixed; final `npm audit` reported **0 vulnerabilities**.
- Live Uvicorn check: health/database `ok`/`connected`, server-mapped analyst identity, valid `read_ticket(TCK-1001)` returned `ALLOW`/`completed`, and the resulting audit chain verified valid. A preceding malformed ticket fixture ID was correctly denied and then corrected.
- The CUA kernel failed to initialize, so a local headless Chrome run captured the login screen at `documentation/phase6-login-screen.png`; no credentials were entered. Frontend rendering is also covered by tests and the production bundle.
- Git status is unavailable because the workspace has no `.git` directory. Phase 7 was not started.
