# Phase 7 Final Project Inspection

**Inspection date:** 2026-12-15  
**Scope:** Read-only review before Phase 7 application changes.

## Current architecture

- `backend/app/permission_monitor/` is the sole Python application package. It contains FastAPI routes and settings, server-mapped local identity, SQLAlchemy storage, the YAML policy engine, centralized Tool Gateway, approval service, audit chain, simulated tools, sandbox, scripted/optional Ollama agent adapters, and evaluation/report code.
- `backend/config/`, `backend/data/`, `backend/scripts/`, and `backend/tests/` contain backend configuration, synthetic corpus and sandbox data, the preserved SQLite database and backup, initialization script, and tests.
- `frontend/` contains the React + Vite + Tailwind application, API client, and Vitest/Testing Library tests. It calls the configured FastAPI API using bearer tokens held in tab-scoped `sessionStorage`.
- `documentation/` and `results/` contain phase documentation and saved Phase 4/5 evidence. Reports are served from the backend results directory.

## Working features found in source

- FastAPI app factory, health route, authenticated identity route, tasks, approvals, audit, evaluations, dashboard, and saved report endpoints.
- Local development bearer-token mapping is server-side. Route dependencies check backend roles; frontend role labels do not authorize actions.
- YAML policy schema rejects unknown fields and duplicate keys; policy/tool/context failures default deny in enforce mode.
- Tool requests are validated by Pydantic schemas and passed through `ToolGateway`; the registry exposes only internal validation/dispatch hooks by convention.
- Enforce mode dispatches allowed simulated calls and only dispatches approval-required calls after approval consumption. Approval service binds request, principal, tool, exact canonical arguments, expiry, and one-time state; service tests include atomic-consumption coverage.
- Audit events are redacted and hash chained; ORM update/delete hooks and chain verification are present.
- Simulated registry implements eight synthetic tools. Email, service restart, and record deletion return simulation outcomes only. File reads reject absolute paths, traversal, and symlinks under the sandbox.
- Retrieval marks server session context as untrusted; policy supports requiring approval for configured outbound/high-risk actions.
- Evaluation harness uses scripted cases, keeps development and holdout datasets distinct, and Phase 5 reports already exist.
- Frontend has sign-in, dashboard, task, approval, audit, evaluation, comparison, and report screens. API data flows through `frontend/src/api/client.js`.

## Existing test coverage

- Backend test areas: unit, integration, security, and API. The previous Phase 6 recorded full backend results of 62 passing tests with one deprecation warning; that is historical evidence, not the Phase 7 regression result.
- The API tests use FastAPI `TestClient` and temporary SQLite databases. Existing cases cover authentication/roles, gateway task workflows, approvals/replay, reports, audit, and evaluations.
- Frontend has one Vitest/Testing Library test file with seven UI tests. These use mocked API responses and are not end-to-end tests against a live FastAPI server.
- No Playwright dependency, browser automation suite, or frontend-to-live-backend E2E suite was found in the project inventory.

## Existing security controls

- Development authentication is refused when `APP_ENV=production` and no production identity provider exists; non-local auth mode fails application configuration. Development tokens have minimum length and must be distinct.
- CORS requires an explicit non-wildcard origin list. API errors avoid echoing request validation inputs; unhandled errors log the exception class rather than request bodies or headers.
- API request schemas reject extra fields; tool arguments have per-tool validation and bounds. Gateway validates server session state and uses default-deny policy behavior.
- Approval decisions require approver/admin server roles, prevent self-approval, and are bound to immutable request details. SQLite atomic state transition tests exist.
- Audit serialization redacts before persistence and API serialization returns stored redacted fields.
- No live mail, shell, external tool network, service control, or destructive database integration was found.

## Gaps and risks identified for Phase 7 validation

- No actual browser-to-live-API end-to-end automation exists. Current frontend tests cannot prove browser network integration or all cross-screen scenarios.
- Local development tokens are static bearer secrets rather than expiring credentials. A local server session is refreshed on authenticated API requests; this is not a production session/identity lifecycle.
- Production identity provider, token issuer/rotation/revocation, TLS termination, deployment secrets management, and operational access controls are not implemented. Startup intentionally rejects non-local authentication mode.
- Request body byte-size limits, API-wide throttling, and deployment-level timeouts are not explicitly configured in the application source.
- Evaluation jobs use FastAPI in-process background tasks, without durable queueing, worker isolation, or persistent progress delivery.
- Audit chaining is unkeyed and stored in the same SQLite database. ORM immutability hooks and hashes do not defend against a privileged direct SQL/file replacement, truncation, or fork.
- SQLite has local-development and single-node concurrency constraints. Hash-chain sequence creation may contend under concurrent writes.
- Filesystem sandbox checks reject traversal and symlinks but are path-based; platform filesystem races and TOCTOU are residual risks.
- Frontend evidence is based on DOM unit tests and a prior Phase 6 API smoke check; responsive browser behavior across engines and full task/approval/evaluation paths need real-browser validation.
- Optional Ollama adapter is not evidence that model-based results were produced; prior Phase 4 status records are the only Ollama-related evidence and must not be rewritten.

## Deployment limitations

The project is a local demonstration/evaluation system. It has no production identity provider, production deployment topology, TLS termination configuration, durable evaluation queue, external audit anchoring, production monitoring, or multi-instance database design. The backend is Python 3.11+ with pinned dependencies; the current workstation uses Python 3.14.0. All tool effects remain synthetic.

## Recommended Phase 7 work

1. Re-run and record full backend/frontend regression checks before and after final changes.
2. Add browser-driven tests that use the running frontend and real FastAPI backend, using isolated temporary SQLite and synthetic tools only. Avoid rewriting Phase 4/5 evidence.
3. Validate authentication rejection, authorization boundaries, approval exact binding/replay, audit redaction/integrity, API request validation, and fail-closed behavior through tests.
4. Measure local response and workflow latency with environment and methodology recorded; do not extrapolate to production capacity.
5. Document any scenario that cannot be automated, production identity requirements, hash-chain limitations, in-process job limits, and manual demonstration steps.
