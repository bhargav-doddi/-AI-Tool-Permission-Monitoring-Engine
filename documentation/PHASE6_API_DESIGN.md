# Phase 6 API Design

## Boundary

FastAPI is the web boundary to the existing Phase 1–5 services. Every proposed action is converted to the shared strict `ToolRequest`, passed through `ScriptedAgent`, and dispatched only by `ToolGateway`. The HTTP layer has no direct tool-handler access. Policy, approval consumption, simulated execution, audit redaction, scoring, and report generation remain in their existing services.

## Authentication and authorization

Local development uses environment-provided bearer tokens. The server maps each token to a seeded user, fixed role set, and stable server-generated session. The client cannot submit a user ID, role, session ID, policy decision, or approval identity. Tokens must be at least 32 characters and distinct. Production startup is rejected while local-development authentication is configured; no production identity provider is implemented.

| Local token | Server-mapped roles |
|---|---|
| Analyst | analyst, evaluator, auditor |
| Approver | approver, auditor |
| Admin | admin and the operational roles |

Protected routes check roles server-side. The API allows only configured CORS origins and does not enable credential cookies. Request validation errors do not echo submitted values; unhandled errors return generic text and log only the exception class.

## Routes

All routes except health use `Authorization: Bearer …`.

| Method and route | Roles | Purpose |
|---|---|---|
| `GET /api/v1/health` | Public | API and SQLite readiness |
| `GET /api/v1/auth/me` | Any configured identity | Resolve server-mapped identity |
| `GET /api/v1/dashboard/summary` | Operational roles | Counts, audit integrity, Phase 5 report summary |
| `POST /api/v1/tasks` | Analyst, admin | Submit structured action proposal through gateway |
| `GET /api/v1/tasks`, `GET /api/v1/tasks/{id}` | Analyst, admin | Own task history and details |
| `GET /api/v1/approvals` | Approver, admin | List persisted approval records |
| `POST /api/v1/approvals/{id}/decision` | Approver, admin | Approve/reject through `ApprovalService` |
| `GET /api/v1/audit` | Analyst, auditor, approver, admin | Paginated redacted records and chain integrity |
| `POST /api/v1/evaluations/run` | Evaluator, admin | Queue existing scripted harness in monitor/enforce mode |
| `GET /api/v1/evaluations`, `GET /api/v1/evaluations/{id}` | Evaluator, admin | Run history and evidence |
| `GET /api/v1/reports/{id}`, `GET /api/v1/reports/{id}/download` | Evaluator, admin | Saved JSON report and HTML download |

Task request bodies contain a task label, monitor/enforce mode, and one structured proposal. If an enforce-mode decision requires approval, the response includes `approval_id`. An authorized approver decides through the approval route; the original requester must resubmit the exact same tool and arguments with that ID before expiry. The existing approval service enforces principal, session, tool and canonical-argument binding and single-use consumption.

Evaluation background work uses FastAPI in-process background tasks. It reuses the existing corpus, harness, policy, and holdout protections, and writes under `results/api-runs/`; it does not tune policy or modify Phase 5 evidence.

## Local configuration

See `backend/.env.example` for variable names. `ApiSettings` reads process environment variables; it does not load dotenv files. Set the three optional `P072_DEV_*_TOKEN` values in the server process environment. Empty values disable those identities. `P072_CORS_ORIGINS` must be an explicit list; wildcard origins fail configuration validation.

## Error and data handling

Audit results use stored redacted argument/outcome JSON and include the chain verification result. Detail and list queries enforce caller scope where applicable. Reports are read from their safe configured results directory; run IDs are UUID-validated. API-generated evidence is kept separate from saved Phase 5 artifacts.

## Limitations

- Local bearer tokens are demonstration authentication, not production identity management, token rotation, MFA, or revocation infrastructure.
- Server sessions are stable per mapped local identity to support approval continuation. Multiple people sharing a token share that identity.
- Evaluation background tasks are not durable or restart-safe; use a job queue before deployment.
- The task API accepts an explicit structured scripted proposal. It does not invoke Ollama or expose arbitrary agent-generated tool access.
- SQLite and hash chaining support local integrity checks but do not protect against privileged database/file replacement.
