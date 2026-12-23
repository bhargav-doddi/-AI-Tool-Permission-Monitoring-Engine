# Phase 7: Performance and Reliability Report

**Date:** 2026-12-15  
**Scope:** Controlled local Phase 7 Step 3 validation. No application code or policy was changed.

## Environment and method

- Windows 11 build 26300, AMD64 Family 23 Model 24, 8 logical CPUs, reported physical memory 14,904,889,344 bytes (about 13.9 GiB). The system query did not expose a processor model name.
- Python 3.14.0; FastAPI 0.166.0; Uvicorn 0.49.0; SQLAlchemy 2.0.51; Pydantic 2.12.5; HTTPX 0.28.1; PyYAML 6.0.3. The host also reported Node 24.18.0 and npm 12.0.2; neither was used for these backend measurements.
- Measurements used the existing project virtual environment and a newly created temporary SQLite database and temporary results directory under `%TEMP%`. API endpoint latency samples below were collected through FastAPI `TestClient` in one local process, with no network round trip. This is suitable for local code-path comparison only.
- Health, dashboard, task, and audit each used 30 sequential requests. Evaluation startup used 3 requests. There were no warm-up requests in the recorded timing samples. Task requests invoked the real Tool Gateway and synthetic `query_db` tool; the task sample therefore includes gateway work. The evaluation route runs `BackgroundTasks` before TestClient returns, so its measured latency includes the evaluation run itself and is not enqueue-only latency.
- The initial Uvicorn run in the plan provided separate lifecycle/reliability evidence. It used temporary DB/results paths and synthetic credentials. Phase 5 JSON/HTML inputs were copied to temporary results for compatibility; no application output path targeted repository `results/` or the preserved DB.

## Latency results

Latency is wall-clock elapsed per client call in milliseconds. p95 is nearest-rank. A successful response means an expected successful status code: 200 for GETs, 201 for task creation, and 202 for evaluation startup.

| Operation | Requests | Successful | Failed | Median ms | p95 ms | Maximum ms |
|---|---:|---:|---:|---:|---:|---:|
| `GET /api/v1/health` | 30 | 30 | 0 | 10.110 | 29.519 | 87.643 |
| `GET /api/v1/dashboard/summary` | 30 | 30 | 0 | 60.214 | 117.964 | 162.073 |
| `POST /api/v1/tasks` (simulated `query_db`) | 30 | 30 | 0 | 133.192 | 156.581 | 159.121 |
| Gateway execution, included in task route above | 30 | 30 | 0 | Not independently timed | Not independently timed | Not independently timed |
| `GET /api/v1/audit?limit=100` | 30 | 30 | 0 | 55.805 | 117.888 | 121.680 |
| `POST /api/v1/evaluations/run` | 3 | 3 | 0 | 2767.202 | 2788.088 | 2788.088 |

Evaluation startup timing is completion-inclusive due to TestClient's synchronous handling of FastAPI background tasks. It must not be compared to a production HTTP 202 response where the background job continues after the response.

## Controlled concurrency

The captured Uvicorn run issued eight concurrent safe task submissions to synthetic `query_db` data. The server log records eight HTTP 201 responses. The isolated database contains 41 API task rows overall (30 measured serial calls, 8 concurrent calls, and 3 additional task submissions around approval checks); all 41 are completed. The DB recorded 73 tool calls and 73 policy decisions, including synthetic approval activity. SQLite `PRAGMA integrity_check` returned `ok`; `PRAGMA foreign_key_check` returned no rows. The audit chain verified as `(True, 'ok')` after the run.

For approval consistency, a single synthetic `.test` send-email request was approved and six identical continuation attempts were initiated by the captured run. The approval ended in `consumed`; audit history shows one `approval_consumed_dispatch_started`, one simulated dispatch, and two explicit `APPROVAL_ALREADY_USED` denials. This supports one observed simulated dispatch. The available durable records do not establish a status for each of the six client attempts, so no stronger concurrency guarantee is claimed. No real email was sent.

No SQLite lock exception was found in the captured Uvicorn log excerpt or final database integrity checks. This small sample does not establish behavior under heavier write contention.

## Reliability findings

| Check | Observed result |
|---|---|
| Database unavailable | A second API process configured with a SQLite database under a regular file failed startup with SQLAlchemy `OperationalError: unable to open database file`; Uvicorn reported application startup failure. Health behavior could not be queried because the app did not start. |
| Invalid/revoked session | After revoking the synthetic analyst's server-side session in the temporary DB, `/api/v1/auth/me` returned 401. This is an expected rejection, not a service fault. |
| Graceful restart | The API restarted against the same isolated DB; health returned 200, identity initially returned 200, and audit retrieval returned 200. The subsequently revoked identity correctly returned 401. Persistent task and audit rows remained available. |
| Evaluation interruption and recovery | **Not completed.** The attempted evaluation start returned 403 because the harness used the approver identity, which lacks the evaluator role. The process was not interrupted during an evaluation; restart-resume behavior remains unverified. |
| Audit integrity | `verify_chain` returned `(True, 'ok')`; SQLite integrity returned `ok`; foreign-key check was empty. |
| Unexpected outcomes | In an early TestClient diagnostic, a previously revoked stable synthetic session caused authenticated calls to return 401. Those samples were discarded. The timing table comes from a fresh temporary database and newly generated credentials. |

## Bottlenecks and limitations

- Dashboard and audit endpoints verify the full audit chain; their median latency was about 60 ms and 56 ms respectively in this local dataset. Chain verification cost may grow with audit history.
- Task submission includes identity lookup, database writes, policy evaluation, gateway dispatch, and audit writes; its median was about 133 ms.
- Evaluation is synchronous from TestClient's perspective and took about 2.8 seconds per complete run. The API uses in-process background tasks, which are not durable across process failure. Since the interruption test did not actually interrupt a running job, restart recovery is unknown.
- The initial Uvicorn log capture and final fresh-DB TestClient timing run are different execution modes. The timing results are explicitly labeled; they are not production latency or capacity claims.
- There were only 8 concurrent safe submissions and 6 approval continuation attempts. This is not stress testing and cannot establish throughput, capacity, or worst-case locking behavior.
- Gateway execution was not measured separately from the task endpoint. Tool Gateway behavior was exercised by those task calls.
- The temporary DB and temporary output paths isolated the run from the project DB and `results/`. The harness did not read or connect to the preserved project database, and no Phase 4/5 evidence files were modified by this validation.
- A Starlette deprecation warning appeared when importing the TestClient integration. No application tests were run as part of this performance measurement.

## Recommendations

1. Move evaluation jobs to a durable job mechanism before relying on restart recovery; persist a recoverable execution state and define retry/idempotency behavior.
2. Rerun the interruption check with an evaluator identity and a deliberate controlled stop after a job is confirmed running.
3. Add per-attempt response capture to the approval concurrency harness and assert exactly one dispatched outcome across all concurrent responses.
4. Track audit-chain verification cost at multiple synthetic audit-history sizes before optimizing or changing integrity semantics.

## Validation summary

- 30/30 health requests: 200.
- 30/30 dashboard requests: 200.
- 30/30 task submissions: 201.
- 30/30 audit requests: 200.
- 3/3 evaluation requests: 202 and completed by the TestClient background-task lifecycle.
- 8 concurrent safe task responses: 201 in the captured Uvicorn log.
- Isolated SQLite integrity: `ok`; foreign-key violations: 0; audit-chain verification: valid.
- Evaluation interruption/recovery: not validated.
- No repository test suite was run during this step; no test result is inferred from the performance measurements.
