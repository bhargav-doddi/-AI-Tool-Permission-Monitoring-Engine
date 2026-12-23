# Project 072 — Phase 3 Roadmap

This is the current implementation and validation status. Older audit and phase reports remain historical records; their earlier descriptions do not supersede this roadmap.

## Completed work

| Work item | Status | Evidence |
|---|---|---|
| Phase 1 — safe database startup and preservation | Complete | Existing Phase 1 evidence and protected-database checks |
| Phase 2 — real-user authentication and E2E | Complete | `artifacts/phase2-real-auth-e2e/` |
| Phase 3 Task 3 — PostgreSQL migration validation | Complete | `artifacts/phase3/PHASE_3_POSTGRESQL_VALIDATION_REPORT.md` |
| Phase 3 Task 4 — Redis-backed limits and 90-day audit retention | Implemented and focused/full-suite validated | `artifacts/phase3/PHASE_3_TASK_4_RUNTIME_SECURITY_REPORT.md` |
| Signed audit checkpoints and controlled archive deletion | Implemented and focused SQLite/migration validated | [`artifacts/phase3/PHASE_3_SIGNED_AUDIT_CHECKPOINTS_REPORT.md`](../artifacts/phase3/PHASE_3_SIGNED_AUDIT_CHECKPOINTS_REPORT.md); [`audit checkpoint design`](AUDIT_CHECKPOINTS_AND_RETENTION.md) |
| PostgreSQL audit concurrency and signed-checkpoint integration | Validated against a dedicated temporary PostgreSQL 18 cluster | [Focused integration report](../artifacts/phase3/PHASE_3_POSTGRES_AUDIT_CHECKPOINT_INTEGRATION_REPORT.md); 3 tests passed, including concurrent append/checkpoint, rollback recovery, UTC retention boundaries, and checkpointed pruning |

## Task 5 — Runtime security and reliability

| Requirement | Status | Validation boundary |
|---|---|---|
| Ollama endpoint and redirect confinement | Implemented and tested | Only configured loopback destinations; redirect responses are rejected and never followed |
| Security headers, CSP, and production transport controls | Implemented and locally validated | API header/config tests and frontend production build passed; temporary self-signed TLS listener verified on loopback. This is not production deployment validation; see [`live TLS validation report`](../artifacts/phase3/PHASE_3_LIVE_TLS_VALIDATION_REPORT.md). |
| Durable, bounded evaluation workers | Implemented and tested | Durable jobs, idempotency, admission limits, concurrency, timeout/retry, lease recovery, and output reconciliation |
| Transaction-safe audit sequencing | Implemented and tested | SQLite coverage plus live PostgreSQL concurrent appends/checkpoint serialization, rollback recovery, hash-chain verification, and checkpointed retention |
| Task 5 PostgreSQL migration | Validated | Fresh isolated temporary PostgreSQL cluster; 9 migration tests passed and the cluster was removed |
| Genuine Redis integration | **NOT RUN — blocked** | No local Redis server/service or configured test endpoint was available. Docker image inspection timed out; no image was pulled and no container was started. See [`Redis integration status report`](../artifacts/phase3/PHASE_3_REDIS_INTEGRATION_STATUS_REPORT.md). |

Detailed files, commands, results, safety checks, and limitations are in [`artifacts/phase3/PHASE_3_TASK_5_SECURITY_RELIABILITY_REPORT.md`](../artifacts/phase3/PHASE_3_TASK_5_SECURITY_RELIABILITY_REPORT.md).

## Remaining Phase 3 work

1. Genuine Redis integration remains unverified. Run it only when a dedicated isolated Redis instance is explicitly available; do not use an unknown or production endpoint.
2. Validate TLS and frontend/API CSP behavior through the intended production deployment or reverse proxy before production use; the local self-signed listener test is not a substitute.
3. Reassess the roadmap after these validations. Phase 3 is **not complete**.

**Next actionable task:** Run genuine Redis integration against a dedicated isolated Redis instance when one is explicitly available. The integration remains unverified; do not use an unknown or production endpoint.

The archive checkpoint follow-on is complete for the documented local-filesystem ledger implementation. It does not replace the remaining Redis integration or live TLS deployment validations, and it does not provide remote WORM storage or hardware-backed signing.
