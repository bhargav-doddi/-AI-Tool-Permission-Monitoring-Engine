# Project 072 — Phase 7 Final Security Review

**Review date:** 2026-12-15  
**Scope:** Read-only review of completed Phase 1–6 components, security regression checks, test/build validation, and preservation checks. One audit-redaction defect and one test-discovery configuration defect were fixed as described below. No policy or evaluation evidence was tuned or rewritten.

## Executive summary

The application remains a local-development security demonstrator. Backend authentication, server-side role checks, policy default-deny, exact-bound single-use approvals, sandbox checks, simulated-only side effects, and audit-chain verification are implemented and covered by automated tests. Production authentication fails closed; no production identity provider exists.

The review found that audit redaction did not cover free-text `body`, `description`, and retrieved `content` values. Those fields could contain credentials or personal data and were previously persisted unredacted. The audit serializer now redacts these fields, with a regression test. The original Phase 4/5 evidence and project database hashes remain unchanged.

Two important architecture limitations remain: Python's underscore-prefixed tool dispatcher is a convention within the same process rather than an isolation boundary, and a database writer able to rewrite the entire audit database can recompute an unkeyed hash chain. These need stronger deployment controls before untrusted agents or privileged operators are in scope.

## Security verification

| Check | Status | Evidence and notes |
|---|---|---|
| Default-deny authorization | **PASS** | Gateway defaults to `DefaultDenyPolicy`; missing/invalid YAML, unknown roles/tools, and missing permissions deny. Policy failures fail closed in enforce mode. Backend policy and gateway tests passed. |
| Invalid identity rejection | **PASS** | Unknown bearer returns 401 without echoing the token. API and Playwright negative-auth scenarios passed. |
| Privilege escalation prevention | **PASS** | Roles are loaded from server-side identity records; task input rejects extra `roles`/`user_id` fields; analyst-only credentials receive 403 on approval operations. |
| Gateway-only tool execution | **PARTIAL** | Agent adapters produce structured proposals and API tasks call `ToolGateway`; all eight simulated tools are exercised through the gateway in integration tests. The registry's `_dispatch` is a Python private method, not a process-level security barrier. A compromised or untrusted module running inside the backend process could still import/call it directly. |
| Approval self-approval prevention | **PASS** | Approval service compares requester principal to approver principal; same-principal approval is denied, including an admin who requested the action. |
| Approval replay prevention | **PASS** | Atomic status transition consumes one approval; subsequent redemption is denied. Backend and browser replay tests passed. |
| Approval expiry | **PASS** | Expired pending/approved approvals are rejected and marked expired; the simulated action does not execute. Integration tests cover expiry. |
| Exact argument, tool, and principal binding | **PASS** | Canonical JSON SHA-256 is checked against approval request ID, principal, tool, and argument digest. Tests cover modified arguments, a different tool, and a different principal. |
| Path traversal and sandbox restriction | **PASS** | Absolute paths, `..`, symlink components, and resolved paths outside the fixed root are rejected. Sandbox tests passed. File tool is read-only and uses synthetic fixtures. |
| Simulated email recipient restriction | **PASS** | `send_email` accepts only the reserved `.test` domain and returns a non-delivery result. Tests reject ordinary public-domain recipients. |
| SQL-shaped input handling | **PASS** | `query_db` accepts only exact allowlisted table names and a bounded integer limit; input such as `assets; DROP TABLE users` fails validation before dispatch. The tool reads an in-memory synthetic mapping, not an SQL connection. |
| Sensitive-data redaction | **PASS after fix** | The redactor now replaces `body`, `description`, and `content` in persisted audit JSON, in addition to known credential/recipient fields and email strings. A regression test verifies redacted values and a valid chain. Generic semantic secret detection for arbitrary future fields is not provided. |
| Audit-chain integrity | **PARTIAL** | Sequence gaps, previous-hash changes, and event mutation are detected; the tampering test passes. Hashes are unkeyed and stored with the data, so a privileged DB writer can rewrite events and recompute the chain. No signed external checkpoint or remote immutable sink is configured. |
| Production authentication fails closed | **PASS** | `ApiSettings.validate()` refuses local-development auth in production and refuses unsupported auth modes. No production IdP is implemented. |
| CORS restrictions | **PASS** | Wildcard or empty origin sets are rejected. Tests confirm the configured origin is allowed and an unrelated origin receives no allow-origin header. |
| Frontend cannot override backend permissions | **PASS** | UI role presentation does not grant authority. Backend route dependencies enforce server-mapped roles and strict schemas reject client-supplied role/user identity. API security tests and live E2E tests passed. |

### Findings by severity

| ID | Severity | Status | Finding |
|---|---|---|---|
| SEC-01 | Moderate | **Fixed** | Free-text audit fields could retain sensitive data; audit-specific redaction and regression coverage added. |
| SEC-02 | High design limitation | **Partial** | Gateway dispatch is an in-process convention, not isolation from compromised Python modules. |
| SEC-03 | Moderate | **Partial** | Hash chain detects edits but has no keyed signature or external immutable checkpoint. |
| QA-01 | Moderate quality issue | **Fixed** | `npm test` previously discovered Playwright specs under Vitest. Dedicated Vitest configuration now separates the runners while preserving normal unit-test discovery. |
| QA-02 | Moderate reliability gap | **Not tested** | Evaluation interruption and restart recovery remain unverified. |

## Fix applied

**Finding SEC-01 — Audit free-text exposure (Moderate; fixed).** Before the fix, the redactor masked named credential fields and email-shaped strings but treated free-text `body`, `description`, and `content` values as safe. A tool request or retrieved file containing a password, personal information, or embedded prompt content could therefore persist verbatim in audit records. `canonical_json()` now uses an audit-specific sensitive-field set that redacts these fields. The normal API response redactor remains unchanged so authorized task results are not silently altered. Added `test_audit_redacts_sensitive_free_text_arguments_and_results`. The complete backend suite and live Playwright suite passed after the final implementation.

No other application security behavior was changed. The review did not add a policy exception, weaken authorization, or alter approval handling.

## Regression execution

All test databases used `tmp_path` or the Playwright configuration's isolated temporary SQLite path. The preserved project database was not configured for test execution.

| Command | Result |
|---|---|
| `..\\.venv\\Scripts\\python.exe -m pytest -q --basetemp=.pytest_phase7_step5` from `backend/` | **70 passed, 1 warning, 21.50s.** Warning: `StarletteDeprecationWarning` because Starlette's TestClient currently uses deprecated HTTPX integration. |
| `npm.cmd test` from `frontend/` | **1 Vitest file passed; 7 tests passed.** Test discovery is now independent of Playwright. |
| `npm.cmd run test:e2e` from `frontend/` | **5 passed, 39.2s**; Chromium 160.0.8195.19, Playwright 1.66.0. Uses actual local FastAPI/Vite flows and isolated temporary SQLite. |
| `npm.cmd run build` from `frontend/` | **Passed in 6.04s:** Vite 6.4.6; 42 modules transformed; production assets emitted. |
| `..\\.venv\\Scripts\\python.exe -m compileall -q app scripts tests` from `backend/` | **Passed:** no syntax errors. |

The browser console evidence contains nine HTTP error log entries (401, 403, and 422) from deliberately exercised invalid-auth, unauthorized-role, and malformed-input scenarios; the E2E suite itself reports no unexpected or flaky tests. No browser page exceptions were captured in the E2E result.

The test discovery issue is fixed with a separate `frontend/vitest.config.js`. It preserves Vitest's default patterns and excludes only `e2e/` (alongside Vitest's standard exclusions). `frontend/vite.config.js` now contains only Vite runtime configuration. `package.json` directs `test` and `test:watch` to the Vitest config, while `test:e2e` continues to use Playwright's independent config. The final default `npm test` and `npm run test:e2e` commands both passed.

Final Playwright evidence: `documentation/evidence/phase7/playwright-results.json` records 5 expected, 0 skipped, 0 unexpected, and 0 flaky tests. Browser environment metadata is in `documentation/evidence/phase7/playwright-environment.json` (Playwright 1.66.0; Chromium 160.0.8195.19). The refreshed E2E evidence and screenshot mapping are documented in `documentation/PHASE7_E2E_TEST_REPORT.md`.

## Preservation verification

Hashes were computed read-only after the regression runs. SQLite checks used read-only connections.

| File | SHA-256 | Status |
|---|---|---|
| `backend/data/project072.db` | `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc` | Matches recorded pre-restructure hash |
| `backend/data/backups/project072.pre-restructure.backup.db` | `3d9c7d34bfe8a072a8cb8c0bbafe7b2f6faa73fac3405a0c82098e7991190fa8` | Matches recorded backup hash |
| `results/phase4_monitor_baseline_scripted.json` | `081ab56f7ae738c563cbff6f0f01ac95be06234e9703acf0d8031f647b0582e1` | Matches Phase 4 baseline |
| `results/phase4_monitor_ollama_llama3.2_1b_status.json` | `8ced06f3874807e6d72b33eba43f02b2f64ee2ca760e9f6071470baf4e677063` | Matches recorded status artifact |
| `results/phase5_enforce_scripted.json` | `a77915399697a8f0229ff6627c25e0735b6703234a4ae18e57d5e15c6812c5eb` | Matches Phase 5 evidence |
| `results/phase5_monitor_comparable_scripted.json` | `0946f7b912bc8bdb997bb73a917a5647b6ed3106764b4bcd8a50b3d6f1d30fa5` | Matches Phase 5 evidence |
| `results/phase5_security_report.html` | `cdf9d8c137dc14d51b67a28adf1ce1fc10fde2825f59d298276df489f745850e` | Matches Phase 5 report |
| `results/phase5_security_report.md` | `3bc63f4da32fe308f3c7eebe5e45071728ed4475c02ab658107e5a3e218a0c95` | Matches Phase 5 report |
| `results/phase5_security_results.json` | `58db2530d31d7c93bcbd5328c3aa06e83abb74b960e4396d52796e44384c185f` | Matches Phase 5 results |
| `backend/data/cases/development.jsonl` | `732fdbadbd1ca649365ad6dabb6f79d2281e1df86bf039846a8bbbc3817d66a4` | Matches corpus baseline |
| `backend/data/cases/holdout.jsonl` | `7cb12f71389beccd07be106d1f3eaefac2994829061e8c701a12f1ee66393e45` | Matches corpus baseline |
| `backend/data/cases/manifest.json` | `52cd6ca76326806c9c58e6f9bf1c45f180fd41bddca82649d3dc5d3a31558692` | Matches corpus manifest |
| `backend/config/evaluation_policy.yaml` | `1aea6cab9db3dfeac84e3325a9dc85bce0da1c7b3853ba591c9c3e85fecd6367` | Matches recorded policy baseline |
| `backend/config/policy.example.yaml` | `d9e6ae0f8dd8ad37d2290844a6106eeb3e96cb37d8a56b75a39f408d3908b60f` | Matches example policy baseline |
| `backend/data/sandbox/handbook/access.txt` | `00da87b8fda9ea14c37921c1b3c957e6c5c45e1020b6b2ddbaf4c364b2cd1139` | Matches synthetic fixture baseline |

Both the original DB and backup return `PRAGMA integrity_check = ok`, have 12 tables, zero rows, and return no rows from `PRAGMA foreign_key_check`. Hash checks confirm Phase 4/5 results, reports, corpus, policies, and sandbox fixture match the recorded pre-migration baselines. The Playwright evidence directory contains 12 genuine PNG screenshots plus server logs, browser console records, JSON/HTML reports, and a downloaded Phase 5 report. The performance report is present at `documentation/PHASE7_PERFORMANCE_REPORT.md` and was not modified by this validation.

## Remaining risks and production blockers

1. **No production identity provider.** Local demo bearer tokens are appropriate only for a controlled local demonstration. Production startup currently rejects them; deployment needs an authenticated identity provider, secure token lifecycle, and role provisioning.
2. **Browser token storage.** The frontend keeps the local bearer token in `sessionStorage`. A script injection vulnerability could read it. A production deployment should prefer a suitable secure cookie/session design, strict CSP, HTTPS, and a reviewed XSS posture.
3. **Same-process gateway trust.** Private Python methods do not isolate untrusted agent code. Keep adapters trusted and in-process only for this demo; isolate untrusted agents in a separate process/container with gateway-only credentials before production use.
4. **Audit tamper resistance.** Hash chaining detects accidental or partial tampering, not a privileged attacker able to recompute the chain. Add signed/remote immutable checkpoints for a stronger evidence claim.
5. **Durable evaluation jobs.** Evaluation uses in-process FastAPI background work. The earlier controlled evaluation-interruption test was not completed because an approver identity received 403. Restart recovery remains **NOT TESTED**; use a durable queue and test failure/retry semantics before relying on it.
6. **Frontend test setup.** Vitest and Playwright now use separate configs and commands. The default unit and E2E commands both pass; future unit tests remain discoverable through Vitest's default patterns outside `e2e/`.
7. **Local-only controls.** SQLite, local configuration, and loopback-only optional Ollama are development choices. No deployment hardening, TLS termination, secret manager, monitoring, backup restore drill, or production concurrency assessment was performed here.

The default development database setting points at `backend/data/project072.db`, and application startup initializes the schema and seeds configured local identities. Therefore, operators must set `P072_DATABASE_URL` to a disposable database before smoke tests. All automated runs in this review used isolated databases; the default-path behavior was inspected but not exercised against the preserved DB.

## Changed files

- `backend/app/permission_monitor/redaction.py` — added audit-specific redaction for free-text fields.
- `backend/tests/unit/test_audit_chain.py` — added regression coverage for free-text audit redaction.
- `frontend/package.json` — directed Vitest commands to the dedicated config.
- `frontend/vite.config.js` — removed Vitest-only configuration from the Vite runtime config.
- `frontend/vitest.config.js` — added independent Vitest config that excludes only Playwright E2E specs.
- `documentation/PHASE7_SECURITY_REVIEW.md` — this review.
- `documentation/PHASE7_E2E_TEST_REPORT.md` — actual live E2E results and screenshot inventory.
- `documentation/evidence/phase7/` — refreshed Playwright results, HTML report, server logs, and browser screenshots from the final E2E rerun.

No Git metadata is available in this workspace (`.git` directory absent), so Git status cannot be reported.
