# Project 072 — Phase 7 Live Browser E2E Report

**Validation date:** 2026-12-15  
**Status:** Final Playwright run passed. The E2E suite used the actual local React/Vite frontend and FastAPI backend with an isolated temporary SQLite database, synthetic development tokens, and simulated tools.

## Test-runner separation

- `npm test` invokes `vitest run --config vitest.config.js`.
- `frontend/vitest.config.js` merges the Vite React configuration and keeps Vitest's normal test patterns, excluding only `e2e/` plus Vitest's standard exclusions. Unit tests elsewhere in the project remain discoverable.
- `npm run test:e2e` invokes `playwright test --config=playwright.config.js`; Playwright is limited to `frontend/e2e/**/*.spec.js` by its own configuration.
- Vitest and Playwright do not execute each other's specs. No assertion was removed or weakened.

## Environment

- Playwright: 1.66.0
- Browser: Chromium 160.0.8195.19
- Frontend: React + Vite, Vite 6.4.6
- Backend: FastAPI using the isolated temporary test database configured by `playwright.config.js`
- Test identities: randomly generated synthetic analyst, approver, and admin tokens
- Tool effects: simulated only
- Browser viewport: 1440 × 1000, headless

## Command and actual output

Command, run from `frontend/`:

```text
npm.cmd run test:e2e
```

Actual result:

```text
Running 5 tests using 1 worker
ok 1 login, backend-mapped identity, live dashboard, and safe authentication errors
ok 2 live allowed and policy-denied calls traverse the gateway and appear in audit
ok 3 approval-required action is reviewed, consumed once, replay denied, and rejection works
ok 4 evaluation runs and saved reports display actual API results and download
ok 5 logout clears browser token and protects a directly opened route
5 passed (39.2s)
```

The machine-readable Playwright result records 5 expected, 0 skipped, 0 unexpected, 0 flaky. The test suite made actual browser and HTTP requests; these five scenarios do not mock API calls.

The JSON result start time is `2026-12-15T06:23:12.233Z`; measured suite duration is 39.199 seconds.

## Scenario coverage

1. Login UI, valid server-mapped identity, live dashboard data, invalid token rejection, and safe malformed-input errors.
2. Gateway-allowed and policy-denied tool requests and audit retrieval.
3. Approval request, approver review, one-time consumption, replay denial, and rejection.
4. Evaluation run display, comparison view, saved report details, and report download.
5. Logout token removal and protected-route behavior after logout.

The approval test verifies replay returns a denial after one successful consumption. The invalid-auth and unauthorized-role checks produce expected HTTP 401/403 responses. The test logs also include expected 422 validation responses. Those HTTP error messages are recorded by the browser console collector; they did not fail a scenario. No page-error exception was captured.

## Screenshot and evidence inventory

There are **12 genuine PNG screenshots**. They were captured by `page.screenshot()` calls in `frontend/e2e/phase7-live.spec.js` during the Playwright run. Each file has a valid PNG signature and IEND chunk and dimensions 1440 × 1000. No screenshots were edited or generated to imply untested functionality.

| Screenshot | Captured view |
|---|---|
| `01-login.png` | Login screen |
| `02-dashboard.png` | Authenticated live dashboard |
| `03-task-form.png` | Structured task submission form |
| `04-allowed-call.png` | Gateway-allowed simulated task |
| `05-denied-call.png` | Policy-denied simulated task |
| `06-approval-queue.png` | Pending approval queue |
| `07-approval-decision.png` | Recorded approval decision |
| `08-audit-log.png` | Audit log after tool calls |
| `09-evaluation-runs.png` | Evaluation history/results |
| `10-comparison.png` | Monitor/enforce comparison view |
| `11-report-view.png` | Saved report view |
| `12-logout-protected-route.png` | Login screen after logout and protected-route check |

Other evidence under `documentation/evidence/phase7/`:

- `playwright-results.json` — machine-readable run result.
- `playwright-environment.json` — Playwright and browser versions and isolation description.
- `html-report/index.html` — Playwright HTML report.
- `api-server.log` and `vite-server.log` — local service output from this run.
- `browser-console-errors.json` — expected negative-response console entries; no page exceptions.
- `downloaded-phase5-report.html` — actual report downloaded through the frontend flow.
- `test-output/` — Playwright run state and any failure artifacts.

The related reports are kept in `documentation/`: [performance report](PHASE7_PERFORMANCE_REPORT.md), [security review](PHASE7_SECURITY_REVIEW.md), and this E2E report. The performance report was not overwritten by this test run.

## Complete validation commands

| Command | Actual result |
|---|---|
| From `backend/`: `..\\.venv\\Scripts\\python.exe -m pytest -q --basetemp=.pytest_phase7_step5` | 70 passed, 1 warning, 21.50s. Warning: Starlette TestClient HTTPX deprecation. |
| From `frontend/`: `npm.cmd test` | 1 Vitest file passed, 7 tests passed, 10.42s. |
| From `frontend/`: `npm.cmd run test:e2e` | 5 passed, 39.2s. |
| From `frontend/`: `npm.cmd run build` | Vite 6.4.6; 42 modules transformed; build passed in 6.04s. |
| From `backend/`: `..\\.venv\\Scripts\\python.exe -m compileall -q app scripts tests` | Passed; no syntax errors. |

Backend and browser tests used isolated temporary databases. The preserved project database was not used by test configuration.

Final evidence SHA-256 values: `playwright-results.json` `3d88a1152a9d281667a95e4446963c12c976b59c40878a314a4d6347dfcbce55`; `html-report/index.html` `6db1da21dd0a9a026e79b8340aaf160d3858209db86f8592e6dc9b05184b7fa4`; `api-server.log` `1999f6f7f49c15c5e64910d73594e922e9ac8063ea1a91ac66436da8b96d9fdd`; `vite-server.log` `5d32422b79888a17544737eb929630be5937f47287aaa06eca18072fb9ee3b8e`. All 12 PNGs have valid PNG structure and match explicit screenshot calls in the executed spec.

## Limitations

- This is a local functional E2E run, not performance, production deployment, or load validation.
- Evaluation interruption/restart recovery is not tested by this browser suite; the separate performance report records that validation as not completed.
- Chromium is the only browser exercised.
- All tool operations remain simulations; no real email, shell, network, service restart, or deletion effects were performed.
