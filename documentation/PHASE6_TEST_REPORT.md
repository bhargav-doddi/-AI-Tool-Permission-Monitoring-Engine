# Phase 6 Validation Report

## Environment recorded

- Python 3.14.0; FastAPI 0.166.0; SQLAlchemy 2.0.51; Pydantic 2.12.5; PyYAML 6.0.3; pytest 9.1.1; httpx 0.28.1; Uvicorn 0.49.0.
- Node 24.18.0; npm 12.0.2; React 19.3.1; React Router DOM 7.18.7; Vite 6.4.6; Vitest 5.1.2; Tailwind CSS 3.4.19.
- The workspace has no `.git` directory; Git status is not available.

## Actual checks

| Check | Result |
|---|---|
| Existing Phase 1–5 tests before Phase 6 changes | 51 passed in 8.76s |
| Full backend suite after Phase 6 | 62 passed in 16.09s, 1 warning |
| Frontend tests | 7 passed in 5.16s |
| Vite production build | Passed; 42 modules transformed, output emitted under `frontend/dist/` |
| `npm audit` | 0 vulnerabilities after dependency updates |
| `npm ci` | 208 packages installed from lockfile; 0 vulnerabilities |
| Live services | Uvicorn health/database check, authenticated analyst lookup, simulated gateway task, audit-chain verification, Vite dev-server response, and local headless-browser capture completed |

The first full backend invocation used pytest's default user-profile temp path and failed to set up 51 tests due to Windows sandbox access restrictions. No test body ran in those errors. Re-running with `--basetemp=.pytest_phase6_tmp` completed all 62 tests successfully. The remaining warning is Starlette's deprecation notice for using `httpx` with its test client; the backend tests passed.

## Coverage added

Backend tests cover public health, identity mapping, role denial, task dispatch through the gateway, safe errors, CORS restrictions, approval listing/decision/resume/replay and expiry, evaluation records, report download routing, and read-only Phase 5 report availability. Existing unit/integration/security tests were run unchanged alongside them.

Frontend tests cover local sign-in and dashboard API data, structured task submission, safe authentication error display without echoing the submitted token, approval confirmation and submission, audit filtering, evaluation history/run initiation, and read-only report evidence. Production build validates the complete frontend bundle.

## Dependency audit and change

Initial npm audit findings included high severity React Router advisories and critical Vitest/tinypool advisories. React Router DOM was updated to 7.18.7 and Vitest to 5.1.2; unused Recharts was removed. The successful audit run reported zero vulnerabilities, and clean `npm ci` also reported zero. A later repeat could not contact the npm advisory endpoint from this environment. The lockfile captures the resolved dependency tree. A first `npm ci` attempt while Vite was running could not replace its locked esbuild binary; after stopping Vite, clean installation succeeded.

## Validation limits

- UI tests use mocked API responses. Backend integration tests use FastAPI's test client and temporary SQLite databases.
- A separately deployed browser/API environment and production identity provider were not validated.
- Ollama was not called. No live mail, shell, network, service, or record side effects are part of the tested flows.
- The static Phase 5 baseline files were read for API/report display and were not rewritten by tests.
- The shell build and unit tests validate layout, route rendering and integration states; they do not constitute a formal accessibility audit or browser compatibility matrix.
- A headless Chrome capture of the unauthenticated sign-in screen is saved as [phase6-login-screen.png](phase6-login-screen.png). It contains no credentials. The CUA kernel itself was unavailable in this session; the local headless browser provided the screenshot.
- A live request with an invalid fixture ticket ID was denied and recorded as invalid; the corrected synthetic fixture ID `TCK-1001` returned `ALLOW` and completed. This demonstrates argument validation, and both requests were in an isolated temporary SQLite database that was removed after the smoke check.
