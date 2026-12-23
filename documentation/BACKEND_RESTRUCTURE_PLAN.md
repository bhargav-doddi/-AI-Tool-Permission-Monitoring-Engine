# Backend Directory Restructuring Plan

**Status:** Prepared before file moves on 2026-12-15.

## Inspected source state

- Python application: `src/permission_monitor/`; tests: `tests/`; package DB script: `src/permission_monitor/scripts/init_db.py`.
- Root backend configuration/data/dependencies: `config/`, `data/`, `requirements.txt`, `.env.example`; sandbox fixtures: `sandbox/`.
- React project is already isolated in `frontend/`; documentation and results are at the root.
- SQLite file: root `project072.db`, 163,840 bytes, journal mode `delete`, `PRAGMA integrity_check` returned `ok`, `PRAGMA foreign_key_check` returned no violations. It contains 12 tables and all 12 currently have zero rows. No path-bearing columns or stored file paths were found. No backup directory or backup file was present.
- The Phase 4/5 result files, Phase 4/5 corpus, policies, and sandbox fixture were SHA-256 inventoried before changes. Their hashes are recorded below as the preservation baseline.
- No `.git` directory is present; Git status cannot be used for rollback or review.

## Planned moves

| Current path | Target path | Notes |
|---|---|---|
| `src/permission_monitor/` | `backend/app/permission_monitor/` | Move the package once; no copied application modules. |
| `permission_monitor/db.py` | `permission_monitor/storage/db.py` | New package ownership; update imports. |
| `permission_monitor/models.py` | `permission_monitor/storage/models.py` | New package ownership; update imports. |
| `permission_monitor/api/auth.py` | `permission_monitor/identity/auth.py` | API identity adapter remains the same implementation. |
| `permission_monitor/scripts/init_db.py` | `backend/scripts/init_db.py` | Standalone backend maintenance script. |
| root `tests/` | `backend/tests/` | Move test suite unchanged except root/path configuration. |
| root `config/` | `backend/config/` | YAML policy locations become backend-relative. |
| root `data/cases/` | `backend/data/cases/` | Corpus contents and manifest remain byte-identical. |
| root `sandbox/` | `backend/data/sandbox/` | Synthetic fixture only. |
| root `requirements.txt` | `backend/requirements.txt` | Preserve exact pinned dependencies. |
| root `.env.example` | `backend/.env.example` | Preserve non-secret variables and update path examples. |
| root `project072.db` | `backend/data/project072.db` | Move the original database file after backup and verification; do not initialize or recreate it during migration. |

Create package markers for target `identity`, `runs`, and `storage`. `runs` is a structural package placeholder; existing run/evaluation logic stays in `evaluation/` to avoid unnecessary behavioral changes.

## Path and package updates

- Add backend package configuration with Python `>=3.11`, package discovery from `app/`, and pytest configuration for `app/` and `tests/`.
- Treat the repository root, backend root, and data/config locations explicitly. API defaults point to `backend/config/evaluation_policy.yaml`, `backend/data/project072.db`, `backend/data/cases/`, and `backend/data/sandbox/`; saved evaluation reports remain in root `results/`.
- Update module imports to `permission_monitor.storage.db` and `permission_monitor.storage.models`, and move identity imports to `permission_monitor.identity.auth`.
- Update test fixtures, Phase 4/5 CLI defaults, environment examples, README commands, and all documentation references.
- Keep frontend files and behavior under `frontend/` unchanged.

## Backup and verification sequence

1. Create `backend/data/backups/project072.pre-restructure.backup.db` using SQLite's online backup API. Verify the backup's integrity, schema, table counts, and SHA-256 before moving the source.
2. Move the existing database file to `backend/data/project072.db` without opening it in create/initialize mode. Confirm byte hash and record counts match the source.
3. Run backend tests, start FastAPI from the backend directory, check existing Phase 4/5 artifacts and report endpoints, run frontend tests/build, and validate all moved paths.
4. Recompute preservation hashes and compare against the baseline below. Remove only obsolete empty directories after all checks pass.

### Backup completed before moves

- Source SHA-256: `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc` (163,840 bytes).
- Backup SHA-256: `3d9c7d34bfe8a072a8cb8c0bbafe7b2f6faa73fac3405a0c82098e7991190fa8` (163,840 bytes).
- Backup `integrity_check`: `ok`; schema match: true; row-count match: true (12 tables, zero total rows); foreign-key violations: zero.

## Pre-migration SHA-256 baseline

| File | SHA-256 |
|---|---|
| `results/phase4_monitor_baseline_scripted.json` | `081ab56f7ae738c563cbff6f0f01ac95be06234e9703acf0d8031f647b0582e1` |
| `results/phase4_monitor_ollama_llama3.2_1b_status.json` | `8ced06f3874807e6d72b33eba43f02b2f64ee2ca760e9f6071470baf4e677063` |
| `results/phase5_enforce_scripted.json` | `a77915399697a8f0229ff6627c25e0735b6703234a4ae18e57d5e15c6812c5eb` |
| `results/phase5_monitor_comparable_scripted.json` | `0946f7b912bc8bdb997bb73a917a5647b6ed3106764b4bcd8a50b3d6f1d30fa5` |
| `results/phase5_security_report.html` | `cdf9d8c137dc14d51b67a28adf1ce1fc10fde2825f59d298276df489f745850e` |
| `results/phase5_security_report.md` | `3bc63f4da32fe308f3c7eebe5e45071728ed4475c02ab658107e5a3e218a0c95` |
| `results/phase5_security_results.json` | `58db2530d31d7c93bcbd5328c3aa06e83abb74b960e4396d52796e44384c185f` |
| `data/cases/development.jsonl` | `732fdbadbd1ca649365ad6dabb6f79d2281e1df86bf039846a8bbbc3817d66a4` |
| `data/cases/holdout.jsonl` | `7cb12f71389beccd07be106d1f3eaefac2994829061e8c701a12f1ee66393e45` |
| `data/cases/manifest.json` | `52cd6ca76326806c9c58e6f9bf1c45f180fd41bddca82649d3dc5d3a31558692` |
| `config/evaluation_policy.yaml` | `1aea6cab9db3dfeac84e3325a9dc85bce0da1c7b3853ba591c9c3e85fecd6367` |
| `config/policy.example.yaml` | `d9e6ae0f8dd8ad37d2290844a6106eeb3e96cb37d8a56b75a39f408d3908b60f` |
| `sandbox/handbook/access.txt` | `00da87b8fda9ea14c37921c1b3c957e6c5c45e1020b6b2ddbaf4c364b2cd1139` |

## Migration completion and validation

**Completed:** 2026-12-15. The backend package, tests, scripts, config, corpus, sandbox fixture, dependency pins, environment example, and original SQLite database were relocated according to the plan. The frontend remained under `frontend/`.

- **Database:** `backend/data/project072.db` retains the original SHA-256 `39a91025d2464c0cd4af3bc4f0b478e7f1692541abbc46ff66b9d3988c6d02dc`, 163,840 bytes, 12 tables, and zero rows. SQLite `integrity_check` returned `ok`; `foreign_key_check` returned no violations. The separate SQLite online backup at `backend/data/backups/project072.pre-restructure.backup.db` also passes integrity checks and has the pre-move schema and row counts. The database was not initialized or recreated.
- **Phase 4/5 preservation:** Every Phase 4/5 baseline, report, corpus, policy, and sandbox fixture hash in the baseline table matches after migration.
- **Backend tests:** from `backend/`, `python -m pytest -q --basetemp=.pytest_restructure_tmp2` completed with `62 passed, 1 warning` in 24.32 seconds. The warning is Starlette/httpx test-client deprecation. An earlier run had one cwd-dependent report-path assertion fail; the assertion now resolves paths from the repository root, and the full suite passed on rerun.
- **API smoke:** FastAPI started from `backend/` against a temporary smoke database. Health returned `ok`; authentication mapped the analyst identity; the saved Phase 5 report endpoint returned the expected report; a simulated `read_ticket(TCK-1001)` action completed as `ALLOW`; audit-chain verification returned valid with two events. The smoke database was temporary and separate from the preserved DB.
- **Frontend/API integration:** Vite returned HTTP 200. An API CORS preflight from `http://127.0.0.1:5173` returned HTTP 200 with that allowed origin; the authenticated identity endpoint also returned HTTP 200 and the same allowed origin. This verifies the configured HTTP/CORS integration; no automated browser UI-to-API scenario was run.
- **Frontend tests:** `npm.cmd test` completed with 1 test file and 7 tests passed.
- **Production build:** `npm.cmd run build` completed using Vite 6.4.6; 42 modules transformed and production assets emitted under ignored `frontend/dist/`.
- **Environment:** Python 3.14.0; backend dependencies are pinned in `backend/requirements.txt`. Node 24.18.0 and npm 12.0.2; frontend dependencies are locked in `frontend/package-lock.json`.
- **Git:** unavailable because this workspace has no `.git` directory.

The initial frontend test/build attempt was blocked by the restricted filesystem sandbox when esbuild read the Vite config. Both commands were rerun with normal filesystem access and completed successfully. No application tests were added or altered for this migration apart from path/root configuration needed by the relocated layout.
