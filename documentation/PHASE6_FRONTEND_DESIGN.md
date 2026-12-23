# Phase 6 Frontend Design

## Stack and routes

The React application uses Vite, Tailwind CSS and React Router. `frontend/src/api/client.js` centralizes authenticated Fetch calls, safe HTTP errors, and report downloads. The frontend never decides roles or policy outcomes; the backend is authoritative.

| Screen | Data and actions |
|---|---|
| Overview | Live tool/decision counts, audit-chain integrity and simulated-only posture |
| Run a task | Submit a structured tool proposal with monitor/enforce mode; show the gateway decision and approval ID |
| Approvals | List pending approvals and confirm approve/reject requests |
| Audit log | Filter events by tool and display only server-redacted fields and abbreviated hash values |
| Test runs | View prior evaluation runs and start monitor/enforce runs |
| Before / after | Compare the preserved Phase 5 monitor/enforce measurements by split |
| Reports | Read the saved Phase 5 result and download its HTML report |

The local sign-in screen accepts a configured development bearer token. It stores that token in `sessionStorage` for the current browser tab session and clears it on sign out. The server maps it to an identity and role set. The interface has explicit loading, error, empty, busy, confirmation and result states. Layout adapts to narrow displays.

## Browser data rules

- Role labels in the header are presentation only; backend route authorization remains mandatory.
- Task submissions contain one explicit proposal and go through the gateway endpoint. The app exposes only the eight simulated tool names.
- Audit arguments and outcomes are displayed as received from the API, which serializes stored redacted records.
- The Phase 5 report screen is read-only; no report-writing endpoint is provided by the browser.
- No Ollama selection is exposed. The current task path uses the scripted adapter and avoids implicit model/network calls.
- API base URL can be configured with `VITE_API_BASE_URL`; Vite's `.env.example` is supplied for local setup.

## Implementation tree

```text
frontend/
├── index.html                 # Vite document shell
├── package.json               # scripts and compatible dependency ranges
├── package-lock.json          # resolved, reproducible dependency graph
├── vite.config.js             # React plugin and Vitest setup
├── tailwind.config.cjs        # content scan and theme configuration
├── postcss.config.cjs         # Tailwind and autoprefixer
└── src/
    ├── main.jsx               # React root and browser router
    ├── App.jsx                # auth shell, navigation, API-backed screens
    ├── styles.css             # responsive console styles
    ├── api/client.js          # API requests and download helpers
    ├── App.test.jsx           # UI integration tests
    └── test/setup.js          # Testing Library matchers
```

## Limits

This is a local operations console, not a production identity client. Bearer tokens are not stored in an HTTP-only cookie and there is no CSRF token flow because authentication is explicit bearer auth. The UI cannot provide per-user identity or role provisioning. Evaluation runs are in-process and the dashboard has no durable job-progress channel. Visual screenshots are not test assertions.
