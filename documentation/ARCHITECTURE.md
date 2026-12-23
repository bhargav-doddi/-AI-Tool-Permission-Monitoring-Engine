# Architecture

## Components and responsibilities

- **Request/API adapter:** FastAPI validates transport shape and obtains trusted authentication context; it is not an execution path around the gateway.
- **Identity context:** server-created principal and roles, kept separate from caller-provided claims.
- **Run and case manager:** attaches run/mode/policy/case metadata and enforces holdout separation.
- **Tool Gateway:** exclusive entry to tools; canonicalizes action, invokes policy and approval checks, applies mode semantics, dispatches only permitted simulated actions, and records outcomes.
- **Policy engine/store:** evaluates a versioned policy against identity, tool, arguments and context. Missing or failed decisions deny enforce execution.
- **Approval service/store:** creates pending approval requests and validates exact binding, expiry and one-time redemption.
- **Simulated tool registry:** safe deterministic tools, including fixture-only sandbox file operations; contains no real email, shell, network or deletion capability.
- **Audit service/store:** redacts events before persistence, appends a hash-chained sequence, and supports authorized verification/review.
- **Reviewer/evaluation interface:** the React console presents authorized audit and evaluation data without exposing holdouts to tuners.

## Architecture diagram

```mermaid
flowchart LR
    C[Agent or client] -->|proposed action| API[Request adapter]
    API --> ID[Server identity context]
    API --> RUN[Run and case manager]
    ID --> G[Tool Gateway]
    RUN --> G
    G --> P[Policy engine and versioned policy]
    G --> A[Approval service]
    G -->|allowed simulated action only| T[Simulated tool registry]
    T --> S[Sandbox fixtures]
    G -->|redacted event| AU[Audit service and hash chain]
    P -->|decision| G
    A -->|bound approval result| G
    G -->|decision and outcome| C
    E[Evaluator] --> H[Isolated holdout store]
    H -. no tuning access .-> RUN
```

## Monitor-mode flow

1. Attach server identity, run context and monitor mode.
2. Gateway validates and canonicalizes the request; evaluates policy and records the would-be decision.
3. The request may reach only simulated tools and safe sandbox fixtures. A deny decision is observable; it does not authorize any real action.
4. Record outcome and a redacted, hash-chained audit event.

Monitor mode is for measurement, not a safety boundary for real tools. Consequently, real integrations are prohibited in every mode.

## Enforce-mode flow

1. Attach server identity, run context and enforce mode.
2. Gateway validates and canonicalizes the request and asks the policy engine.
3. Missing/invalid policy, engine failure or deny results in denial with no tool invocation.
4. If approval is required, deny/pause execution until a valid approval is atomically redeemed. Reject mismatched, expired or previously used approval.
5. Dispatch only an allowed request to the simulated tool registry; record result or failure.
6. Persist redacted audit events for request, decision, approval and outcome.

## Approval flow

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Tool Gateway
    participant P as Policy Engine
    participant A as Approval Service
    participant R as Approver
    participant T as Simulated Tool
    C->>G: Propose action with arguments
    G->>P: Evaluate trusted identity and canonical action
    P-->>G: Approval required
    G->>A: Create bound, expiring request
    A-->>R: Present exact action summary
    R->>A: Approve or reject
    C->>G: Continue same request
    G->>A: Redeem for principal, tool, arguments, request
    A-->>G: Valid once, unexpired approval
    G->>T: Execute simulated action
```

## Gateway security boundary

The Gateway is the sole tool dispatch boundary. Callers, adapters, policies and approval components cannot invoke tools directly. It uses server identity, canonical arguments and a versioned policy decision; enforces approval binding; and emits redacted audit events. Tools have no real-world capabilities. In enforce mode any policy or approval failure denies dispatch. Internal code organization and deployment must preserve this boundary; a diagram alone does not enforce it.

## Phase 3 implementation status

The gateway validates the structured request and active server-created session, assigns or resumes a request ID, and invokes the YAML-backed policy engine. In enforce mode, `DENY` and `REQUIRE_APPROVAL` never dispatch directly. A valid approval must be atomically consumed before simulated dispatch. In monitor mode, the would-be decision is recorded and only a simulated action runs. After successful `search_docs`, `read_ticket`, or `read_file` retrieval, the session is marked as having read untrusted content. Policies can require approval for configured high-risk/outbound tools after that marker is set.

`YamlPolicyEngine` loads a strict versioned YAML schema, rejects duplicate keys and unknown tools, records a content digest/version in `PolicyVersion`, and evaluates role/tool permissions, argument constraints, resource scopes, rate limits, and session trust level. An absent, invalid, or unavailable policy results in denial. The example is `backend/config/policy.example.yaml`. The approval service binds each approval to request ID, principal, tool, and SHA-256 of canonical unredacted arguments; approval decisions require an active server session with `approver` or `admin`, prohibit self-approval, expire, and transition atomically to consumed once. Rejection and requester cancellation are terminal states.

The monitor/enforce mode is selected by the trusted gateway caller and defaults to enforce. FastAPI and the React console are implemented, and the optional Ollama adapter can propose requests; all proposals still pass through the gateway and all tool effects remain simulated. Python module visibility is not a hard sandbox: the registry dispatch method remains private by convention and must be exposed only through an authenticated adapter.

Phase 3 Task 5 adds local-endpoint confinement for Ollama, response security headers and CSP, production HTTPS configuration checks, durable bounded evaluation workers, and transaction-safe audit sequencing. Focused, backend, frontend, isolated PostgreSQL migration, and Phase 2 authentication validations are recorded in the [Task 5 security and reliability report](../artifacts/phase3/PHASE_3_TASK_5_SECURITY_RELIABILITY_REPORT.md). A genuine Redis integration test remains blocked because no isolated Redis instance is available. Signed audit checkpoints and controlled archive pruning are implemented; see the [checkpoint report](../artifacts/phase3/PHASE_3_SIGNED_AUDIT_CHECKPOINTS_REPORT.md). Local self-signed TLS checks are documented in the [TLS validation report](../artifacts/phase3/PHASE_3_LIVE_TLS_VALIDATION_REPORT.md) and do not establish production TLS readiness.
