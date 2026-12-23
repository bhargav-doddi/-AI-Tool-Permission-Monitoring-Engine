# System Boundary

## In-scope components

- Authenticated request adapter and server-created identity/role context.
- Test-run and case metadata handling, with a separate holdout access boundary.
- Policy decision service and versioned policy configuration.
- Tool Gateway as the exclusive mediation and enforcement point.
- Approval lifecycle, simulated tool registry, sandbox abstraction, audit writer/verifier and reviewer access controls.
- Future operator/API/UI surfaces only as clients of these services.

## Out-of-scope components

- Real agent/model inference, tool-provider integrations, email delivery, shell/process execution, outbound network access, and destructive file operations.
- Production identity-provider implementation, enterprise policy authoring workflow, deployment infrastructure and compliance certification.
- Phase 1 application modules, API endpoints, database models, tools, UI or live integrations.
- Treating hash chaining alone as proof against an attacker who controls storage and signing keys.

## Trust boundaries

1. **Caller to service:** caller-supplied identity, roles, tool names and arguments are untrusted. Authentication middleware establishes identity; authorization is independently evaluated.
2. **Service to policy/approval stores:** policy and approval data are integrity-sensitive. Errors, stale versions or unavailable stores fail closed in enforce mode.
3. **Gateway to simulated tools:** only the gateway can invoke tools. Tools accept constrained arguments and run with least privilege; file fixtures are sandboxed.
4. **Application to audit store:** audit is append-only by design, with redaction before persistence and a hash chain. Key custody and external anchoring remain deployment concerns.
5. **Tuning to holdout evaluation:** separate data/access paths and roles prevent policy tuning from inspecting holdout cases.

## Data-flow boundaries

The caller submits a proposed action. The service attaches authenticated identity, run/case context and mode. The gateway normalizes arguments, evaluates policy, and, if required, checks an argument-bound approval. It records a redacted decision. Only an allowed enforce decision (or the documented monitor behavior) reaches a simulated tool. The gateway records outcome and correlation metadata. Holdout data enters only the isolated evaluation path; it is not returned to tuning workflows.

## Safety restrictions

- All tools are simulated; no real email, shell, network calls or deletions.
- File operations remain within a dedicated sandbox and operate on non-sensitive fixtures.
- Default-deny; policy failures deny execution in enforce mode.
- Identity and roles are server-controlled.
- Every tool call passes through the Tool Gateway.
- Approvals are argument-bound, single-use and expiring.
- Audit records are redacted and hash-chained.
- Holdout cases are never used for policy tuning.
- No path in the design permits monitor mode to cause real-world side effects.
