# Requirements

## Functional requirements

- **FR-01 Identity:** the server supplies the authenticated principal and roles; request payloads cannot choose or elevate them.
- **FR-02 Tool mediation:** every tool invocation is submitted to the Tool Gateway; direct tool execution is unavailable.
- **FR-03 Default deny:** absent, invalid, ambiguous or unavailable policy decisions deny execution in enforce mode.
- **FR-04 Modes:** monitor mode records the would-be decision and permits only safe simulated execution; enforce mode executes only an allowed decision.
- **FR-05 Policy:** evaluate principal/role, tool, normalized arguments, context and policy version, returning a reasoned decision.
- **FR-06 Approval:** when policy requires approval, bind approval to the exact principal, tool, canonical arguments and request; make it single-use and expiring. Changed arguments require a new decision and approval.
- **FR-07 Simulation:** all tools are simulated. No real email, shell, network call or deletion may occur. File operations are confined to a sandbox.
- **FR-08 Audit:** record requests, decisions, approvals, execution outcomes and policy/run references with sensitive values redacted and events hash-chained.
- **FR-09 Runs:** associate activity with test-run metadata, mode, policy version and case identifiers.
- **FR-10 Holdouts:** holdout cases are inaccessible to policy tuning; use them only for separate evaluation under controlled access.
- **FR-11 Review:** authorized reviewers can inspect decisions and audit events, subject to role-based access and redaction.

## Non-functional requirements

- **NFR-01 Security:** least privilege, default deny, server-controlled identity, input validation and centralized mediation.
- **NFR-02 Integrity:** detect alteration, deletion, reordering or gaps in the audit chain; document key custody and verification limits.
- **NFR-03 Privacy:** minimize collected data, redact secrets and sensitive arguments before persistence/logging, and restrict access.
- **NFR-04 Reliability:** policy or approval service failures fail closed in enforce mode; decision and execution outcomes remain distinguishable.
- **NFR-05 Isolation:** simulated file paths cannot escape the configured sandbox, including through traversal or symlinks.
- **NFR-06 Explainability:** decisions include stable reason codes and references to policy version and evaluation context.
- **NFR-07 Maintainability:** separate identity, policy, gateway, simulated tools, approvals, audit and run management responsibilities.
- **NFR-08 Evaluation integrity:** enforce access separation and provenance for holdout sets; tuning activity cannot read holdout contents.
- **NFR-09 Portability:** configuration and secrets are external to source control; project dependencies are to be pinned in an implementation phase.

## User roles and user stories

- **Agent/client (untrusted caller):** as a caller, I can propose a tool action and receive its decision without supplying my own trusted identity.
- **Policy administrator:** as an administrator, I can define and version policies and inspect their effects without bypassing the gateway.
- **Approver:** as an approver, I can approve or reject a specific pending action, with approval limited to its bound arguments and lifetime.
- **Auditor/security reviewer:** as a reviewer, I can trace a run's requests, decisions, approvals and outcomes using redacted tamper-evident records.
- **Evaluator:** as an evaluator, I can run approved cases and report results while holdout contents remain unavailable to policy tuners.
- **Operator:** as an operator, I can configure safe service operation without accessing or changing user policy decisions outside authorized controls.

## Acceptance criteria

- Every action has a gateway decision before simulated execution; enforce-mode deny, error, or unresolved approval never executes.
- Missing policy, invalid identity context, policy-engine failure and approval-store failure deny in enforce mode.
- Monitor-mode records the decision that enforce mode would make; any simulated execution remains confined to safe fixtures.
- Approval is unusable for another principal, tool, argument set, request, or after expiry/redeeming once.
- No supported simulated tool performs real email delivery, shell execution, outbound networking, or deletion; file reads/writes remain sandboxed.
- Persisted audit records are redacted and verifiable as an ordered hash chain; gaps or mismatches are detectable.
- Holdout cases are not available to policy authoring/tuning interfaces and their use is separately attributable.
- Docs and implementation maintain a single gateway boundary and consistent entity/mode terminology.
