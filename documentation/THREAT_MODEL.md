# Threat Model

## Assets

- Correct policy decisions, policy versions and configuration integrity.
- Authenticated identity/role context and approval tokens/state.
- Tool arguments, sandbox fixtures and simulated tool results.
- Audit events, chain continuity, signing material and run metadata.
- Holdout case confidentiality and evaluation provenance.
- Service availability and safe fail-closed behavior.

## Actors

- Untrusted agent/client submitting actions or spoofed identity claims.
- Malicious or compromised authenticated user attempting privilege escalation.
- Policy administrator who may misconfigure or abuse policy privileges.
- Approver who may approve a misleading or stale request.
- Operator or reviewer with excessive access, whether malicious or compromised.
- External attacker exploiting exposed service inputs or dependencies.
- Storage/key administrator capable of tampering with audit persistence.

## Entry points

- Action request and argument payloads.
- Authentication/session boundary and role mapping.
- Policy authoring/version activation interface.
- Approval decision and token redemption flow.
- Test-run/case import and evaluation interfaces.
- Sandbox path handling and simulated tool inputs.
- Audit ingestion, export and verification endpoints.
- Configuration, secrets and deployment controls.

## Threat scenarios and attack vectors

| Scenario | Attack vector | Primary controls |
|---|---|---|
| Identity/role spoofing | Caller supplies privileged subject or role fields | Server-derived identity; ignore caller privilege claims; authorization checks |
| Gateway bypass | Direct tool route, internal import or alternate execution path | Exclusive gateway invocation; deny direct access; architecture and integration checks |
| Policy confusion | Missing policy, parser ambiguity, stale version or engine outage | Default deny; canonical inputs; version pinning; fail closed; stable reason codes |
| Argument mutation after approval | Reuse approval with changed target or parameters | Bind principal/tool/canonical arguments/request; single-use atomic redemption; expiry |
| Replay/race | Concurrent redemption or repeated request | Atomic one-time state transition, nonce/request binding, idempotency handling |
| Sandbox escape | Traversal, symlink, encoding or race attack against file paths | Resolve paths under fixed root; reject escapes; no symlink following; least privilege |
| Real side effect | Tool implementation invokes mail, shell, network or delete capability | Simulated-only tool contract; no such credentials/capabilities; safe fixture testing |
| Sensitive data leakage | Arguments or credentials copied into logs/errors | Redact before persistence; minimize fields; access control; safe error responses |
| Audit tampering | Modify, remove, reorder or fork events | Hash chaining, sequence/gap checks, protected keys, restricted append path, external anchoring plan |
| Holdout leakage | Tuner reads evaluation cases or tunes against outcomes | Separate storage/access roles, no tuning APIs, controlled evaluation and access logging |
| Denial of service | Large payloads, expensive policy rules or audit flooding | Input limits, quotas, timeouts, bounded evaluation and operational monitoring (implementation phase) |
| Privileged misuse | Admin changes policy to silently allow risky actions | Versioned review, separation of duties, audit policy changes and change approval |

## Security controls

- Central Tool Gateway with mandatory mediation and default-deny authorization.
- Server-controlled identity and role mapping; least-privilege service/tool permissions.
- Strict schemas and canonical argument representation before decision and approval binding.
- Fail-closed policy/approval behavior in enforce mode.
- Single-use expiring approvals atomically bound to the action's exact context.
- Simulated tools only; no real side-effect integrations or credentials.
- Sandbox-constrained file fixtures, path validation and no deletion capability.
- Redaction before storage; hash-chained audit events with sequence and verification metadata.
- Separate holdout access boundary, evaluator role and provenance logging.
- Versioned policies, controlled changes, reason codes, and reviewer access controls.

## Residual risks

- A compromised service or host can bypass in-process controls or expose data.
- Hash chaining detects many modifications but cannot prevent truncation/forking if an attacker controls the store and keys; periodic external anchoring and independent backups are future operational requirements.
- Redaction may miss novel sensitive formats; over-redaction may reduce audit usefulness.
- Policy bugs and incorrect role mapping can still produce validly recorded but unsafe decisions.
- Timing races, filesystem semantics, and platform-specific behavior require implementation testing.
- Holdout confidentiality depends on deployment-level access separation and evaluator governance.
- Simulations cannot establish the safety of future real-world integrations; those are explicitly excluded.
- The Phase 2 SQLite hash chain is unkeyed and the database owner can bypass ORM append-only hooks with direct SQL or file modification. Concurrent writers may contend on the global sequence. Sandbox checks are path-based and have a time-of-check/time-of-use window on filesystems that permit concurrent symlink changes.
- YAML policy activation currently occurs once per `YamlPolicyEngine` instance; administrators must construct a new engine to load a changed policy. Policy files are not signed, so integrity relies on deployment filesystem controls. Approval atomicity is verified for SQLite; other database dialects require their own concurrency verification.

## OWASP mapping strategy

During implementation, maintain a versioned control-to-risk mapping against relevant OWASP guidance (including OWASP Top 10 for LLM Applications and applicable API/security categories). Map each concrete threat and requirement to a control, verification artifact, owner and residual risk. Use the mapping to guide review and test design; do not claim coverage or certification based only on a category crosswalk. Reconfirm the applicable OWASP taxonomy version at that time.
