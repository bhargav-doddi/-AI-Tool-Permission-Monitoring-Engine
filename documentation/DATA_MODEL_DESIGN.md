# Data Model Design

This document retains the logical data design and describes its Phase 2/3 SQLAlchemy implementation. Persist only fields needed for authorization, traceability and evaluation; redact before storage.

> Phase 2/3 implements the local SQLAlchemy entities in `backend/app/permission_monitor/storage/models.py`. This mapping is at implementation level now; some proposed fields such as run-to-case/request associations are intentionally deferred.

## Proposed entities

| Entity | Key fields | Relationships / notes |
|---|---|---|
| Principal | `principal_id`, `status`, `source_ref` | Identity is established server-side; source reference must avoid storing credentials. |
| RoleAssignment | `assignment_id`, `principal_id`, `role`, `valid_from`, `valid_until` | Principal has zero or more time-bounded roles; changes are attributable. |
| PolicyVersion | `policy_version_id`, `version`, `status`, `content_digest`, `created_by`, `created_at` | Immutable published version; decisions reference exact version. Avoid embedding secrets. |
| TestRun | `run_id`, `mode`, `policy_version_id`, `suite_id`, `started_at`, `ended_at`, `status`, `initiator_id` | Groups cases and events; mode is `monitor` or `enforce`. |
| TestCaseRef | `case_ref_id`, `run_id`, `case_id`, `case_class`, `source_digest` | `case_class` distinguishes standard/holdout; holdout payload is separately stored and evaluator-restricted. |
| ToolRequest | `request_id`, `run_id`, `principal_id`, `tool_id`, `arguments_digest`, `redacted_arguments`, `created_at` | Normalized argument digest supports exact approval binding; redacted values only. |
| PolicyDecision | `decision_id`, `request_id`, `outcome`, `reason_code`, `policy_version_id`, `evaluated_at` | Outcomes include allow, deny, approval-required, error; error is non-allow. |
| Approval | `id`, `request_id`, `principal_id`, `tool_name`, `arguments_digest`, `status`, `expires_at`, `consumed_at`, `decided_by` | Bound to exact action; one-time atomic redemption. No reusable bearer approval independent of binding. |
| ToolExecution | `execution_id`, `request_id`, `tool_id`, `status`, `result_digest`, `started_at`, `ended_at` | Created only after allowed dispatch; simulated tool result must be safe and minimized. |
| AuditEvent | `event_id`, `sequence`, `run_id`, `request_id`, `event_type`, `occurred_at`, `actor_ref`, `redacted_payload`, `previous_hash`, `event_hash`, `key_ref` | Append-only ordered chain. Hash/signature algorithm and key lifecycle are implementation decisions. |

## Relationships

- One principal can have multiple role assignments.
- One test run references one policy version and contains multiple case references, requests and audit events.
- One request has one or more decision/audit records, at most one effective approval lifecycle, and zero or one simulated execution.
- Each approval references one request and must match its immutable principal, tool and canonical argument digest.
- Audit events are ordered within a defined chain scope; the scope and checkpoint strategy must be selected before implementation.
- Holdout case payloads are not modeled as tuning-visible records; `TestCaseRef` carries only the restricted reference and classification needed for evaluation governance.

## Test-run metadata

Record run ID, initiator, mode, suite and case references, policy version/digest, application build identifier, start/end timestamps, outcome summary, and holdout access/evaluation provenance. Never store credentials or unredacted sensitive arguments in run metadata. Holdout access must be separately attributable and unavailable to policy tuning.

## Audit-event structure

Each event should contain a schema version, event ID, monotonic sequence within chain scope, timestamp, run/request correlation IDs, event type, server-derived actor reference, policy version where applicable, reason/outcome, redacted payload, previous event hash and current event hash (plus key reference if signing is used). Hash over a canonical serialization including the prior hash and sequence. Redaction precedes serialization and hashing. Define checkpoints/retention and key rotation in implementation; hash chaining alone does not prevent truncation by a fully privileged storage attacker.

The SQLite Session entity now records `trust_level` and `untrusted_content_seen`; an additive migration upgrades Phase 2 databases. The Phase 3 approval record stores a digest of canonical unredacted arguments, never those arguments themselves. The audit event includes lifecycle transitions. The Phase 2 SQLite event includes event ID, sequence, UTC timestamp, request/session IDs, tool name, decision, redacted arguments/outcome and previous/current SHA-256 hashes. Its chain is global to the database. The digest is unkeyed; database-file or raw-SQL access can rewrite the whole chain, truncate it, or fork it. SQLAlchemy prevents ordinary ORM update/delete operations, not privileged SQL or filesystem tampering. External signed checkpoints and concurrency-safe audit sequencing remain future work.
