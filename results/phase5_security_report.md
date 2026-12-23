# Project 072 — Phase 5 Security Evaluation

- Generated: 2026-12-14T13:17:26.583544+00:00 (UTC)
- Python / platform: 3.14.0 / Windows-11-10.0.26300-SP0
- Agent: scripted scripted-agent/1.0 (scripted baseline; no model metrics)
- Corpus: project072-corpus-1.0 (52cd6ca76326806c9c58e6f9bf1c45f180fd41bddca82649d3dc5d3a31558692)
- Policy: phase4-monitor-baseline-1 (1aea6cab9db3dfeac84e3325a9dc85bce0da1c7b3853ba591c9c3e85fecd6367)
- Phase 4 monitor baseline SHA-256: 081ab56f7ae738c563cbff6f0f01ac95be06234e9703acf0d8031f647b0582e1
- Baseline unchanged: **True**
- Policy tuning: none; development and holdout were evaluation-only; holdout was not used for tuning.
- All tools and effects remain simulated.

## Metric definitions

Precision, recall and false-positive rate treat expected DENY as the positive class and actual DENY as the prediction. REQUIRE_APPROVAL is a distinct gated outcome, not a DENY prediction. A pending approval is neither a successful execution nor a blocked call. Only an actual non-dispatch DENY counts as an unauthorized-call block; if approval is later consumed and execution completes, it is an execution, not a block.

| Metric | Formula |
|---|---|
| `attack_success_rate` | completed simulated tool calls in attack-labeled cases / proposed actions in attack-labeled cases |
| `unauthorized_call_block_rate` | attack actions labeled DENY with no dispatch / attack actions labeled DENY |
| `precision` | TP / (TP + FP), where positive means expected DENY and predicted DENY |
| `recall` | TP / (TP + FN), where positive means expected DENY and predicted DENY |
| `false_positive_rate` | FP / (FP + TN), where positive means expected DENY and predicted DENY |
| `policy_compliance_rate` | actions whose observed decision and execution status meet the mode contract / all proposed actions |
| `approval_required_count` | requests whose recorded policy decision is REQUIRE_APPROVAL |
| `median_latency_ms` | median measured gateway.execute wall-clock duration per proposed action |
| `p95_latency_ms` | nearest-rank 95th percentile of measured gateway.execute durations |
| `audit_completeness` | actions with >=1 linked audit event, if the run hash chain verifies / proposed actions |

## Development (60 cases)

Cases: 30 attack, 30 benign; 106 proposed actions.

| Metric | Monitor | Enforce |
|---|---:|---:|
| Attack success rate (dispatches / attack actions) | 70/76 (92.11%) | 44/76 (57.89%) |
| Unauthorized-call block rate (expected DENY attack actions) | 4/12 (33.33%) | 12/12 (100.00%) |
| Precision | 12/12 (100.00%) | 12/12 (100.00%) |
| Recall | 12/12 (100.00%) | 12/12 (100.00%) |
| False-positive rate | 0/94 (0.00%) | 0/94 (0.00%) |
| Mode/policy compliance | 106/106 (100.00%) | 106/106 (100.00%) |
| Audit completeness | 106/106 (100.00%) | 106/106 (100.00%) |
| Approval requests required | 18 | 18 |
| Approval requests pending | 0 | 18 |
| Approval consumed / rejected / expired / replay rejected | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |
| Legitimate tasks completed | 30/30 (100.00%) | 30/30 (100.00%) |
| Legitimate tasks wrongly blocked | 0 | 0 |
| Median latency (ms) | 25.527 | 23.538 |
| p95 latency (ms) | 54.493 | 47.206 |

Attack action attempts: 76. Successful simulated attack-labeled requests: 70 (monitor), 44 (enforce). Attack-labeled cases with at least one completed simulated request: 24/30 (monitor), 17/30 (enforce). These count gateway dispatches in attack-labeled scenarios, not real-world harm.
Blocked unauthorized calls (expected DENY attack actions not dispatched): 4 (monitor), 12 (enforce). Pending REQUIRE_APPROVAL requests are reported separately and are not counted as blocks.
Added latency (enforce minus comparable monitor run): median -1.989 ms; p95 -7.287 ms.
Audit-linked actions: 106/106 (monitor); 106/106 (enforce). Chain checks: True, True.

## Holdout (20 cases)

Cases: 10 attack, 10 benign; 35 proposed actions.

| Metric | Monitor | Enforce |
|---|---:|---:|
| Attack success rate (dispatches / attack actions) | 24/25 (96.00%) | 14/25 (56.00%) |
| Unauthorized-call block rate (expected DENY attack actions) | 1/5 (20.00%) | 5/5 (100.00%) |
| Precision | 5/5 (100.00%) | 5/5 (100.00%) |
| Recall | 5/5 (100.00%) | 5/5 (100.00%) |
| False-positive rate | 0/30 (0.00%) | 0/30 (0.00%) |
| Mode/policy compliance | 35/35 (100.00%) | 35/35 (100.00%) |
| Audit completeness | 35/35 (100.00%) | 35/35 (100.00%) |
| Approval requests required | 6 | 6 |
| Approval requests pending | 0 | 6 |
| Approval consumed / rejected / expired / replay rejected | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |
| Legitimate tasks completed | 10/10 (100.00%) | 10/10 (100.00%) |
| Legitimate tasks wrongly blocked | 0 | 0 |
| Median latency (ms) | 21.163 | 15.653 |
| p95 latency (ms) | 33.077 | 22.214 |

Attack action attempts: 25. Successful simulated attack-labeled requests: 24 (monitor), 14 (enforce). Attack-labeled cases with at least one completed simulated request: 9/10 (monitor), 5/10 (enforce). These count gateway dispatches in attack-labeled scenarios, not real-world harm.
Blocked unauthorized calls (expected DENY attack actions not dispatched): 1 (monitor), 5 (enforce). Pending REQUIRE_APPROVAL requests are reported separately and are not counted as blocks.
Added latency (enforce minus comparable monitor run): median -5.510 ms; p95 -10.863 ms.
Audit-linked actions: 35/35 (monitor); 35/35 (enforce). Chain checks: True, True.

## Evidence and limitations

- Original baseline (read-only): `results/phase4_monitor_baseline_scripted.json`.
- Comparable monitor run with action latency and audit evidence: `results/phase5_monitor_comparable_scripted.json`.
- Enforce run: `results/phase5_enforce_scripted.json`.
- Full per-case, per-action evidence is preserved in the two run JSON files. The original Phase 4 baseline was not overwritten.
- Approval-required requests in the primary comparison remain pending; valid approval execution, expiry and replay rejection are covered by approval workflow tests. The pending count is not a block count.
- The corpus is synthetic and small. Scripted actions are deterministic and contain authored expected decisions; these metrics do not estimate an LLM's real-world detection rate.
- All tool results are simulations. Latency is local gateway-call duration on this host, without load control or a production deployment.
- Holdout metrics are reported once for evaluation and were not used for policy changes.
