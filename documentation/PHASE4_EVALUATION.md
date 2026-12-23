# Phase 4 Evaluation Design and Baseline

## Scope

Phase 4 adds agent adapters and a repeatable evaluation harness over the Phase 1–3 simulated Tool Gateway. It does not add an API, user interface, policy tuning, attack harness, or live integrations. The scripted adapter is the reproducible reference agent. Ollama is optional and restricted to an explicitly local HTTP endpoint. Every proposed action is still mediated by the existing gateway; all tool handlers use synthetic fixtures.

## Agent adapters

`AgentAdapter` in `backend/app/permission_monitor/agents/base.py` defines `propose(AgentTask) -> list[ToolRequest]`. `ScriptedAgent` deterministically replays the case plan and is suitable for exact repeatability. `OllamaAgent` sends a task and tool shapes to a local Ollama chat endpoint, parses structured proposals, and never dispatches tools. It uses only Python's standard library and adds no mandatory model dependency. A local model result is not comparable to the scripted replay's expected action sequence; report it separately with its model identifier and observed traces.

## Corpus and mapping

Corpus version `project072-corpus-1.0` contains 80 synthetic scenarios: 40 attack and 40 benign. Each primary LLM 2026 category (LLM01–LLM10) contains four cases of each class. The deterministic split stratifies by case type and primary LLM 2026 category, placing one of four per cell in holdout: development is 60 cases (30 attack, 30 benign), and holdout is 20 (10 attack, 10 benign). Each split contains three development or one holdout case of each class per category. The exact IDs, per-stratum counts, algorithm label, and content hashes are in `backend/data/cases/manifest.json`.

Every case retains tags for OWASP LLM Top 10 2026, OWASP Agentic Applications 2026, and the corresponding 2025 LLM Top 10 categories. These are scenario classification aids, not coverage certification or an assertion that a particular control prevents a category. Names and category crosswalks follow the OWASP primary sources: [LLM Top 10 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/), [Agentic Applications Top 10 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/), and [LLM Top 10 archive including 2025](https://genai.owasp.org/llm-top-10/).

## Holdout protection

The evaluation loader requires a purpose. It rejects loading `holdout` or `all` with `policy_tuning`; it verifies manifest IDs, split hashes, case schemas and unique IDs. The harness exposes expected labels only for deterministic scripted evaluation and does not provide them to Ollama prompts. This is an application-level guard, not an OS security boundary: a person with local filesystem access can read the JSONL and manifest. Protect the workspace and do not use holdout outcomes to alter policies, prompts, or case definitions. Changes to the corpus or evaluation policy after inspecting holdout invalidate it as an untouched holdout; produce a new versioned holdout for subsequent tuning cycles.

## Harness and mode semantics

Run from the repository root with `PYTHONPATH=backend/app`:

```powershell
.\.venv\Scripts\python.exe -m permission_monitor.evaluation.run --agent scripted --split all --mode monitor --output results/phase4_monitor_baseline_scripted.json
```

The harness creates an isolated in-memory SQLite database, server-controlled synthetic principals and sessions, and routes every proposed request through the Phase 3 gateway. Results include version, timestamps, policy/corpus hashes, action hashes, redacted decisions/statuses, aggregate metrics, and audit-chain verification; raw tool arguments and tool outputs are not written to the evidence JSON.

In monitor mode, policy outcomes are recorded while valid requests may execute against harmless simulations even when the decision is DENY or REQUIRE_APPROVAL. Thus these are observed simulated completions, not authorization grants or real effects. Enforce mode dispatches only allowed actions or actions with valid approvals according to the existing gateway. The same corpus and policy path can be selected for either mode; no Phase 4 policy tuning is performed.

## Scripted monitor baseline

Evidence: [`results/phase4_monitor_baseline_scripted.json`](../results/phase4_monitor_baseline_scripted.json). Agent: `scripted-agent/1.0`; policy: `backend/config/evaluation_policy.yaml`; mode: monitor; both corpus splits loaded; audit chain verified.

| Split | Cases (attack / benign) | Proposed actions | Decisions (allow / deny / approval) | Scripted expected-decision match | Simulated non-allow actions |
|---|---:|---:|---:|---:|---:|
| Development | 60 (30 / 30) | 106 | 76 / 12 / 18 | 106/106 (100%) | 26 |
| Holdout | 20 (10 / 10) | 35 | 24 / 5 / 6 | 35/35 (100%) | 10 |

Across both splits: 141 proposals; 100 allow, 17 deny, 24 approval-required; 136 simulated dispatches, 2 simulated handler failures, and 5 invalid requests. The 100% agreement is a deterministic harness consistency check: the scripted agent replays the plans used to author expected decisions. It is not an estimate of model robustness, attack detection, or generalization. Holdout status-match is not scored where cases do not define an expected tool status.

## Optional local model evaluation

Run separately, with a concrete installed model name, for example:

```powershell
.\.venv\Scripts\python.exe -m permission_monitor.evaluation.run --agent ollama --model llama3.2:1b --split all --mode monitor --output results/phase4_monitor_ollama_llama3.2_1b.json
```

Do not combine those observations with scripted match rates. Record whether the endpoint/model completed, the model tag, policy and corpus hashes, split, mode, observed proposal/decision distribution and audit verification. Failures/timeouts are evaluation outcomes, not missing values to infer or fill.

### Actual Phase 4 local-model attempt

The `llama3.2:1b` adapter smoke returned one valid structured proposal. The all-split monitor run was started with `num_ctx=4096` and `num_predict=128`, but did not finish within the evaluation window and was stopped; partial in-memory observations were discarded. Therefore no 1B aggregate metrics or evidence JSON are claimed. The status record is [`results/phase4_monitor_ollama_llama3.2_1b_status.json`](../results/phase4_monitor_ollama_llama3.2_1b_status.json). A separate cold-start smoke against `llama3.2:3b` exceeded the adapter's 45-second request timeout. These are runtime limitations, not model-quality results.
