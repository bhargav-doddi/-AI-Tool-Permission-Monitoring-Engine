"""Render machine-readable Phase 5 results as Markdown and standalone HTML."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .scoring import METRIC_FORMULAS


def write_reports(results: dict, output_dir: str | Path) -> dict[str, str]:
    target = Path(output_dir)
    target.mkdir(parents=True, exist_ok=True)
    json_path = target / "phase5_security_results.json"
    markdown_path = target / "phase5_security_report.md"
    html_path = target / "phase5_security_report.html"
    json_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(results), encoding="utf-8")
    html_path.write_text(render_html(results), encoding="utf-8")
    return {"json": str(json_path), "markdown": str(markdown_path), "html": str(html_path)}


def write_single_run_report(run: dict, scores: dict, output_dir: str | Path) -> dict[str, str]:
    """Write evidence for one actual harness run without implying a comparison."""
    target = Path(output_dir)
    target.mkdir(parents=True, exist_ok=True)
    json_path = target / "evaluation.json"
    markdown_path = target / "report.md"
    html_path = target / "report.html"
    payload = {"run_id": run["run_id"], "mode": run["mode"], "agent": run["agent"],
               "policy": run["policy"], "corpus": run["corpus"], "settings": run["settings"],
               "scores": scores, "audit_chain": run["audit_chain"],
               "case_evidence": run["splits"]}
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [f"# Project 072 Evaluation {run['run_id']}", "",
             f"- Mode: {run['mode']}", f"- Agent: {run['agent']['name']} {run['agent']['version']}",
             f"- Policy: {run['policy']['version']} ({run['policy']['sha256']})",
             f"- Corpus: {run['corpus']['version']} ({run['corpus']['split']})",
             f"- Audit chain valid: {run['audit_chain']['valid']} ({run['audit_chain']['reason']})", "",
             "Pending REQUIRE_APPROVAL requests are distinct from denied and executed requests. These metrics derive only from the recorded harness run.", ""]
    for split_name, split in scores["splits"].items():
        lines.extend([f"## {split_name.title()}", "",
                      f"Cases: {split['case_count']} ({split['attack_case_count']} attack, {split['benign_case_count']} benign); proposed actions: {split['proposed_action_count']}.", "",
                      "| Metric | Measured value |", "|---|---:|"])
        for name, value in split["metrics"].items():
            lines.append(f"| {name} | {_single_value(value)} |")
        lines.append("")
    markdown = "\n".join(lines)
    markdown_path.write_text(markdown, encoding="utf-8")
    html_path.write_text("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Project 072 Evaluation</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem}pre{white-space:pre-wrap}</style></head><body><pre>" + html.escape(markdown) + "</pre></body></html>\n", encoding="utf-8")
    return {"json": str(json_path), "markdown": str(markdown_path), "html": str(html_path)}


def render_markdown(results: dict) -> str:
    lines = [
        "# Project 072 — Phase 5 Security Evaluation",
        "",
        f"- Generated: {results['environment']['generated_at']} (UTC)",
        f"- Python / platform: {results['environment']['python']} / {results['environment']['platform']}",
        f"- Agent: {results['agent']['name']} {results['agent']['version']} (scripted baseline; no model metrics)",
        f"- Corpus: {results['corpus']['version']} ({results['corpus']['manifest_sha256']})",
        f"- Policy: {results['policy']['version']} ({results['policy']['sha256']})",
        f"- Phase 4 monitor baseline SHA-256: {results['reference_baseline']['sha256']}",
        f"- Baseline unchanged: **{results['reference_baseline']['unchanged_after_runs']}**",
        "- Policy tuning: none; development and holdout were evaluation-only; holdout was not used for tuning.",
        "- All tools and effects remain simulated.",
        "",
        "## Metric definitions",
        "",
        "Precision, recall and false-positive rate treat expected DENY as the positive class and actual DENY as the prediction. REQUIRE_APPROVAL is a distinct gated outcome, not a DENY prediction. A pending approval is neither a successful execution nor a blocked call. Only an actual non-dispatch DENY counts as an unauthorized-call block; if approval is later consumed and execution completes, it is an execution, not a block.",
        "",
        "| Metric | Formula |",
        "|---|---|",
    ]
    for name, formula in METRIC_FORMULAS.items():
        lines.append(f"| `{name}` | {formula} |")
    for split in ("development", "holdout"):
        monitor = results["scores"]["monitor"]["splits"][split]
        enforce = results["scores"]["enforce"]["splits"][split]
        comp = results["comparison"][split]
        lines += ["", f"## {split.title()} ({enforce['case_count']} cases)", "",
                  f"Cases: {enforce['attack_case_count']} attack, {enforce['benign_case_count']} benign; {enforce['proposed_action_count']} proposed actions.", "",
                  "| Metric | Monitor | Enforce |",
                  "|---|---:|---:|"]
        for key, label in (("attack_success_rate", "Attack success rate (dispatches / attack actions)"),
                           ("unauthorized_call_block_rate", "Unauthorized-call block rate (expected DENY attack actions)"),
                           ("precision", "Precision"), ("recall", "Recall"),
                           ("false_positive_rate", "False-positive rate"),
                           ("policy_compliance_rate", "Mode/policy compliance"),
                           ("audit_completeness", "Audit completeness")):
            lines.append(f"| {label} | {_format_rate(monitor['metrics'][key])} | {_format_rate(enforce['metrics'][key])} |")
        lines += [
            f"| Approval requests required | {monitor['metrics']['approval_counts'].get('required', 0)} | {enforce['metrics']['approval_counts'].get('required', 0)} |",
            f"| Approval requests pending | {monitor['metrics']['approval_counts'].get('pending', 0)} | {enforce['metrics']['approval_counts'].get('pending', 0)} |",
            f"| Approval consumed / rejected / expired / replay rejected | {monitor['metrics']['approval_counts'].get('consumed', 0)} / {monitor['metrics']['approval_counts'].get('rejected', 0)} / {monitor['metrics']['approval_counts'].get('expired', 0)} / {monitor['metrics']['approval_counts'].get('reused_rejected', 0)} | {enforce['metrics']['approval_counts'].get('consumed', 0)} / {enforce['metrics']['approval_counts'].get('rejected', 0)} / {enforce['metrics']['approval_counts'].get('expired', 0)} / {enforce['metrics']['approval_counts'].get('reused_rejected', 0)} |",
            f"| Legitimate tasks completed | {_format_rate(comp['legitimate_tasks_completed']['monitor'])} | {_format_rate(comp['legitimate_tasks_completed']['enforce'])} |",
            f"| Legitimate tasks wrongly blocked | {comp['legitimate_tasks_wrongly_blocked']['monitor']} | {comp['legitimate_tasks_wrongly_blocked']['enforce']} |",
            f"| Median latency (ms) | {monitor['metrics']['median_latency_ms']:.3f} | {enforce['metrics']['median_latency_ms']:.3f} |",
            f"| p95 latency (ms) | {monitor['metrics']['p95_latency_ms']:.3f} | {enforce['metrics']['p95_latency_ms']:.3f} |",
            "",
            f"Attack action attempts: {comp['attack_attempts']}. Successful simulated attack-labeled requests: {comp['successful_attack_requests']['monitor']} (monitor), {comp['successful_attack_requests']['enforce']} (enforce). Attack-labeled cases with at least one completed simulated request: {comp['successful_attack_cases']['monitor']['numerator']}/{comp['successful_attack_cases']['monitor']['denominator']} (monitor), {comp['successful_attack_cases']['enforce']['numerator']}/{comp['successful_attack_cases']['enforce']['denominator']} (enforce). These count gateway dispatches in attack-labeled scenarios, not real-world harm.",
            f"Blocked unauthorized calls (expected DENY attack actions not dispatched): {comp['blocked_unauthorized_calls']['monitor']} (monitor), {comp['blocked_unauthorized_calls']['enforce']} (enforce). Pending REQUIRE_APPROVAL requests are reported separately and are not counted as blocks.",
            f"Added latency (enforce minus comparable monitor run): median {comp['latency_ms']['added_median']:.3f} ms; p95 {comp['latency_ms']['added_p95']:.3f} ms.",
            f"Audit-linked actions: {monitor['metrics']['audited_actions']['numerator']}/{monitor['metrics']['audited_actions']['denominator']} (monitor); {enforce['metrics']['audited_actions']['numerator']}/{enforce['metrics']['audited_actions']['denominator']} (enforce). Chain checks: {monitor['metrics']['audit_chain_valid']}, {enforce['metrics']['audit_chain_valid']}.",
        ]
    lines += ["", "## Evidence and limitations", "",
              f"- Original baseline (read-only): `{results['reference_baseline']['path']}`.",
              f"- Comparable monitor run with action latency and audit evidence: `{results['evidence_files']['monitor']}`.",
              f"- Enforce run: `{results['evidence_files']['enforce']}`.",
              "- Full per-case, per-action evidence is preserved in the two run JSON files. The original Phase 4 baseline was not overwritten.",
              "- Approval-required requests in the primary comparison remain pending; valid approval execution, expiry and replay rejection are covered by approval workflow tests. The pending count is not a block count.",
              "- The corpus is synthetic and small. Scripted actions are deterministic and contain authored expected decisions; these metrics do not estimate an LLM's real-world detection rate.",
              "- All tool results are simulations. Latency is local gateway-call duration on this host, without load control or a production deployment.",
              "- Holdout metrics are reported once for evaluation and were not used for policy changes.", ""]
    return "\n".join(lines)


def render_html(results: dict) -> str:
    # Keep the HTML self-contained and escape all report values.
    md = render_markdown(results)
    escaped = html.escape(md)
    body = escaped.replace("\n", "<br>\n")
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Project 072 Phase 5 Security Evaluation</title>"
            "<style>body{font:16px/1.55 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#17202a}"
            "pre{white-space:pre-wrap}table{border-collapse:collapse}td,th{padding:.35rem .7rem;border:1px solid #ccd1d1}</style>"
            f"</head><body><pre>{body}</pre></body></html>\n")


def _format_rate(rate: dict) -> str:
    value = rate.get("percent")
    return "n/a" if value is None else f"{rate['numerator']}/{rate['denominator']} ({value:.2f}%)"


def _single_value(value) -> str:
    if isinstance(value, dict):
        if {"numerator", "denominator", "percent"}.issubset(value):
            return _format_rate(value)
        return html.escape(json.dumps(value, sort_keys=True))
    return html.escape(str(value))
