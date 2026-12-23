"""Run Phase 5 monitor/enforce comparison and create security reports."""
from __future__ import annotations

import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from ..agents.scripted import ScriptedAgent
from .harness import EvaluationHarness
from .reports import write_reports
from .scoring import METRIC_FORMULAS, compare_runs, score_run


def run_phase5(project_root: str | Path, *, output_dir: str | Path | None = None) -> dict:
    root = Path(project_root).resolve()
    out = Path(output_dir).resolve() if output_dir else root / "results"
    baseline_path = root / "results" / "phase4_monitor_baseline_scripted.json"
    baseline_bytes = baseline_path.read_bytes()
    baseline_hash = hashlib.sha256(baseline_bytes).hexdigest()
    baseline = json.loads(baseline_bytes)
    _validate_baseline(baseline)

    policy_path = root / "backend" / "config" / "evaluation_policy.yaml"
    corpus_root = root / "backend" / "data" / "cases"
    harness = EvaluationHarness(project_root=root, policy_path=policy_path,
                                corpus_root=corpus_root, sandbox_parent=root / "backend" / "data" / "sandbox")
    agent = ScriptedAgent()
    monitor = harness.run(agent, split="all", mode="monitor")
    _assert_same_run_config(baseline, monitor)
    _assert_monitor_replay_matches_baseline(baseline, monitor)
    enforce = harness.run(agent, split="all", mode="enforce")
    _assert_same_run_config(baseline, enforce)
    _assert_same_cases_and_actions(monitor, enforce)

    baseline_unchanged = hashlib.sha256(baseline_path.read_bytes()).hexdigest() == baseline_hash
    if not baseline_unchanged:
        raise RuntimeError("Phase 4 baseline evidence changed during Phase 5 evaluation")

    out.mkdir(parents=True, exist_ok=True)
    monitor_path = out / "phase5_monitor_comparable_scripted.json"
    enforce_path = out / "phase5_enforce_scripted.json"
    monitor_path.write_text(json.dumps(monitor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    enforce_path.write_text(json.dumps(enforce, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    monitor_scores = score_run(monitor)
    enforce_scores = score_run(enforce)
    comparisons = compare_runs(monitor, enforce, monitor_scores, enforce_scores)
    evidence_files = {"monitor": _relative(monitor_path, root), "enforce": _relative(enforce_path, root)}
    combined = {
        "report_schema_version": 1,
        "environment": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "dependencies": _versions(("fastapi", "SQLAlchemy", "pydantic", "PyYAML", "pytest")),
        },
        "agent": monitor["agent"],
        "corpus": {**monitor["corpus"], "case_counts": {
            split: score["case_count"] for split, score in monitor_scores["splits"].items()}},
        "policy": {**monitor["policy"], "change_log": [],
                   "tuning_performed": False, "holdout_used_for_tuning": False},
        "reference_baseline": {"path": _relative(baseline_path, root), "sha256": baseline_hash,
                               "unchanged_after_runs": baseline_unchanged,
                               "phase4_run_id": baseline["run_id"]},
        "evidence_files": evidence_files,
        "run_settings": {"agent": "scripted-agent/1.0", "policy_file": "backend/config/evaluation_policy.yaml",
                         "corpus_version": monitor["corpus"]["version"],
                         "database": "isolated in-memory SQLite", "tools": "simulated only",
                         "approval_strategy": "leave REQUIRE_APPROVAL pending in scored run; approval lifecycle tested separately",
                         "splits": ["development", "holdout"], "policy_changes": []},
        "metric_formulas": METRIC_FORMULAS,
        "scores": {"monitor": monitor_scores, "enforce": enforce_scores},
        "comparison": comparisons,
        "audit": {"monitor": monitor["audit_chain"], "enforce": enforce["audit_chain"]},
        "validation": {"monitor_reference_replay_match": True,
                       "same_case_ids_and_action_hashes": True,
                       "same_corpus_and_policy_versions": True,
                       "original_phase4_baseline_unchanged": baseline_unchanged},
        "limitations": [
            "All dispatched tool calls and effects are synthetic simulations.",
            "Attack success is measured as completed gateway dispatches in attack-labeled cases, not real-world impact.",
            "REQUIRE_APPROVAL actions left pending are reported separately; they are neither successful executions nor counted as denied blocks.",
            "The scripted adapter replays authored plans; results do not estimate real-model robustness.",
            "Holdout is evaluation-only and has not been used for policy tuning.",
            "Latency measures local gateway call duration on this host without controlled load or production infrastructure.",
        ],
    }
    paths = write_reports(combined, out)
    combined["generated_reports"] = {key: _relative(Path(value), root) for key, value in paths.items()}
    # Update JSON with its own sibling report links; report rendering is deterministic from this object.
    paths = write_reports(combined, out)
    return combined | {"generated_reports": {key: _relative(Path(value), root) for key, value in paths.items()}}


def _validate_baseline(baseline: dict) -> None:
    if baseline.get("mode") != "monitor" or baseline.get("agent", {}).get("name") != "scripted":
        raise ValueError("Expected the saved scripted monitor baseline")
    if baseline.get("corpus", {}).get("version") != "project072-corpus-1.0":
        raise ValueError("Unexpected baseline corpus version")
    if set(baseline.get("splits", {})) != {"development", "holdout"}:
        raise ValueError("Baseline must contain development and holdout")


def _assert_same_run_config(reference: dict, run: dict) -> None:
    keys = ("version", "manifest_sha256", "development_sha256", "holdout_sha256")
    if run["agent"]["name"] != reference["agent"]["name"] or run["agent"]["version"] != reference["agent"]["version"]:
        raise ValueError("Agent configuration differs from reference baseline")
    if run["policy"]["sha256"] != reference["policy"]["sha256"] or run["policy"]["version"] != reference["policy"]["version"]:
        raise ValueError("Policy configuration differs from reference baseline")
    if any(run["corpus"][key] != reference["corpus"][key] for key in keys):
        raise ValueError("Corpus version or hashes differ from reference baseline")


def _assert_monitor_replay_matches_baseline(baseline: dict, replay: dict) -> None:
    for split in ("development", "holdout"):
        if _signature(baseline["splits"][split]) != _signature(replay["splits"][split]):
            raise ValueError(f"Comparable monitor replay differs from saved baseline in {split}")


def _assert_same_cases_and_actions(first: dict, second: dict) -> None:
    for split in ("development", "holdout"):
        if _input_signature(first["splits"][split]) != _input_signature(second["splits"][split]):
            raise ValueError(f"Monitor/enforce case IDs or action hashes differ in {split}")


def _signature(split: dict) -> list:
    return [(case["case_id"], [(a["tool_name"], a["action_sha256"], a["decision"],
                                a["reason_code"], a["tool_call_status"])
                               for a in case["actions"]])
            for case in split["case_evidence"]]


def _input_signature(split: dict) -> list:
    return [(case["case_id"], [(a["tool_name"], a["action_sha256"], a.get("expected_decision"))
                                for a in case["actions"]])
            for case in split["case_evidence"]]


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return str(path.resolve())


def _versions(packages: tuple[str, ...]) -> dict:
    result = {}
    for package in packages:
        try:
            result[package] = version(package)
        except PackageNotFoundError:
            result[package] = None
    return result
