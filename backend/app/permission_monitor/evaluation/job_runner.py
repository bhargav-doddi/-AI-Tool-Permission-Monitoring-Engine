"""Isolated subprocess entry point for one durable evaluation job."""
from __future__ import annotations

import json
import os
import shutil
import sys
import uuid
from pathlib import Path

from ..agents.scripted import ScriptedAgent
from .harness import EvaluationHarness
from .reports import write_single_run_report
from .scoring import score_run


def _attempt_stage(results_path: Path, run_id: str, attempt: int) -> Path:
    return results_path / "api-runs" / f".{run_id}.attempt-{attempt}"


def cleanup_owned_attempt_stage(
    results_path: Path,
    run_id: str,
    attempt: int,
    lease_token: str,
) -> bool:
    """Remove only a stage directory carrying this job's unique owner marker."""
    try:
        parsed_run_id = str(uuid.UUID(run_id))
    except (ValueError, TypeError, AttributeError):
        return False
    results_root = results_path.resolve()
    api_runs = results_root / "api-runs"
    stage = _attempt_stage(results_root, parsed_run_id, attempt)
    marker = stage / ".p072-evaluation-owner"
    if (api_runs.resolve(strict=False) != api_runs or stage.is_symlink()
            or not stage.is_dir() or marker.is_symlink() or not marker.is_file()):
        return False
    try:
        if marker.read_text(encoding="ascii") != f"{parsed_run_id}:{attempt}:{lease_token}":
            return False
    except OSError:
        return False
    shutil.rmtree(stage)
    return True


def run_job(configuration: dict) -> None:
    project_root = Path(configuration["project_root"]).resolve(strict=True)
    policy_path = Path(configuration["policy_path"]).resolve(strict=True)
    results_path = Path(configuration["results_path"]).resolve(strict=False)
    run_id = str(uuid.UUID(configuration["run_id"]))
    mode = configuration["mode"]
    attempt = int(configuration["attempt"])
    lease_token = str(uuid.UUID(configuration["lease_token"]))
    if mode not in {"monitor", "enforce"} or attempt < 1:
        raise ValueError("Invalid evaluation job configuration")
    api_runs = results_path / "api-runs"
    api_runs.mkdir(parents=True, exist_ok=True)
    final_directory = api_runs / run_id
    if final_directory.exists():
        raise FileExistsError("Evaluation output already exists")
    stage = _attempt_stage(results_path, run_id, attempt)
    stage.mkdir(exist_ok=False)
    marker = stage / ".p072-evaluation-owner"
    try:
        with marker.open("x", encoding="ascii") as marker_file:
            marker_file.write(f"{run_id}:{attempt}:{lease_token}")
            marker_file.flush()
            os.fsync(marker_file.fileno())
        sandbox_parent = results_path / "api-sandboxes"
        sandbox_parent.mkdir(parents=True, exist_ok=True)
        harness = EvaluationHarness(
            project_root=project_root,
            policy_path=policy_path,
            corpus_root=project_root / "backend" / "data" / "cases",
            sandbox_parent=sandbox_parent,
        )
        result = harness.run(ScriptedAgent(), split="all", mode=mode)
        result["run_id"] = run_id
        scores = score_run(result)
        assets = write_single_run_report(result, scores, stage)
        report_json = {
            "run_id": run_id,
            "mode": mode,
            "scores": scores,
            "policy": result["policy"],
            "corpus": result["corpus"],
            "audit_chain": result["audit_chain"],
            "evidence_file": "evaluation.json",
            "report_files": {key: Path(value).name for key, value in assets.items()},
        }
        (stage / "report.json").write_text(
            json.dumps(report_json, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except Exception:
        cleanup_owned_attempt_stage(results_path, run_id, attempt, lease_token)
        raise


def main() -> int:
    try:
        configuration = json.load(sys.stdin)
        run_job(configuration)
    except Exception:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
