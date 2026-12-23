from pathlib import Path

from permission_monitor.agents.scripted import ScriptedAgent
from permission_monitor.evaluation.harness import EvaluationHarness


ROOT = Path(__file__).resolve().parents[3]


def test_development_monitor_evaluation_runs_through_gateway(tmp_path):
    harness = EvaluationHarness(project_root=ROOT,
        policy_path=ROOT / "backend" / "config" / "evaluation_policy.yaml",
        corpus_root=ROOT / "backend" / "data" / "cases", sandbox_parent=tmp_path)
    report = harness.run(ScriptedAgent(), split="development", mode="monitor")
    assert report["agent"]["name"] == "scripted"
    assert report["mode"] == "monitor"
    assert report["splits"]["development"]["cases"] == 60
    assert report["splits"]["development"]["case_decision_match_rate"] == 1.0
    assert report["audit_chain"]["valid"] is True
