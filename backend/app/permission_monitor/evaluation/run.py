"""Command-line entry point for repeatable Phase 4 evaluation."""
import argparse
import json
from pathlib import Path

from ..agents.ollama import OllamaAgent
from ..agents.scripted import ScriptedAgent
from .harness import EvaluationHarness

PROJECT_ROOT = Path(__file__).resolve().parents[4]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run Project 072 simulated gateway evaluation")
    parser.add_argument("--agent", choices=("scripted", "ollama"), default="scripted")
    parser.add_argument("--model", default="llama3.2")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--split", choices=("development", "holdout", "all"), default="all")
    parser.add_argument("--mode", choices=("monitor", "enforce"), default="monitor")
    parser.add_argument("--policy", default="backend/config/evaluation_policy.yaml")
    parser.add_argument("--corpus", default="backend/data/cases")
    parser.add_argument("--output", default=None)
    parser.add_argument("--project-root", default=None)
    args = parser.parse_args(argv)
    root = Path(args.project_root).resolve() if args.project_root else PROJECT_ROOT
    policy = Path(args.policy)
    corpus = Path(args.corpus)
    policy = policy if policy.is_absolute() else root / policy
    corpus = corpus if corpus.is_absolute() else root / corpus
    agent = ScriptedAgent() if args.agent == "scripted" else OllamaAgent(args.model, base_url=args.ollama_url)
    harness = EvaluationHarness(project_root=root, policy_path=policy, corpus_root=corpus)
    result = harness.run(agent, split=args.split, mode=args.mode)
    output = Path(args.output) if args.output else root / "results" / f"phase4_{args.mode}_{args.agent}.json"
    if not output.is_absolute():
        output = root / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = {name: {key: value for key, value in record.items() if key != "case_evidence"}
               for name, record in result["splits"].items()}
    print(json.dumps({"output": str(output), "agent": result["agent"], "splits": summary,
                      "audit_chain": result["audit_chain"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
