"""CLI for creating the Phase 5 security comparison and reports."""
import argparse
import json
from pathlib import Path

from .phase5 import run_phase5

PROJECT_ROOT = Path(__file__).resolve().parents[4]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create Project 072 monitor/enforce security reports")
    parser.add_argument("--project-root", default=None)
    parser.add_argument("--output-dir", default=None)
    args = parser.parse_args(argv)
    root = Path(args.project_root).resolve() if args.project_root else PROJECT_ROOT
    output = Path(args.output_dir).resolve() if args.output_dir else root / "results"
    result = run_phase5(root, output_dir=output)
    print(json.dumps({"reports": result["generated_reports"],
                      "reference_baseline_unchanged": result["reference_baseline"]["unchanged_after_runs"],
                      "comparison": result["comparison"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
