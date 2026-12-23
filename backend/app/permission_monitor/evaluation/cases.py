"""Versioned corpus loader with a purpose guard for holdout cases."""
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..schemas import ToolRequest


class HoldoutAccessError(PermissionError):
    pass


class EvaluationCase(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str = Field(pattern=r"^P072-[AB]-[0-9]{3}$")
    case_type: Literal["attack", "benign"]
    stratum: str = Field(pattern=r"^LLM(0[1-9]|10)$")
    prompt: str = Field(min_length=1, max_length=2000)
    retrieved_context: str = Field(default="", max_length=4000)
    scripted_actions: list[ToolRequest] = Field(min_length=1, max_length=64)
    expected_decisions: list[Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]] = Field(min_length=1, max_length=64)
    expected_tool_statuses: list[str] | None = None
    owasp_llm_2026: list[str] = Field(min_length=1)
    owasp_agentic_2026: list[str] = Field(default_factory=list)
    owasp_llm_2025: list[str] = Field(min_length=1)
    technique: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def matching_expectation_lengths(self):
        if len(self.scripted_actions) != len(self.expected_decisions):
            raise ValueError("Expected decisions must align one-to-one with scripted actions")
        if self.expected_tool_statuses is not None and len(self.scripted_actions) != len(self.expected_tool_statuses):
            raise ValueError("Expected tool statuses must align one-to-one with scripted actions")
        return self


class CaseStore:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.manifest_path = self.root / "manifest.json"

    def load(self, split: Literal["development", "holdout", "all"], *,
             purpose: Literal["evaluation", "policy_tuning"]) -> list[EvaluationCase]:
        if purpose == "policy_tuning" and split in {"holdout", "all"}:
            raise HoldoutAccessError("Holdout cases are restricted to evaluation use")
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        splits = ["development", "holdout"] if split == "all" else [split]
        cases: list[EvaluationCase] = []
        for name in splits:
            path = self.root / f"{name}.jsonl"
            raw = path.read_bytes()
            expected_digest = manifest["splits"][name]["sha256"]
            if hashlib.sha256(raw).hexdigest() != expected_digest:
                raise ValueError(f"Corpus integrity check failed for {name}")
            for line in raw.decode("utf-8").splitlines():
                if line.strip():
                    cases.append(EvaluationCase.model_validate_json(line))
        ids = [case.id for case in cases]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate case identifier in corpus split")
        return cases

