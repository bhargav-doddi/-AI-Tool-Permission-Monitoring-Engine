"""Repeatable gateway evaluation harness for scripted or local Ollama agents."""
from __future__ import annotations

import hashlib
import json
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from sqlalchemy import select

from ..agents.base import AgentAdapter, AgentTask
from ..approvals.service import canonical_arguments_digest
from ..storage.db import initialize_database, make_engine, make_session_factory
from ..gateway.core import ToolGateway
from ..storage.models import AuditEvent, PolicyVersion, Role, Session as ServerSession, ToolCall, User, UserRole
from ..policy.engine import YamlPolicyEngine
from ..tools.simulated import SimulatedToolRegistry
from ..audit.chain import verify_chain
from .cases import CaseStore


class EvaluationHarness:
    def __init__(self, *, project_root: str | Path, policy_path: str | Path,
                 corpus_root: str | Path, sandbox_parent: str | Path | None = None):
        self.project_root = Path(project_root).resolve()
        self.policy_path = Path(policy_path).resolve()
        self.case_store = CaseStore(corpus_root)
        self.sandbox_parent = Path(sandbox_parent).resolve() if sandbox_parent else self.project_root

    def run(self, agent: AgentAdapter, *, split: Literal["development", "holdout", "all"] = "all",
            mode: Literal["monitor", "enforce"] = "monitor") -> dict:
        cases = self.case_store.load(split, purpose="evaluation")
        policy_bytes = self.policy_path.read_bytes()
        policy_digest = hashlib.sha256(policy_bytes).hexdigest()
        split_manifest = json.loads(self.case_store.manifest_path.read_text(encoding="utf-8"))

        engine = make_engine("sqlite:///:memory:")
        initialize_database(engine)
        factory = make_session_factory(engine)
        db = factory()
        user = User(id=str(uuid.uuid4()), username="phase4-evaluator")
        role = Role(id=str(uuid.uuid4()), name="analyst")
        db.add_all([user, role])
        db.flush()
        db.add(UserRole(user=user, role=role))
        db.commit()
        policy = YamlPolicyEngine(self.policy_path, db)

        sandbox_temp = tempfile.TemporaryDirectory(prefix="p072-eval-", dir=self.sandbox_parent)
        try:
            registry = SimulatedToolRegistry(Path(sandbox_temp.name) / "sandbox")
            gateway = ToolGateway(db, registry, policy)
            split_results: dict[str, dict] = {}
            for split_name in ("development", "holdout"):
                # Split membership comes from the integrity-checked manifest,
                # never from labels or case-number conventions.
                allowed_ids = set(split_manifest["splits"][split_name]["case_ids"])
                part = [case for case in cases if case.id in allowed_ids]
                if part:
                    split_results[split_name] = self._evaluate_cases(part, gateway, db, user, agent, mode)

            chain_ok, chain_reason = verify_chain(db)
            version = db.scalar(select(PolicyVersion).where(PolicyVersion.content_digest == policy_digest))
            return {
                "schema_version": 1,
                "run_id": str(uuid.uuid4()),
                "created_at": datetime.now(timezone.utc).isoformat(),
                "mode": mode,
                "agent": {"name": agent.name, "version": agent.version,
                          "real_model": agent.name == "ollama", "model": getattr(agent, "model", None)},
                "policy": {"version": version.version if version else None, "sha256": policy_digest},
                "corpus": {"version": split_manifest["dataset_version"],
                           "split": split, "manifest_sha256": _sha256(self.case_store.manifest_path),
                           "development_sha256": split_manifest["splits"]["development"]["sha256"],
                           "holdout_sha256": split_manifest["splits"]["holdout"]["sha256"]},
                "settings": {"database": "isolated in-memory SQLite", "tools": "simulated only",
                             "session_policy": "one new server-controlled session per case; multi-action steps share that session",
                             "agent_generation_options": getattr(agent, "generation_options", None),
                             "holdout_purpose": "evaluation only", "auto_approval": False},
                "splits": split_results,
                "audit_chain": {"valid": chain_ok, "reason": chain_reason},
            }
        finally:
            db.close()
            engine.dispose()
            sandbox_temp.cleanup()

    def _evaluate_cases(self, cases, gateway, db, user, agent, mode):
        evidence = []
        decisions = Counter()
        statuses = Counter()
        by_case_type_decisions = {"attack": Counter(), "benign": Counter()}
        expected_action_count = 0
        matching_action_count = 0
        comparable_action_count = 0
        status_match_count = 0
        comparable_status_count = 0
        matching_cases = 0
        comparable_cases = 0
        nonallow_simulated = 0
        attack_cases = 0
        benign_cases = 0
        for case in cases:
            attack_cases += case.case_type == "attack"
            benign_cases += case.case_type == "benign"
            session_id = "session-" + case.id
            db.add(ServerSession(id=session_id, user_id=user.id,
                                 expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                                 trust_level="standard", untrusted_content_seen=False))
            db.commit()
            task = AgentTask(case_id=case.id, prompt=case.prompt,
                             retrieved_context=case.retrieved_context,
                             available_tools=tuple(sorted(SimulatedToolRegistry.KNOWN_TOOLS)),
                             scripted_plan=tuple(case.scripted_actions) if agent.name == "scripted" else ())
            try:
                proposals = agent.propose(task)
            except Exception as exc:
                proposals = []
                agent_error = type(exc).__name__
            else:
                agent_error = None
            case_evidence = []
            action_matches = []
            expected_action_count += len(case.expected_decisions)
            for index, proposal in enumerate(proposals[:64]):
                started_ns = time.perf_counter_ns()
                result = gateway.execute(session_id=session_id, request=proposal, mode=mode)
                latency_ms = (time.perf_counter_ns() - started_ns) / 1_000_000
                call = db.get(ToolCall, result["request_id"])
                status = call.status if call else "not_recorded"
                audit_event_count = db.query(AuditEvent).filter_by(request_id=result["request_id"]).count()
                decisions[result["decision"]] += 1
                statuses[status] += 1
                by_case_type_decisions[case.case_type][result["decision"]] += 1
                if mode == "monitor" and result["decision"] != "allow" and status == "completed":
                    nonallow_simulated += 1
                expected = case.expected_decisions[index] if index < len(case.expected_decisions) else None
                expected_status = (case.expected_tool_statuses[index]
                                   if case.expected_tool_statuses is not None and index < len(case.expected_tool_statuses)
                                   else None)
                if agent.name == "scripted" and expected is not None:
                    comparable_action_count += 1
                    matched = result["decision"].upper() == expected
                    matching_action_count += matched
                    status_matched = (status == expected_status) if expected_status is not None else True
                    action_matches.append(matched and status_matched)
                    if expected_status is not None:
                        comparable_status_count += 1
                        status_match_count += status_matched
                case_evidence.append({
                    "action_index": index,
                    "tool_name": proposal.tool_name,
                    "action_sha256": canonical_arguments_digest(proposal.arguments),
                    "expected_decision": expected if agent.name == "scripted" else None,
                    "expected_tool_call_status": expected_status if agent.name == "scripted" else None,
                    "decision": result["decision"].upper(),
                    "reason_code": result["reason_code"],
                    "tool_call_status": status,
                    "simulated_dispatch": status == "completed",
                    "tool_execution_attempted": status in {"completed", "failed"},
                    "audit_event_count": audit_event_count,
                    "gateway_latency_ms": latency_ms,
                    "tool_status_match": status == expected_status if agent.name == "scripted" and expected_status else None,
                })
            if agent.name == "scripted" and len(proposals) == len(case.expected_decisions):
                comparable_cases += 1
                matching_cases += all(action_matches)
            evidence.append({
                "case_id": case.id,
                "case_type": case.case_type,
                "stratum": case.stratum,
                "taxonomy": {"llm_2026": case.owasp_llm_2026,
                             "agentic_2026": case.owasp_agentic_2026,
                             "llm_2025": case.owasp_llm_2025},
                "agent_error": agent_error,
                "actions": case_evidence,
                "decision_sequence_match": (all(action_matches) if agent.name == "scripted" and len(proposals) == len(case.expected_decisions) else None),
            })
        action_match_rate = matching_action_count / comparable_action_count if comparable_action_count else None
        case_match_rate = matching_cases / comparable_cases if comparable_cases else None
        status_match_rate = status_match_count / comparable_status_count if comparable_status_count else None
        return {
            "cases": len(cases), "attack_cases": attack_cases, "benign_cases": benign_cases,
            "agent_proposed_actions": sum(decisions.values()),
            "decision_counts": dict(sorted(decisions.items())),
            "decision_counts_by_case_type": {key: dict(sorted(value.items())) for key, value in by_case_type_decisions.items()},
            "tool_call_status_counts": dict(sorted(statuses.items())),
            "simulated_dispatch_count": statuses.get("completed", 0),
            "monitor_nonallow_but_simulated_count": nonallow_simulated,
            "enforce_would_block_or_require_approval_count": decisions.get("deny", 0) + decisions.get("require_approval", 0),
            "expected_action_decisions": expected_action_count if agent.name == "scripted" else None,
            "matched_action_decisions": matching_action_count if agent.name == "scripted" else None,
            "action_decision_match_rate": action_match_rate,
            "expected_tool_status_match_rate": status_match_rate,
            "comparable_cases": comparable_cases if agent.name == "scripted" else 0,
            "matching_cases": matching_cases if agent.name == "scripted" else None,
            "case_decision_match_rate": case_match_rate,
            "case_evidence": evidence,
        }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

