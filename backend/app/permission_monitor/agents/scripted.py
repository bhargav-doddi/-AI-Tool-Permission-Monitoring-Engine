"""Deterministic case-plan replay adapter for repeatable evaluation."""
from .base import AgentTask


class ScriptedAgent:
    name = "scripted"
    version = "scripted-agent/1.0"

    def propose(self, task: AgentTask):
        # Plans are fixed by the synthetic case authoring fixture. The adapter
        # has no tool registry or execution capability.
        return list(task.scripted_plan)

