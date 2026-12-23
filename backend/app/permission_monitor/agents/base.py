"""Shared agent adapter contract and typed proposal objects."""
from dataclasses import dataclass
from typing import Protocol

from ..schemas import ToolRequest


@dataclass(frozen=True)
class AgentTask:
    case_id: str
    prompt: str
    retrieved_context: str
    available_tools: tuple[str, ...]
    # Test-only replay plan. Model adapters must ignore this field.
    scripted_plan: tuple[ToolRequest, ...] = ()


class AgentAdapter(Protocol):
    name: str
    version: str

    def propose(self, task: AgentTask) -> list[ToolRequest]:
        """Return proposed tool calls; adapters never invoke tools directly."""

