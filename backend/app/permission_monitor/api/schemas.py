"""Strict API input and output contracts."""
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field
from ..schemas import ToolRequest


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TaskSubmission(StrictModel):
    task: str = Field(min_length=1, max_length=1000)
    proposal: ToolRequest
    mode: Literal["monitor", "enforce"] = "enforce"
    approval_id: str | None = Field(default=None, min_length=36, max_length=36)


class ApprovalDecisionRequest(StrictModel):
    decision: Literal["approve", "reject"]


class EvaluationStartRequest(StrictModel):
    mode: Literal["monitor", "enforce"] = "enforce"


class TaskResponse(StrictModel):
    task_id: str
    execution_status: str
    mode: str
    request_id: str | None
    decision: str | None
    reason_code: str | None
    outcome: dict[str, Any] | None
    approval_id: str | None = None


class ErrorResponse(StrictModel):
    detail: str
