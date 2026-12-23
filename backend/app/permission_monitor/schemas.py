"""Validated gateway request/response contracts."""
from typing import Annotated, Any
from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints

ToolName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,79}$")]


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: ToolName
    arguments: dict[str, JsonValue] = Field(max_length=32)


class ToolResult(BaseModel):
    request_id: str
    decision: str
    outcome: dict[str, Any]

