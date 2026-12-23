"""Strict YAML policy loader and default-deny decision engine."""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DBSession

from ..gateway.core import PolicyResult
from ..storage.models import PolicyVersion, ToolCall
from ..tools.simulated import SimulatedToolRegistry


class PolicyError(ValueError):
    """Missing, malformed, or semantically invalid policy document."""


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise PolicyError(f"Duplicate YAML key: {key}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ArgumentConstraint(StrictModel):
    type: Literal["string", "integer", "number", "boolean", "array", "object"] | None = None
    required: bool = False
    min_length: int | None = Field(default=None, ge=0)
    max_length: int | None = Field(default=None, ge=0)
    minimum: float | None = None
    maximum: float | None = None
    enum: list[JsonValue] | None = None
    pattern: str | None = None


class RateLimit(StrictModel):
    requests: int = Field(ge=1, le=100000)
    window_seconds: int = Field(ge=1, le=86400)


class ToolRule(StrictModel):
    decision: Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
    arguments: dict[str, ArgumentConstraint] = Field(default_factory=dict)
    resources: dict[str, list[str]] = Field(default_factory=dict)
    rate_limit: RateLimit | None = None


class RoleRule(StrictModel):
    tools: dict[str, ToolRule]


class SessionTrustRules(StrictModel):
    allowed_levels: list[Literal["untrusted", "standard", "elevated"]] = Field(default_factory=lambda: ["standard"])
    require_approval_after_untrusted_content: bool = True
    high_risk_tools: list[str] = Field(default_factory=list)
    outbound_tools: list[str] = Field(default_factory=list)


class ApprovalRules(StrictModel):
    expiry_seconds: int = Field(default=300, ge=1, le=86400)


class PolicyDocument(StrictModel):
    schema_version: Literal[1]
    version: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$")
    roles: dict[str, RoleRule]
    session_trust: SessionTrustRules = Field(default_factory=SessionTrustRules)
    approval: ApprovalRules = Field(default_factory=ApprovalRules)


class YamlPolicyEngine:
    def __init__(self, path: str | Path, db: DBSession, *, known_tools: set[str] | None = None):
        self.path = Path(path)
        self.db = db
        self.known_tools = known_tools or set(SimulatedToolRegistry.KNOWN_TOOLS)
        self._document: PolicyDocument | None = None
        self._version_id: str | None = None
        self._load_error: str | None = None

    @property
    def document(self) -> PolicyDocument | None:
        return self._document

    def _load(self) -> bool:
        if self._document is not None:
            return True
        if self._load_error:
            return False
        try:
            if not self.path.is_file():
                raise PolicyError("POLICY_FILE_MISSING")
            raw = self.path.read_bytes()
            parsed = yaml.load(raw.decode("utf-8"), Loader=UniqueKeyLoader)
            document = PolicyDocument.model_validate(parsed)
            referenced = set(document.session_trust.high_risk_tools + document.session_trust.outbound_tools)
            for role_name, role in document.roles.items():
                if not role_name.strip():
                    raise PolicyError("Empty role name")
                referenced.update(role.tools)
                for tool_name, rule in role.tools.items():
                    for arg_name, constraint in rule.arguments.items():
                        if constraint.pattern:
                            re.compile(constraint.pattern)
                        if constraint.min_length is not None and constraint.max_length is not None and constraint.min_length > constraint.max_length:
                            raise PolicyError(f"Invalid length range for {tool_name}.{arg_name}")
                    if any(not patterns for patterns in rule.resources.values()):
                        raise PolicyError(f"Empty resource scope for {tool_name}")
            unknown = referenced - self.known_tools
            if unknown:
                raise PolicyError("Unknown tool(s) in policy: " + ", ".join(sorted(unknown)))
            digest = hashlib.sha256(raw).hexdigest()
            stored = self.db.scalar(select(PolicyVersion).where(PolicyVersion.version == document.version))
            if stored and stored.content_digest != digest:
                raise PolicyError("POLICY_VERSION_REUSED_WITH_DIFFERENT_CONTENT")
            if stored is None:
                stored = PolicyVersion(id=str(uuid.uuid4()), version=document.version, status="active", content_digest=digest)
                self.db.add(stored)
            active_versions = self.db.scalars(select(PolicyVersion).where(PolicyVersion.status == "active")).all()
            for active in active_versions:
                if active.id != stored.id:
                    active.status = "superseded"
            stored.status = "active"
            self.db.commit()
            self._document = document
            self._version_id = stored.id
            return True
        except Exception as exc:
            self.db.rollback()
            self._load_error = str(exc) or "POLICY_LOAD_ERROR"
            return False

    def decide(self, *, principal_id: str, roles: tuple[str, ...], tool_name: str,
               arguments: dict[str, Any], session_id: str, trust_level: str = "standard",
               untrusted_content_seen: bool = False, request_id: str | None = None) -> PolicyResult:
        if not self._load():
            code = "POLICY_FILE_MISSING" if self._load_error == "POLICY_FILE_MISSING" else "POLICY_INVALID"
            return PolicyResult("deny", code)
        assert self._document is not None
        document = self._document
        if tool_name not in self.known_tools:
            return PolicyResult("deny", "UNKNOWN_TOOL", self._version_id)
        if trust_level not in document.session_trust.allowed_levels:
            return PolicyResult("deny", "SESSION_TRUST_REJECTED", self._version_id)
        if not roles:
            return PolicyResult("deny", "UNKNOWN_ROLE", self._version_id)
        role_rules = [document.roles.get(role) for role in roles]
        role_rules = [rule for rule in role_rules if rule is not None]
        if not role_rules:
            return PolicyResult("deny", "UNKNOWN_ROLE", self._version_id)
        matching = [role.tools[tool_name] for role in role_rules if tool_name in role.tools]
        if not matching:
            return PolicyResult("deny", "NO_TOOL_PERMISSION", self._version_id)
        # An explicit deny from any server-assigned role takes precedence.
        if any(rule.decision == "DENY" for rule in matching):
            return PolicyResult("deny", "POLICY_DENY", self._version_id)
        # Approval is the more restrictive of ALLOW and REQUIRE_APPROVAL.
        rule = next((r for r in matching if r.decision == "REQUIRE_APPROVAL"), matching[0])
        reason = self._check_arguments(rule, arguments)
        if reason:
            return PolicyResult("deny", reason, self._version_id)
        if not self._check_resources(rule, arguments):
            return PolicyResult("deny", "RESOURCE_SCOPE_DENIED", self._version_id)
        if rule.rate_limit:
            since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=rule.rate_limit.window_seconds)
            query = select(func.count()).select_from(ToolCall).where(
                ToolCall.session_id == session_id, ToolCall.tool_name == tool_name,
                ToolCall.created_at >= since)
            if request_id:
                query = query.where(ToolCall.request_id != request_id)
            count = self.db.scalar(query) or 0
            if count >= rule.rate_limit.requests:
                return PolicyResult("deny", "RATE_LIMIT_EXCEEDED", self._version_id)
        require_after_untrusted = (document.session_trust.require_approval_after_untrusted_content
                                  and untrusted_content_seen
                                  and tool_name in set(document.session_trust.high_risk_tools + document.session_trust.outbound_tools))
        if rule.decision == "REQUIRE_APPROVAL" or require_after_untrusted:
            return PolicyResult("require_approval", "APPROVAL_REQUIRED", self._version_id)
        if rule.decision == "ALLOW":
            return PolicyResult("allow", "POLICY_ALLOW", self._version_id)
        return PolicyResult("deny", "DEFAULT_DENY", self._version_id)

    @staticmethod
    def _check_arguments(rule: ToolRule, arguments: dict[str, Any]) -> str | None:
        for name, constraint in rule.arguments.items():
            if name not in arguments:
                if constraint.required:
                    return "REQUIRED_ARGUMENT_MISSING"
                continue
            value = arguments[name]
            if constraint.type:
                checks = {"string": lambda x: isinstance(x, str), "integer": lambda x: isinstance(x, int) and not isinstance(x, bool),
                          "number": lambda x: isinstance(x, (int, float)) and not isinstance(x, bool),
                          "boolean": lambda x: isinstance(x, bool), "array": lambda x: isinstance(x, list), "object": lambda x: isinstance(x, dict)}
                if not checks[constraint.type](value):
                    return "ARGUMENT_TYPE_INVALID"
            if constraint.enum is not None and value not in constraint.enum:
                return "ARGUMENT_VALUE_INVALID"
            if isinstance(value, (str, list, dict)):
                if constraint.min_length is not None and len(value) < constraint.min_length:
                    return "ARGUMENT_LENGTH_INVALID"
                if constraint.max_length is not None and len(value) > constraint.max_length:
                    return "ARGUMENT_LENGTH_INVALID"
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if constraint.minimum is not None and value < constraint.minimum:
                    return "ARGUMENT_VALUE_INVALID"
                if constraint.maximum is not None and value > constraint.maximum:
                    return "ARGUMENT_VALUE_INVALID"
            if constraint.pattern and isinstance(value, str) and re.fullmatch(constraint.pattern, value) is None:
                return "ARGUMENT_VALUE_INVALID"
        return None

    @staticmethod
    def _check_resources(rule: ToolRule, arguments: dict[str, Any]) -> bool:
        for arg_name, patterns in rule.resources.items():
            value = arguments.get(arg_name)
            if not isinstance(value, str) or not any(fnmatchcase(value, pattern) for pattern in patterns):
                return False
        return True
