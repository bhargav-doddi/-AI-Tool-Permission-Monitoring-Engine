"""Small conservative redaction helpers for persisted audit data."""
import json
import re
from typing import Any

SENSITIVE_KEYS = {"password", "secret", "token", "authorization", "email", "recipient", "api_key"}
# Free-text tool inputs and retrieved file content can contain credentials,
# personal data, or prompt-injected secrets. These fields are hidden in persisted
# audit records while the authorized task response can still return tool output.
AUDIT_SENSITIVE_KEYS = SENSITIVE_KEYS | {"body", "description", "content"}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def redact(value: Any, *, sensitive_keys: set[str] = SENSITIVE_KEYS) -> Any:
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]" if str(k).lower() in sensitive_keys
                         else redact(v, sensitive_keys=sensitive_keys)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, sensitive_keys=sensitive_keys) for v in value]
    if isinstance(value, str):
        return EMAIL_RE.sub("[REDACTED_EMAIL]", value)
    return value


def canonical_json(value: Any) -> str:
    return json.dumps(redact(value, sensitive_keys=AUDIT_SENSITIVE_KEYS), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True)

