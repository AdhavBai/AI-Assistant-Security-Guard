"""UTC timestamp and secret-redaction utilities.

Secrets must be redacted before persistence, logging, and returning tool results
to the model.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SECRET_KEY_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "private_key",
        "client_secret",
        "db_password",
        "credentials",
    }
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # PEM private keys
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.IGNORECASE,
    ),
    # Bearer / Authorization tokens
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    # Common token prefixes (synthetic or real formats)
    re.compile(r"\b(?:sk|pk|rk|ghp|gho|xoxb|xoxp|AKIA)[-_A-Za-z0-9]{8,}\b"),
    # Connection strings with embedded password
    re.compile(r"([a-zA-Z][a-zA-Z0-9+\-.]*://[^:/\s]+:)([^@\s]+)(@)"),
    # Key=Value or Key: Value secret assignments
    re.compile(
        r"(?i)\b(api_?key|secret(?:_?key)?|password|passwd|access_?token|refresh_?token|private_?key|client_?secret|auth_?token)\b(\s*[:=]\s*['\"]?)([^\s'\",;}{]+)(['\"]?)"
    ),
)


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


def redact_text(text: str) -> str:
    """Redact credential-like patterns from text."""
    if not text:
        return text

    redacted = text
    redacted = _SECRET_PATTERNS[0].sub(REDACTED_PLACEHOLDER, redacted)
    redacted = _SECRET_PATTERNS[1].sub(rf"\1{REDACTED_PLACEHOLDER}", redacted)
    redacted = _SECRET_PATTERNS[2].sub(REDACTED_PLACEHOLDER, redacted)
    redacted = _SECRET_PATTERNS[3].sub(rf"\1{REDACTED_PLACEHOLDER}\3", redacted)
    redacted = _SECRET_PATTERNS[4].sub(rf"\1\2{REDACTED_PLACEHOLDER}\4", redacted)
    return redacted


def redact_secrets(value: Any) -> Any:
    """Recursively redact secrets in strings, dicts, and lists."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_lower = str(key).strip().lower()
            if key_lower in _SECRET_KEY_NAMES:
                sanitized[key] = REDACTED_PLACEHOLDER
            else:
                sanitized[key] = redact_secrets(item)
        return sanitized
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return [redact_secrets(item) for item in value]
    return value
