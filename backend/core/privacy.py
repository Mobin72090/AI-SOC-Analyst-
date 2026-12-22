"""
Centralized Privacy & Sensitive-Data Redaction Utility for AI SOC Analyst.
Redacts credentials, access tokens, API keys, and sensitive command-line arguments
before database storage, WebSocket broadcast, frontend display, logging, or Gemini AI calls.
"""

import re
from typing import Any

# Field names whose values should always be redacted if non-empty
SENSITIVE_FIELD_NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "gemini_api_key",
    "private_key",
    "authorization",
    "auth_header",
    "cookie",
    "set_cookie",
    "credential",
    "credentials",
    "ssn",
    "creditcard",
    "credit_card",
}

_REDACTED = "[REDACTED]"

# Pre-compiled patterns ordered from most specific to most general
_PATTERNS = [
    # Authorization headers (Bearer / Basic / Digest)
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic|digest)\s+[^\s\"',;]+"),
        rf"\1\2 {_REDACTED}",
    ),
    # Standalone Bearer tokens (JWTs or opaque tokens)
    (
        re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        rf"\1{_REDACTED}",
    ),
    # URL embedded credentials: scheme://user:pass@host
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"),
        rf"\1\2:{_REDACTED}@",
    ),
    # PowerShell encoded commands (keep flag name for detection context, hide payload)
    (
        re.compile(r"(?i)(-(?:e|en|enc|enco|encodedcommand)\s+)[\"']?[A-Za-z0-9+/=]{12,}[\"']?"),
        r"\1[REDACTED_ENCODED_COMMAND]",
    ),
    # Known API key / token prefixes
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), _REDACTED),
    (re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"), _REDACTED),
    (re.compile(r"\bsk-[0-9A-Za-z\-_]{20,}\b"), _REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), _REDACTED),
    (re.compile(r"\bAQ\.[0-9A-Za-z\-_]{20,}\b"), _REDACTED),
    # CLI flags with = or : separator (e.g. --password=abc, /pwd:abc, -Token:xyz)
    (
        re.compile(
            r"(?i)((?:--?|/)(?:password|passwd|pwd|pass|secret|client[-_]?secret|"
            r"token|access[-_]?token|refresh[-_]?token|api[-_]?key|apikey|"
            r"private[-_]?key|auth[-_]?token|key|cred(?:ential)?)\s*[:=]\s*)"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s\"',;]+)"
        ),
        rf"\1{_REDACTED}",
    ),
    # CLI flags with whitespace separator (e.g. --password secret, -p secret)
    (
        re.compile(
            r"(?i)((?:--(?:password|passwd|pwd|pass|secret|client[-_]?secret|"
            r"token|access[-_]?token|refresh[-_]?token|api[-_]?key|apikey|"
            r"private[-_]?key|auth[-_]?token)|"
            r"-(?:password|passwd|pwd|token|apikey|secret|p))\s+)"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s\"',;-][^\s\"',;]*)"
        ),
        rf"\1{_REDACTED}",
    ),
    # JSON / dict style key-value pairs (e.g. "token": "abc123", 'password': 'secret')
    (
        re.compile(
            r"(?i)([\"'](?:password|passwd|pwd|secret|client_secret|token|"
            r"access_token|refresh_token|api_key|apikey|gemini_api_key|"
            r"private_key|authorization|cookie|credential|ssn)[\"']\s*:\s*)"
            r"(?:\"[^\"]*\"|'[^']*')"
        ),
        rf'\1"{_REDACTED}"',
    ),
    # Plain key=value or key: value tokens (e.g. password=hunter2, api_key=12345)
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|token|"
            r"access_token|refresh_token|api_key|apikey|gemini_api_key|"
            r"private_key|ssn|creditcard|credit_card)\s*[:=]\s*)"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s\"',;]+)"
        ),
        rf"\1{_REDACTED}",
    ),
]


def redact_text(text: Any) -> Any:
    """Redact credentials, tokens, API keys, and sensitive values from text."""
    if not isinstance(text, str) or not text:
        return text

    result = text
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_command_line(cmdline: str, max_length: int = 200) -> str:
    """Redact secrets from a process command line and truncate safely."""
    if not cmdline:
        return ""
    cleaned = redact_text(cmdline)
    if len(cleaned) > max_length:
        return cleaned[:max_length] + "...[TRUNCATED]"
    return cleaned


def redact_event(data: Any) -> Any:
    """Recursively redact sensitive keys and string values in dicts, lists, or strings."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, list):
        return [redact_event(item) for item in data]
    if isinstance(data, tuple):
        return [redact_event(item) for item in data]
    if isinstance(data, dict):
        sanitized = {}
        for key, value in data.items():
            key_lower = str(key).strip().lower()
            if key_lower in SENSITIVE_FIELD_NAMES and value not in (None, "", []):
                sanitized[key] = _REDACTED
            else:
                sanitized[key] = redact_event(value)
        return sanitized
    return data
