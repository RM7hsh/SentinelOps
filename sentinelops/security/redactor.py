"""Secret & PII Redactor: strips credentials, keys, and tokens before telemetry leaves the host."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class RedactionRule:
    name: str
    pattern: re.Pattern[str]
    replacement: str


_RULES: Tuple[RedactionRule, ...] = (
    RedactionRule(
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    RedactionRule(
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"),
        "Bearer [REDACTED:TOKEN]",
    ),
    RedactionRule(
        "telegram_bot_token",
        re.compile(r"\b\d{7,12}:[A-Za-z0-9_-]{30,50}\b"),
        "[REDACTED:TELEGRAM_TOKEN]",
    ),
    RedactionRule(
        "url_basic_auth",
        re.compile(r"((?:https?|postgres(?:ql)?|mysql|redis|valkey|amqp|mongodb)://)([^:/\s]+):([^@/\s]+)@"),
        r"\1\2:[REDACTED:PASSWORD]@",
    ),
    RedactionRule(
        "known_api_prefixes",
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|nbt_[A-Za-z0-9._-]{16,}|hvs\.[A-Za-z0-9._-]{16,}|AIza[0-9A-Za-z_-]{25,})\b"),
        "[REDACTED:API_KEY]",
    ),
    RedactionRule(
        "aws_secret_access_key",
        re.compile(r"(?im)(\b(?:AWS_SECRET_ACCESS_KEY|AZURE_CLIENT_SECRET)\s*[:=]\s*)(['\"]?)([A-Za-z0-9/+=_-]{16,})\2"),
        r"\1\2[REDACTED:SECRET]\2",
    ),
    RedactionRule(
        "kv_secret",
        re.compile(
            r"(?im)(\b(?:password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|zabbix_token|netbox_token)\b\s*[:=]\s*)(['\"]?)(?!\[REDACTED|self\.|str\(|bool\(|os\.|args\.|settings\.|Path\(|\(|f\"|\"\"|\'\')([^\s'\"\n;]{6,})\2"
        ),
        r"\1\2[REDACTED:SECRET]\2",
    ),
)


class SecretRedactor:
    """Scrubs sensitive credentials from text payloads and counts redactions."""

    @staticmethod
    def redact(text: str) -> Tuple[str, int]:
        if not text:
            return text, 0
        total = 0
        cleaned = text
        for rule in _RULES:
            cleaned, count = rule.pattern.subn(rule.replacement, cleaned)
            total += count
        return cleaned, total
