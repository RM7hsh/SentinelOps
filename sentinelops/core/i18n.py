"""Bilingual RU/EN localization catalog for SentinelOps UI, CLI, and RCA reports."""

from __future__ import annotations

from typing import Dict

MESSAGES: Dict[str, Dict[str, str]] = {
    "ru": {
        "status_open": "Открыт",
        "status_investigating": "Расследование",
        "status_awaiting_approval": "Ожидает HITL",
        "status_resolved": "Решён",
        "policy_blocked": "Заблокировано политикой Zero-Trust",
        "hitl_required": "Требуется подтверждение оператора",
        "verified_ok": "Сервис восстановлен и подтверждён телеметрией",
        "secrets_masked": "Секретные данные автоматически замаскированы до отправки в LLM",
    },
    "en": {
        "status_open": "Open",
        "status_investigating": "Investigating",
        "status_awaiting_approval": "Awaiting HITL",
        "status_resolved": "Resolved",
        "policy_blocked": "Blocked by Zero-Trust Policy",
        "hitl_required": "Operator approval required (HITL)",
        "verified_ok": "Service recovery verified against live telemetry",
        "secrets_masked": "Credentials automatically redacted prior to LLM context",
    },
}


def translate(key: str, lang: str = "ru") -> str:
    bucket = MESSAGES.get(lang.lower(), MESSAGES["ru"])
    return bucket.get(key, key)
