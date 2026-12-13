"""Blameless Postmortem & 5-Whys Executive Report Generator."""

from __future__ import annotations

from typing import Any, Dict, List


class PostmortemBuilder:
    """Builds structured blameless RCA & 5-Whys postmortem documents from incident records."""

    @staticmethod
    def build_five_whys(incident: Dict[str, Any]) -> List[str]:
        domain = str(incident.get("domain") or "linux_host")
        title = str(incident.get("title") or "Incident")
        if domain == "kubernetes":
            return [
                f"1. Почему возник сбой «{title}»? — Нарушилась готовность подов / сетевая связность в кластере.",
                "2. Почему поды не прошли readiness probe? — Устаревший кэш эндпоинтов или отказ политики доступа.",
                "3. Почему сбой дошёл до пользователей (HTTP 503)? — Отсутствовал автоматический retry с backoff при старте.",
                "4. Почему время локализации раньше было высоким? — Требовалась ручная корреляция kubectl, логов и метрик.",
                "5. Как предотвратить повторно? — Добавить startupProbe и подключить SentinelOps на автоматический триаж.",
            ]
        return [
            f"1. Почему возник инцидент «{title}»? — Произошло исчерпание ресурса (RAM/Disk/Connections) или остановка сервиса.",
            "2. Почему ресурс не был освобождён вовремя? — Отсутствовало жёсткое ограничение квот / ротации логов.",
            "3. Почему алерт вызвал каскадный шум? — Метрики, журналы ОС и триггеры анализировались разрозненно.",
            "4. Почему ручной фикс не был применён агентом сразу? — Политика Zero-Trust требует HITL-подтверждения человека.",
            "5. Как предотвратить повторно? — Зафиксировать лимиты systemd/journald и настроить предиктивный алерт predict_linear.",
        ]

    @classmethod
    def render_markdown(cls, incident: Dict[str, Any]) -> str:
        steps = incident.get("steps") or []
        approvals = incident.get("approvals") or []
        whys = cls.build_five_whys(incident)

        timeline_rows = []
        for idx, s in enumerate(steps, start=1):
            timeline_rows.append(
                f"| {idx} | `{s.get('created_at', '')}` | `{s.get('agent_name', '')}` | {s.get('title', '')} |"
            )
        timeline_table = "\n".join(timeline_rows) or "| 1 | — | — | Нет шагов |"

        hitl_summary = "Мутации не требовались"
        if approvals:
            ap = approvals[-1]
            hitl_summary = f"`{ap.get('command')}` — статус `{ap.get('status')}` (решение: `{ap.get('decided_by') or 'pending'}`)"

        return (
            f"# Blameless Postmortem: {incident.get('title', '')} (`{incident.get('id', '')}`)\n\n"
            f"- **Статус:** `{incident.get('status', '')}` | **Узел:** `{incident.get('target_host', 'cluster')}`\n"
            f"- **Уверенность RCA:** **{int(round(float(incident.get('confidence', 0)) * 100))}%** | "
            f"**MTTR:** `{incident.get('mttr_seconds', 0)}s`\n"
            f"- **Экономия токенов LLM:** `{incident.get('tokens_saved', 0)}` | "
            f"**Скрыто секретов:** `{incident.get('secrets_redacted', 0)}`\n"
            f"- **HITL действие:** {hitl_summary}\n\n"
            f"## Хронология работы агентов\n"
            f"| # | Время (UTC) | Агент | Действие |\n"
            f"|---|---|---|---|\n"
            f"{timeline_table}\n\n"
            f"## Анализ 5-Whys\n"
            + "\n".join(whys)
            + "\n\n## Технический отчёт RCA\n"
            + (incident.get("rca_markdown") or "")
        )
