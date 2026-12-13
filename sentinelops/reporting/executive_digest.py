"""SRE Shift Handover & Executive ROI Digest Generator."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from sentinelops.analytics.timeseries_math import TimeSeriesMath


class ExecutiveDigestGenerator:
    """Computes shift-handover metrics: MTTR percentiles, top noisy hosts, HITL stats, and token ROI."""

    @staticmethod
    def summarize_shift(incidents: List[Dict[str, Any]]) -> Dict[str, Any]:
        total = len(incidents)
        resolved = [i for i in incidents if i.get("status") == "resolved"]
        awaiting = [i for i in incidents if i.get("status") == "awaiting_approval"]
        mttrs = [float(i.get("mttr_seconds") or 0.0) for i in incidents if float(i.get("mttr_seconds") or 0.0) > 0]
        mttr_stats = TimeSeriesMath.summarize(mttrs)

        host_counts: Counter[str] = Counter()
        domain_counts: Counter[str] = Counter()
        total_saved = 0
        total_redacted = 0

        for inc in incidents:
            host_counts[str(inc.get("target_host") or "cluster")] += 1
            domain_counts[str(inc.get("domain") or "general")] += 1
            total_saved += int(inc.get("tokens_saved") or 0)
            total_redacted += int(inc.get("secrets_redacted") or 0)

        # Conservative estimate: manual triage averages 35 min (2100s) vs automated SentinelOps triage
        avg_auto = mttr_stats.mean if mttr_stats.count > 0 else 0.0
        engineer_minutes_saved = round(max(0.0, ((2100.0 - avg_auto) * total) / 60.0), 1) if total > 0 else 0.0

        return {
            "total_incidents": total,
            "resolved_count": len(resolved),
            "awaiting_hitl_count": len(awaiting),
            "mttr_p50_sec": mttr_stats.p50,
            "mttr_p95_sec": mttr_stats.p95,
            "tokens_saved_total": total_saved,
            "secrets_redacted_total": total_redacted,
            "estimated_engineer_minutes_saved": engineer_minutes_saved,
            "top_hosts": dict(host_counts.most_common(5)),
            "by_domain": dict(domain_counts),
        }

    @classmethod
    def render_markdown_digest(cls, incidents: List[Dict[str, Any]]) -> str:
        s = cls.summarize_shift(incidents)
        return (
            "# Сводка дежурной смены SentinelOps (Shift Handover)\n\n"
            f"- **Всего инцидентов:** {s['total_incidents']} (решено: {s['resolved_count']}, ожидает HITL: {s['awaiting_hitl_count']})\n"
            f"- **MTTR расследования:** p50 = `{s['mttr_p50_sec']}s`, p95 = `{s['mttr_p95_sec']}s`\n"
            f"- **Сэкономлено времени инженеров:** ~`{s['estimated_engineer_minutes_saved']} мин`\n"
            f"- **Экономия токенов LLM:** `{s['tokens_saved_total']}` | **Замаскировано секретов:** `{s['secrets_redacted_total']}`\n"
            f"- **Топ затронутых узлов:** `{s['top_hosts']}`\n"
        )
