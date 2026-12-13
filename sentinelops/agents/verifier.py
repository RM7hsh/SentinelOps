"""Agent 4 (VerifierAgent): compiles structured RCA Markdown and runs post-remediation recovery checks."""

from __future__ import annotations

from typing import Any, Dict, List

from sentinelops.agents.investigator import InvestigationResult
from sentinelops.agents.planner import TriagePlan
from sentinelops.mcp.protocol import MCPRegistry


class VerifierAgent:
    """Produces verifiable RCA reports and executes read-only post-fix confirmation."""

    @staticmethod
    def build_rca_markdown(
        incident_id: str,
        title: str,
        plan: TriagePlan,
        inv: InvestigationResult,
        remediation_status: str = "Awaiting HITL Approval",
    ) -> str:
        evidence_lines = "\n".join(f"- {item}" for item in inv.evidence) if inv.evidence else "- Собрана телеметрия MCP."
        pct = int(round(inv.confidence * 100))
        return (
            f"## RCA Отчёт: {title} (`{incident_id}`)\n\n"
            f"- **Целевой узел:** `{plan.target_host or 'auto'}` | **Домен:** `{plan.domain}`\n"
            f"- **Уверенность диагноза (Confidence):** **{pct}%**\n"
            f"- **Экономия контекста LLM:** `{plan.token_budget_stats['scoped_tokens']}` токенов вместо "
            f"`{plan.token_budget_stats['baseline_tokens']}` (**-{plan.token_budget_stats['reduction_pct']}%**)\n"
            f"- **Маскировано секретов:** `{inv.secrets_redacted}` | **Вызовов MCP:** `{inv.tool_calls_count}`\n"
            f"- **Статус устранения:** `{remediation_status}`\n\n"
            f"### Корневая причина (Root Cause)\n{inv.root_cause}\n\n"
            f"### Доказательная база (Telemetry & Logs)\n{evidence_lines}\n\n"
            f"### Предложенное действие (Human-in-the-Loop)\n"
            f"`{inv.proposed_remediation or 'Только наблюдение (мутации не требуются)'}`\n\n"
            f"{inv.remediation_reason}\n"
        )

    @staticmethod
    def verify_recovery(registry: MCPRegistry, target_host: str, domain: str, incident_id: str) -> Dict[str, Any]:
        checks: List[Dict[str, Any]] = []
        m_res = registry.call_tool(
            "query_metrics",
            {"query": "up", "target_host": target_host},
            incident_id=incident_id,
            actor="VerifierAgent",
        )
        checks.append({"check": "metrics_post_fix", "ok": m_res["ok"], "data": m_res["data"]})

        l_res = registry.call_tool(
            "query_logs",
            {"query": "Started OR normalized OR 200", "target_host": target_host, "limit": 10},
            incident_id=incident_id,
            actor="VerifierAgent",
        )
        checks.append({"check": "logs_post_fix", "ok": l_res["ok"], "data": l_res["data"]})

        if domain == "kubernetes":
            k_res = registry.call_tool(
                "inspect_kubernetes",
                {"args": ["get", "pods", "-A"], "target_host": target_host},
                incident_id=incident_id,
                actor="VerifierAgent",
            )
            checks.append({"check": "k8s_post_fix", "ok": k_res["ok"], "data": k_res["data"]})

        all_ok = all(c["ok"] for c in checks)
        return {"verified": all_ok, "checks": checks}
