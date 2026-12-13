"""Agent 1 (TriagePlanner): classifies incidents and scopes MCP domains to cut prompt tokens >90%."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from sentinelops.llm.context_budget import ContextBudgetManager, estimate_tokens
from sentinelops.mcp.protocol import MCPRegistry


@dataclass
class TriagePlan:
    domain: str
    selected_mcp_domains: List[str]
    target_host: str
    initial_hypotheses: List[str]
    token_budget_stats: Dict[str, int]


class TriagePlanner:
    """Routes incidents to minimal domain toolsets instead of loading 60k+ tokens of unused schemas."""

    @staticmethod
    def build_plan(
        title: str,
        description: str,
        target_host: str,
        registry: MCPRegistry,
    ) -> TriagePlan:
        combined = f"{title} {description} {target_host}".lower()

        selected_domains = ["observability", "runbooks"]
        hypotheses: List[str] = []
        primary_domain = "linux_host"

        if any(k in combined for k in ("k8s", "kubernetes", "pod", "crashloop", "deployment", "ingress", "503", "valkey", "cilium", "argocd")):
            primary_domain = "kubernetes"
            selected_domains.append("kubernetes")
            if any(k in combined for k in ("node", "disk", "ssh", "memory", "host")):
                selected_domains.append("linux_host")
            hypotheses = [
                "CrashLoopBackOff / failed readiness probe due to dependency unavailability (Valkey/DB)",
                "Gateway / Ingress 503 caused by zero ready endpoints or upstream timeout",
            ]
        elif any(k in combined for k in ("oom", "memory", "ram", "swap", "killed", "памят", "ingestor")):
            primary_domain = "linux_host"
            selected_domains.append("linux_host")
            hypotheses = [
                "Unbounded in-memory queue or RSS leak triggering Linux OOM Killer",
                "Insufficient memory limits or swap thrashing degrading service throughput",
            ]
        elif any(k in combined for k in ("disk", "space", "var/log", "journal", "iowait", "диск", "место")):
            primary_domain = "linux_host"
            selected_domains.append("linux_host")
            hypotheses = [
                "Unrotated systemd-journald or container logs exhausting root filesystem",
                "High disk I/O wait delaying VictoriaLogs / database writes",
            ]
        else:
            primary_domain = "linux_host"
            selected_domains.append("linux_host")
            hypotheses = [
                "Resource saturation (CPU/RAM/Disk) or failing systemd/container unit",
                "Network port reachability or upstream service degradation",
            ]

        scoped_tools = registry.list_tools(domains=selected_domains)
        # Estimate scoped system prompt + selected JSON schemas
        import json

        schema_tokens = estimate_tokens(json.dumps(scoped_tools, ensure_ascii=False))
        scoped_total = 680 + schema_tokens
        savings = ContextBudgetManager.calculate_domain_savings(len(scoped_tools), scoped_total)

        return TriagePlan(
            domain=primary_domain,
            selected_mcp_domains=selected_domains,
            target_host=target_host,
            initial_hypotheses=hypotheses,
            token_budget_stats=savings,
        )
