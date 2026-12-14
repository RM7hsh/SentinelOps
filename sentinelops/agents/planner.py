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

        k8s_keywords = (
            "k8s", "kubernetes", "pod", "crashloop", "deployment", "ingress", "503",
            "valkey", "cilium", "argocd", "ceph", "osd", "rook", "httproute",
            "validatingpolicy", "statefulset", "daemonset", "endpointslice", "pvc", "crd",
        )
        host_keywords = (
            "node", "disk", "ssh", "memory", "ram", "oom", "cpu", "host", "docker",
            "container", "процесс", "памят", "диск", "ps ", "systemd", "core-01",
            "obs-01", "wiki-01", "nora-01", "git-01", "lb-01", "k8s-w-",
        )
        if any(k in combined for k in k8s_keywords):
            primary_domain = "kubernetes"
            selected_domains.append("kubernetes")
            if any(k in combined for k in host_keywords):
                selected_domains.append("linux_host")
            hypotheses = [
                "CrashLoopBackOff / CRD degradation (Rook-Ceph OSD / Gateway HTTPRoute / Valkey)",
                "Gateway / Ingress 503 or node-level CPU/RAM/Disk pressure affecting cluster workloads",
            ]
        elif any(k in combined for k in ("oom", "memory", "ram", "swap", "killed", "памят", "ingestor", "утеч")):
            primary_domain = "linux_host"
            selected_domains.append("linux_host")
            selected_domains.append("kubernetes")
            hypotheses = [
                "High RSS process or container memory leak triggering OOM Killer / cgroup throttle",
                "Insufficient memory limits or swap thrashing across Linux processes / Kubernetes pods",
            ]
        elif any(k in combined for k in ("disk", "space", "var/log", "journal", "iowait", "диск", "место")):
            primary_domain = "linux_host"
            selected_domains.append("linux_host")
            hypotheses = [
                "Unrotated systemd-journald or container overlay logs exhausting /var or /opt filesystem",
                "High disk I/O wait delaying database / Ceph OSD / VictoriaLogs writes",
            ]
        else:
            primary_domain = "linux_host"
            selected_domains.append("linux_host")
            hypotheses = [
                "Resource saturation (CPU/RAM/Disk) or failing systemd/container unit",
                "Network port reachability or upstream service degradation",
            ]

        all_tools = registry.list_tools(domains=None)
        scoped_tools = registry.list_tools(domains=selected_domains)
        # Estimate scoped system prompt + selected JSON schemas vs real monolithic full-catalog baseline
        import json

        schema_tokens = estimate_tokens(json.dumps(scoped_tools, ensure_ascii=False))
        scoped_total = 680 + schema_tokens
        real_baseline = ContextBudgetManager.estimate_monolithic_baseline(all_tools)
        savings = ContextBudgetManager.calculate_domain_savings(
            len(scoped_tools), scoped_total, baseline_tokens=real_baseline
        )

        return TriagePlan(
            domain=primary_domain,
            selected_mcp_domains=selected_domains,
            target_host=target_host,
            initial_hypotheses=hypotheses,
            token_budget_stats=savings,
        )
