"""Declarative SRE Playbook Engine: matches incident signatures and executes safe Read-Only MCP sequences."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

from sentinelops.mcp.protocol import MCPRegistry


@dataclass(frozen=True)
class PlaybookStep:
    tool: str
    args_template: Dict[str, Any]
    purpose: str


@dataclass(frozen=True)
class DiagnosticPlaybook:
    playbook_id: str
    title: str
    domain: str
    triggers: List[str]
    steps: List[PlaybookStep]


PLAYBOOKS: Dict[str, DiagnosticPlaybook] = {
    "PB-OOM-TRIAGE": DiagnosticPlaybook(
        "PB-OOM-TRIAGE",
        "Linux OOM Killer & RSS Leak Deep Triage",
        "linux_host",
        ["oom", "memory", "killed", "swap", "ram"],
        [
            PlaybookStep("query_metrics", {"query": "node_memory_MemAvailable_bytes", "target_host": "{host}"}, "Check available memory"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "free -m"}, "Inspect RAM & Swap"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "ps aux | head -n 15"}, "Rank top RSS consumers"),
            PlaybookStep("query_logs", {"query": "oom OR killed", "target_host": "{host}"}, "Correlate OOM Killer logs"),
        ],
    ),
    "PB-K8S-CRASHLOOP": DiagnosticPlaybook(
        "PB-K8S-CRASHLOOP",
        "Kubernetes CrashLoopBackOff & Service 503 Triage",
        "kubernetes",
        ["crashloop", "pod", "503", "readiness", "kubernetes"],
        [
            PlaybookStep("inspect_kubernetes", {"args": ["get", "pods", "-A"], "target_host": "{host}"}, "Check failing pods"),
            PlaybookStep("inspect_kubernetes", {"args": ["get", "events", "-A"], "target_host": "{host}"}, "Check warning events"),
            PlaybookStep("query_metrics", {"query": "http_requests_503_rate", "target_host": "{host}"}, "Measure HTTP 503 rate"),
            PlaybookStep("query_logs", {"query": "error OR fatal", "target_host": "{host}"}, "Fetch pod error logs"),
        ],
    ),
    "PB-DISK-PRESSURE": DiagnosticPlaybook(
        "PB-DISK-PRESSURE",
        "Filesystem Saturation & Journald Growth Triage",
        "linux_host",
        ["disk", "space", "var/log", "journal", "iowait"],
        [
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "df -h"}, "Inspect filesystem usage"),
            PlaybookStep("query_metrics", {"query": "node_filesystem_avail_bytes", "target_host": "{host}"}, "Check TSDB disk trend"),
            PlaybookStep("query_logs", {"query": "slow OR journal", "target_host": "{host}"}, "Check storage warnings"),
        ],
    ),
    "PB-DB-LOCK-STORM": DiagnosticPlaybook(
        "PB-DB-LOCK-STORM",
        "MySQL / PostgreSQL Lock Contention & Pool Exhaustion",
        "linux_host",
        ["mysql", "postgres", "lock", "connections", "1205"],
        [
            PlaybookStep("query_metrics", {"query": "mysql_global_status_threads_connected", "target_host": "{host}"}, "Check DB thread count"),
            PlaybookStep("query_logs", {"query": "lock OR connections", "target_host": "{host}"}, "Check DB lock errors"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "ss -tulpn"}, "Verify listening DB sockets"),
        ],
    ),
    "PB-CILIUM-DROP": DiagnosticPlaybook(
        "PB-CILIUM-DROP",
        "Cilium eBPF Policy Drop & Hubble Path Triage",
        "kubernetes",
        ["cilium", "hubble", "ebpf", "drop", "networkpolicy"],
        [
            PlaybookStep("query_metrics", {"query": "cilium_drop_count_total", "target_host": "{host}"}, "Check eBPF drop counters"),
            PlaybookStep("query_logs", {"query": "drop OR denied", "target_host": "{host}"}, "Inspect Hubble drop flows"),
            PlaybookStep("inspect_kubernetes", {"args": ["get", "pods", "-A"], "target_host": "{host}"}, "Inspect affected workloads"),
        ],
    ),
    "PB-COREDNS-LATENCY": DiagnosticPlaybook(
        "PB-COREDNS-LATENCY",
        "CoreDNS SERVFAIL & Upstream Resolution Triage",
        "linux_host",
        ["coredns", "dns", "servfail", "nxdomain"],
        [
            PlaybookStep("query_metrics", {"query": "coredns_dns_responses_servfail_total", "target_host": "{host}"}, "Check SERVFAIL rate"),
            PlaybookStep("query_logs", {"query": "timeout OR coredns", "target_host": "{host}"}, "Check upstream DNS errors"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "ss -tuln"}, "Confirm UDP/TCP 53 bind"),
        ],
    ),
}


class PlaybookExecutor:
    """Matches and executes safe Read-Only diagnostic playbooks via MCPRegistry."""

    @staticmethod
    def match_playbook(text: str) -> DiagnosticPlaybook:
        low = (text or "").lower()
        best_pb = PLAYBOOKS["PB-OOM-TRIAGE"]
        best_score = -1
        for pb in PLAYBOOKS.values():
            score = sum(1 for kw in pb.triggers if kw in low)
            if score > best_score:
                best_score = score
                best_pb = pb
        return best_pb

    @staticmethod
    def run_playbook(
        playbook: DiagnosticPlaybook,
        registry: MCPRegistry,
        host: str,
        incident_id: str = "",
    ) -> Dict[str, Any]:
        outputs: List[Dict[str, Any]] = []
        for step in playbook.steps:
            args = {}
            for k, v in step.args_template.items():
                args[k] = v.replace("{host}", host) if isinstance(v, str) else v
            res = registry.call_tool(step.tool, args, incident_id=incident_id, actor=f"Playbook:{playbook.playbook_id}")
            outputs.append({"tool": step.tool, "purpose": step.purpose, "ok": res["ok"], "data": res["data"]})
        return {"playbook_id": playbook.playbook_id, "title": playbook.title, "steps_run": len(outputs), "results": outputs}
