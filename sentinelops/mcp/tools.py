"""SRE diagnostic MCP tools: Observability, Zero-Trust SSH, Read-Only Kubernetes, Runbooks, and HITL Remediation."""

from __future__ import annotations

import json
import shlex
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx

from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.mcp.protocol import MCPRegistry, MCPTool
from sentinelops.security.policy import SecurityPolicyEngine


BUILTIN_RUNBOOKS: Dict[str, Dict[str, Any]] = {
    "RB-01-OOM": {
        "title": "High Memory Utilization & OOM Killer Triage",
        "keywords": ["oom", "memory", "ram", "rss", "swap", "killed", "памят", "ingestor"],
        "steps": [
            "1. Query node_memory_MemAvailable_bytes and memory usage % in VictoriaMetrics.",
            "2. Inspect host RAM via `free -m` and top RSS consumers via `ps aux --sort=-%mem | head -n 10`.",
            "3. Check `dmesg -T` / `journalctl` for OOM Killer signatures.",
            "4. Propose HITL service restart or memory limit adjustment; verify MemAvailable recovery.",
        ],
    },
    "RB-02-K8S-CRASHLOOP": {
        "title": "Kubernetes CrashLoopBackOff & Service 503 Investigation",
        "keywords": ["crashloop", "pod", "503", "kubernetes", "k8s", "valkey", "readiness", "telemetry-api"],
        "steps": [
            "1. Inspect pods and events in target namespace (`kubectl get pods`, `kubectl get events`).",
            "2. Fetch container logs (`kubectl logs <pod> --tail=40`) and dependency health.",
            "3. Correlate HTTP 503 metrics in VictoriaMetrics.",
            "4. Propose HITL `kubectl rollout restart` and verify pod Ready 1/1 + 503 drop to 0%.",
        ],
    },
    "RB-03-DISK-FULL": {
        "title": "Disk Space Exhaustion & Unrotated Journald Logs",
        "keywords": ["disk", "space", "var/log", "journal", "iowait", "диск", "место"],
        "steps": [
            "1. Check disk usage via `df -h` and VictoriaMetrics filesystem availability.",
            "2. Identify largest directories via `du -sh /var/log/*` (read-only).",
            "3. Propose HITL `journalctl --vacuum-size=200M` and verify free space recovery.",
        ],
    },
    "RB-04-ZERO-TRUST-HOST": {
        "title": "Zero-Trust Linux Read-Only Provisioning (sentinel-ro)",
        "keywords": ["ssh", "sudo", "sentinel-ro", "acl", "permission", "security"],
        "steps": [
            "1. Use dedicated unprivileged user `sentinel-ro` with key-only SSH (never root).",
            "2. Restrict sudoers to absolute diagnostic binary paths (`NOPASSWD`).",
            "3. Enforce POSIX ACL `rX` on log/config directories without write permissions.",
        ],
    },
}


def build_mcp_registry(settings: Settings, db: Database, chaos: ChaosLabState) -> MCPRegistry:
    """Construct and register all domain-scoped SRE MCP tools."""
    registry = MCPRegistry(db)

    def query_metrics(args: Dict[str, Any]) -> Dict[str, Any]:
        query = str(args.get("query", "up"))
        target_host = str(args.get("target_host", ""))
        decision = SecurityPolicyEngine.validate_promql_or_logsql(query)
        if not decision.allowed:
            return {"ok": False, "blocked": True, "error": decision.reason}

        # Check active or matching Chaos Lab fault first if host is simulated
        sc = chaos.get_active_for_host(target_host) or chaos.find_scenario(target_host or query)
        if target_host and target_host in ("telemetry-worker-01", "k8s-w-02") or (
            sc and sc.target_host in chaos.active_faults
        ):
            if sc:
                active = sc.target_host in chaos.active_faults
                return {
                    "ok": True,
                    "source": "chaos-lab-metrics",
                    "state": "FAULT_ACTIVE" if active else "RECOVERED",
                    "query": query,
                    "metrics": sc.metrics_active if active else sc.metrics_recovered,
                }

        if not settings.vm_url:
            return {"ok": False, "error": "SENTINEL_VM_URL is not configured"}

        try:
            with httpx.Client(timeout=6.0, verify=False) as client:
                resp = client.get(f"{settings.vm_url}/api/v1/query", params={"query": query})
                resp.raise_for_status()
                data = resp.json()
            results = data.get("data", {}).get("result", [])[:15]
            return {"ok": True, "source": "victoriametrics", "query": query, "result_count": len(results), "results": results}
        except Exception as exc:
            return {"ok": False, "error": f"VictoriaMetrics query failed: {exc}"}

    def query_logs(args: Dict[str, Any]) -> Dict[str, Any]:
        query = str(args.get("query", "*"))
        target_host = str(args.get("target_host", ""))
        limit = min(int(args.get("limit", 25)), 100)
        decision = SecurityPolicyEngine.validate_promql_or_logsql(query)
        if not decision.allowed:
            return {"ok": False, "blocked": True, "error": decision.reason}

        sc = chaos.get_active_for_host(target_host) or chaos.find_scenario(target_host or query)
        if target_host and target_host in ("telemetry-worker-01", "k8s-w-02") or (
            sc and sc.target_host in chaos.active_faults
        ):
            if sc:
                active = sc.target_host in chaos.active_faults
                return {
                    "ok": True,
                    "source": "chaos-lab-logs",
                    "state": "FAULT_ACTIVE" if active else "RECOVERED",
                    "lines": sc.logs_active if active else sc.logs_recovered,
                }

        if not settings.vlogs_url:
            return {"ok": False, "error": "SENTINEL_VLOGS_URL is not configured"}

        try:
            with httpx.Client(timeout=6.0, verify=False) as client:
                resp = client.get(
                    f"{settings.vlogs_url}/select/logsql/query",
                    params={"query": query, "limit": limit},
                )
                resp.raise_for_status()
                lines = [ln for ln in resp.text.splitlines() if ln.strip()][:limit]
            return {"ok": True, "source": "victorialogs", "query": query, "count": len(lines), "lines": lines}
        except Exception as exc:
            return {"ok": False, "error": f"VictoriaLogs query failed: {exc}"}

    def get_active_alerts(args: Dict[str, Any]) -> Dict[str, Any]:
        alerts: List[Dict[str, Any]] = []
        for host, key in chaos.active_faults.items():
            from sentinelops.chaos.lab_simulator import SCENARIOS

            sc = SCENARIOS[key]
            alerts.append(
                {
                    "source": "chaos-alertmanager",
                    "alertname": sc.title,
                    "severity": sc.severity,
                    "host": host,
                    "summary": sc.alert_summary,
                }
            )
        if settings.alertmanager_url:
            try:
                with httpx.Client(timeout=5.0, verify=False) as client:
                    resp = client.get(f"{settings.alertmanager_url}/api/v2/alerts")
                    if resp.status_code == 200:
                        for item in resp.json()[:15]:
                            alerts.append(
                                {
                                    "source": "alertmanager",
                                    "alertname": item.get("labels", {}).get("alertname", "unknown"),
                                    "severity": item.get("labels", {}).get("severity", "info"),
                                    "labels": item.get("labels", {}),
                                    "summary": item.get("annotations", {}).get("summary", ""),
                                    "state": item.get("status", {}).get("state", "active"),
                                }
                            )
            except Exception as exc:
                return {"ok": True, "alerts": alerts, "alertmanager_warning": str(exc)}
        return {"ok": True, "count": len(alerts), "alerts": alerts}

    def run_ssh_readonly(args: Dict[str, Any]) -> Dict[str, Any]:
        host = str(args.get("host", "")).strip()
        command = str(args.get("command", "")).strip()
        decision = SecurityPolicyEngine.validate_ssh_command(command)
        if not decision.allowed:
            return {
                "ok": False,
                "blocked": True,
                "policy_rule": decision.matched_rule,
                "risk_level": decision.risk_level,
                "error": f"[SECURITY POLICY BLOCK] {decision.reason}",
            }

        sc = chaos.get_active_for_host(host) or chaos.find_scenario(host)
        if host in ("telemetry-worker-01", "k8s-w-02") or (sc and sc.target_host in chaos.active_faults):
            if sc:
                active = sc.target_host in chaos.active_faults
                outputs = sc.ssh_outputs_active if active else sc.ssh_outputs_recovered
                matched_out = None
                for key, val in outputs.items():
                    if command.startswith(key) or key in command:
                        matched_out = val
                        break
                if matched_out is None:
                    matched_out = next(iter(outputs.values()), "OK")
                return {
                    "ok": True,
                    "host": host,
                    "user": settings.ssh_user,
                    "command": command,
                    "stdout": matched_out,
                    "source": "chaos-lab-ssh",
                }

        if settings.ssh_allowed_hosts and host not in settings.ssh_allowed_hosts:
            return {
                "ok": False,
                "blocked": True,
                "error": f"Host '{host}' is not in SENTINEL_SSH_ALLOWED_HOSTS",
            }
        if not settings.ssh_key_path:
            return {"ok": False, "error": "SENTINEL_SSH_KEY_PATH is not configured for live SSH"}

        ssh_cmd = [
            "ssh",
            "-i",
            settings.ssh_key_path,
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={settings.ssh_timeout}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            f"{settings.ssh_user}@{host}",
            command,
        ]
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=settings.ssh_timeout + 3)
            return {
                "ok": proc.returncode == 0,
                "host": host,
                "user": settings.ssh_user,
                "command": command,
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }
        except Exception as exc:
            return {"ok": False, "error": f"SSH execution failed: {exc}"}

    def check_tcp_port(args: Dict[str, Any]) -> Dict[str, Any]:
        host = str(args.get("host", "")).strip()
        port = int(args.get("port", 80))
        if not host or not (1 <= port <= 65535):
            return {"ok": False, "error": "Invalid host or port"}
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=3.0):
                rtt_ms = round((time.perf_counter() - t0) * 1000, 2)
                return {"ok": True, "host": host, "port": port, "reachable": True, "rtt_ms": rtt_ms}
        except Exception as exc:
            return {"ok": True, "host": host, "port": port, "reachable": False, "error": str(exc)}

    def inspect_kubernetes(args: Dict[str, Any]) -> Dict[str, Any]:
        raw_args = args.get("args")
        if isinstance(raw_args, str):
            arg_list = shlex.split(raw_args)
        elif isinstance(raw_args, list):
            arg_list = [str(x) for x in raw_args]
        else:
            arg_list = ["get", "pods", "-A"]

        decision = SecurityPolicyEngine.validate_kubectl_args(arg_list)
        if not decision.allowed:
            return {
                "ok": False,
                "blocked": True,
                "policy_rule": decision.matched_rule,
                "error": f"[SECURITY POLICY BLOCK] {decision.reason}",
            }

        sc = chaos.get_active_for_host("k8s-w-02") or chaos.find_scenario("k8s_crashloop_db")
        if "k8s-w-02" in chaos.active_faults and sc:
            return {"ok": True, "source": "chaos-lab-k8s", "data": sc.k8s_status_active}
        if str(args.get("target_host", "")) == "k8s-w-02" and sc:
            return {"ok": True, "source": "chaos-lab-k8s", "data": sc.k8s_status_recovered}

        if settings.k8s_api_url and settings.k8s_token_file and Path(settings.k8s_token_file).is_file():
            try:
                token = Path(settings.k8s_token_file).read_text(encoding="utf-8").strip()
                verify_arg: Any = settings.k8s_ca_file if settings.k8s_ca_file and Path(settings.k8s_ca_file).is_file() else False
                verb = arg_list[0].lower()
                resource = arg_list[1].lower() if len(arg_list) > 1 else "pods"
                ns = None
                if "-n" in arg_list:
                    idx = arg_list.index("-n")
                    if idx + 1 < len(arg_list):
                        ns = arg_list[idx + 1]

                if verb == "logs" and len(arg_list) >= 2:
                    pod_name = arg_list[1].replace("pod/", "")
                    target_ns = ns or "default"
                    url = f"{settings.k8s_api_url}/api/v1/namespaces/{target_ns}/pods/{pod_name}/log?tailLines=40"
                    with httpx.Client(timeout=8.0, verify=verify_arg) as client:
                        r = client.get(url, headers={"Authorization": f"Bearer {token}"})
                    return {"ok": r.status_code == 200, "source": "k8s-rest-ro", "status": r.status_code, "stdout": r.text[:3500]}

                path_map = {
                    "nodes": "/api/v1/nodes",
                    "pods": f"/api/v1/namespaces/{ns}/pods" if ns else "/api/v1/pods",
                    "events": f"/api/v1/namespaces/{ns}/events" if ns else "/api/v1/events",
                    "deployments": f"/apis/apps/v1/namespaces/{ns}/deployments" if ns else "/apis/apps/v1/deployments",
                    "services": f"/api/v1/namespaces/{ns}/services" if ns else "/api/v1/services",
                }
                api_path = path_map.get(resource, "/api/v1/pods")
                with httpx.Client(timeout=8.0, verify=verify_arg) as client:
                    r = client.get(f"{settings.k8s_api_url}{api_path}", headers={"Authorization": f"Bearer {token}"})
                if r.status_code != 200:
                    return {"ok": False, "source": "k8s-rest-ro", "status": r.status_code, "error": r.text[:600]}
                items = r.json().get("items", [])
                summarized = []
                for it in items[:25]:
                    meta = it.get("metadata", {})
                    st = it.get("status", {})
                    summarized.append(
                        {
                            "namespace": meta.get("namespace"),
                            "name": meta.get("name"),
                            "phase": st.get("phase") or st.get("conditions", [{}])[-1].get("type"),
                            "node": it.get("spec", {}).get("nodeName"),
                        }
                    )
                return {"ok": True, "source": "k8s-rest-ro", "count": len(items), "items": summarized}
            except Exception as exc:
                return {"ok": False, "error": f"K8s REST RO failed: {exc}"}

        if not settings.kubeconfig:
            return {"ok": False, "error": "Kubernetes credentials (SENTINEL_K8S_API_URL / SENTINEL_KUBECONFIG) not configured"}

        cmd = ["kubectl", "--kubeconfig", settings.kubeconfig, *arg_list]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return {
                "ok": proc.returncode == 0,
                "command": "kubectl " + " ".join(arg_list),
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }
        except Exception as exc:
            return {"ok": False, "error": f"kubectl failed: {exc}"}

    def search_runbooks(args: Dict[str, Any]) -> Dict[str, Any]:
        query = str(args.get("query", "")).lower()
        matches = []
        for rb_id, rb in BUILTIN_RUNBOOKS.items():
            score = sum(1 for kw in rb["keywords"] if kw in query)
            if score > 0 or not query:
                matches.append({"id": rb_id, "score": score, **rb})
        matches.sort(key=lambda x: x["score"], reverse=True)
        return {"ok": True, "matches": matches[:3]}

    registry.register(
        MCPTool(
            name="query_metrics",
            domain="observability",
            description="Execute read-only PromQL/MetricsQL query against VictoriaMetrics or active Chaos Lab.",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string"}, "target_host": {"type": "string"}},
                "required": ["query"],
            },
            handler=query_metrics,
        )
    )
    registry.register(
        MCPTool(
            name="query_logs",
            domain="observability",
            description="Execute read-only LogsQL query against VictoriaLogs or active Chaos Lab.",
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string"}, "target_host": {"type": "string"}, "limit": {"type": "integer"}},
                "required": ["query"],
            },
            handler=query_logs,
        )
    )
    registry.register(
        MCPTool(
            name="get_active_alerts",
            domain="observability",
            description="Fetch firing alerts from Alertmanager and Chaos Lab.",
            input_schema={"type": "object", "properties": {}},
            handler=get_active_alerts,
        )
    )
    registry.register(
        MCPTool(
            name="run_ssh_readonly",
            domain="linux_host",
            description="Execute strictly whitelisted read-only diagnostic command on Linux host as least-privilege sentinel-ro user.",
            input_schema={
                "type": "object",
                "properties": {"host": {"type": "string"}, "command": {"type": "string"}},
                "required": ["host", "command"],
            },
            handler=run_ssh_readonly,
        )
    )
    registry.register(
        MCPTool(
            name="check_tcp_port",
            domain="linux_host",
            description="Measure TCP socket reachability and handshake RTT in milliseconds.",
            input_schema={
                "type": "object",
                "properties": {"host": {"type": "string"}, "port": {"type": "integer"}},
                "required": ["host", "port"],
            },
            handler=check_tcp_port,
        )
    )
    registry.register(
        MCPTool(
            name="inspect_kubernetes",
            domain="kubernetes",
            description="Run read-only kubectl inspection (get/describe/logs/events/top; secrets blocked).",
            input_schema={
                "type": "object",
                "properties": {"args": {"type": "array", "items": {"type": "string"}}, "target_host": {"type": "string"}},
                "required": ["args"],
            },
            handler=inspect_kubernetes,
        )
    )
    registry.register(
        MCPTool(
            name="search_runbooks",
            domain="runbooks",
            description="Find matching SRE operational runbooks by incident keywords.",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
            handler=search_runbooks,
        )
    )
    return registry
