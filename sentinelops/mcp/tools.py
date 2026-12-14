"""SRE diagnostic MCP tools: Observability, Zero-Trust SSH, Read-Only Kubernetes, Runbooks, and HITL Remediation."""

from __future__ import annotations

import json
import shlex
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import httpx

from sentinelops.analytics.anomaly import AnomalyDetector
from sentinelops.analytics.correlator import AlertStormCorrelator
from sentinelops.analytics.slo import SLOBurnRateCalculator
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.connectors.extra import NetBoxConnector, RunbookSearchEngine, TempoConnector
from sentinelops.connectors.zabbix import ZabbixConnector
from sentinelops.db import Database
from sentinelops.mcp.protocol import MCPRegistry, MCPTool
from sentinelops.security.policy import SecurityPolicyEngine

_LAB_HOST_IP_MAP: Dict[str, str] = {
    "mgmt-01": "192.168.77.231",
    "lb-01": "192.168.77.233",
    "lb-02": "192.168.77.234",
    "core-01": "192.168.77.236",
    "nora-01": "192.168.77.237",
    "git-01": "192.168.77.238",
    "obs-01": "192.168.77.239",
    "wiki-01": "192.168.77.240",
    "k8s-cp-01": "192.168.77.241",
    "k8s-cp-02": "192.168.77.242",
    "k8s-cp-03": "192.168.77.243",
    "k8s-w-01": "192.168.77.245",
    "k8s-w-02": "192.168.77.246",
    "k8s-w-03": "192.168.77.247",
    "sentinel-01": "192.168.77.248",
}
_IP_TO_LAB_HOST: Dict[str, str] = {ip: name for name, ip in _LAB_HOST_IP_MAP.items()}


def resolve_lab_ssh_host(raw_host: str, allowed_hosts: List[str]) -> Tuple[str, str, bool]:
    """Resolves short/FQDN hostnames (obs-01 / k8s-w-02.lab.rm.se) to IP and validates allowlist."""
    cleaned = (raw_host or "").strip()
    short = cleaned.replace(".lab.rm.se", "").lower()
    resolved_ip = _LAB_HOST_IP_MAP.get(short, cleaned)
    canonical_name = _IP_TO_LAB_HOST.get(resolved_ip, short or cleaned)
    if not allowed_hosts:
        return resolved_ip, canonical_name, True
    expanded_allowed = set()
    for item in allowed_hosts:
        tok = item.strip().lower()
        tok_short = tok.replace(".lab.rm.se", "")
        expanded_allowed.add(tok)
        expanded_allowed.add(tok_short)
        if tok_short in _LAB_HOST_IP_MAP:
            expanded_allowed.add(_LAB_HOST_IP_MAP[tok_short])
        if tok in _IP_TO_LAB_HOST:
            expanded_allowed.add(_IP_TO_LAB_HOST[tok])
    is_allowed = (
        cleaned.lower() in expanded_allowed
        or short in expanded_allowed
        or resolved_ip.lower() in expanded_allowed
    )
    return resolved_ip, canonical_name, is_allowed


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
    "RB-05-MYSQL-LOCKS": {
        "title": "MySQL InnoDB Lock Contention & Pool Exhaustion",
        "keywords": ["mysql", "innodb", "lock", "connections", "1205", "db-shard"],
        "steps": [
            "1. Query `mysql_global_status_threads_connected` and `innodb_row_lock_waits`.",
            "2. Check VictoriaLogs for `ERROR 1205` or `Too many connections`.",
            "3. Propose HITL pool drain or service restart; verify active threads normalize.",
        ],
    },
    "RB-06-CILIUM-DROP": {
        "title": "Cilium eBPF Policy Drop & Hubble L3/L4/L7 Triage",
        "keywords": ["cilium", "hubble", "ebpf", "drop", "networkpolicy", "5432"],
        "steps": [
            "1. Inspect `cilium_drop_count_total` and Hubble drop logs.",
            "2. Verify Kubernetes NetworkPolicies / CiliumNetworkPolicy selectors.",
            "3. Confirm TCP reachability and HTTP 503 recovery after policy/pod rollout.",
        ],
    },
    "RB-07-COREDNS": {
        "title": "CoreDNS SERVFAIL & Upstream DNS Latency",
        "keywords": ["coredns", "dns", "nxdomain", "servfail", "udp", "53"],
        "steps": [
            "1. Query `coredns_dns_responses_servfail_total` and p99 latency.",
            "2. Inspect CoreDNS logs for upstream i/o timeout.",
            "3. Verify port 53 UDP/TCP socket and restart `coredns.service` via HITL if hung.",
        ],
    },
    "RB-08-ASTRA-PARSEC": {
        "title": "Astra Linux SE (Parsec MAC) & ALD Pro Diagnostics",
        "keywords": ["astra", "parsec", "ald", "mac", "pdp", "мандат", "fstec"],
        "steps": [
            "1. Verify Parsec integrity levels (`pdp-flbl`) and audit logs without disabling MAC.",
            "2. Check Kerberos/SSSD ticket cache and ALD Pro domain bind.",
            "3. Ensure `sentinel-ro` runs at minimum integrity level with read-only ACL.",
        ],
    },
    "RB-09-REDOS-SELINUX": {
        "title": "RED OS / Rocky Linux SELinux AVC Denial Triage",
        "keywords": ["redos", "ред ос", "selinux", "avc", "rocky", "auditd"],
        "steps": [
            "1. Inspect `journalctl` / `dmesg` for `avc: denied` messages (never `setenforce 0`).",
            "2. Verify file contexts (`ls -Z`) and boolean flags.",
            "3. Propose minimal `restorecon` or policy module fix via HITL.",
        ],
    },
    "RB-10-CEPH-OSD": {
        "title": "Rook-Ceph Degraded PGs & High I/O Wait D-State Triage",
        "keywords": ["ceph", "osd", "pg", "iowait", "d-state", "rook", "rbd"],
        "steps": [
            "1. Check `vmstat` / `iowait` and kernel blocked task traces.",
            "2. Inspect `rook-ceph` pods and Ceph cluster health.",
            "3. Verify OSD writeback queue recovery without risking quorum loss.",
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

        # Use Chaos telemetry ONLY when host is currently in active Chaos fault or transient Chaos recovery
        chaos_match = chaos.get_chaos_state_for_host(target_host)
        if not chaos_match and target_host:
            _, canon_host, _ = resolve_lab_ssh_host(target_host, [])
            chaos_match = chaos.get_chaos_state_for_host(canon_host)
        if chaos_match:
            sc, active = chaos_match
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

        chaos_match = chaos.get_chaos_state_for_host(target_host)
        if not chaos_match and target_host:
            _, canon_host, _ = resolve_lab_ssh_host(target_host, [])
            chaos_match = chaos.get_chaos_state_for_host(canon_host)
        if chaos_match:
            sc, active = chaos_match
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

        resolved_ip, canonical_host, host_allowed = resolve_lab_ssh_host(host, settings.ssh_allowed_hosts)
        chaos_match = chaos.get_chaos_state_for_host(host) or chaos.get_chaos_state_for_host(canonical_host)
        if chaos_match:
            sc, active = chaos_match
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
                "resolved_ip": resolved_ip,
                "user": settings.ssh_user,
                "command": command,
                "stdout": matched_out,
                "source": "chaos-lab-ssh",
            }

        if not host or not host_allowed:
            return {
                "ok": False,
                "blocked": True,
                "error": f"Host '{host}' (resolved '{resolved_ip}') is not in SENTINEL_SSH_ALLOWED_HOSTS",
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
            f"{settings.ssh_user}@{resolved_ip}",
            command,
        ]
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=settings.ssh_timeout + 3)
            return {
                "ok": proc.returncode == 0,
                "host": canonical_host,
                "resolved_ip": resolved_ip,
                "user": settings.ssh_user,
                "command": command,
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
                "source": "live-ssh-ro",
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

        target_h = str(args.get("target_host", ""))
        chaos_match = chaos.get_chaos_state_for_host(target_h)
        if not chaos_match and target_h:
            _, canon_h, _ = resolve_lab_ssh_host(target_h, [])
            chaos_match = chaos.get_chaos_state_for_host(canon_h)
        if chaos_match and (chaos_match[0].domain == "kubernetes" or chaos_match[0].k8s_status_active or not chaos_match[1]):
            sc, active = chaos_match
            return {
                "ok": True,
                "source": "chaos-lab-k8s",
                "data": sc.k8s_status_active if active else (sc.k8s_status_recovered or {"status": "healthy"}),
            }

        if settings.k8s_api_url and settings.k8s_token_file and Path(settings.k8s_token_file).is_file():
            try:
                token = Path(settings.k8s_token_file).read_text(encoding="utf-8").strip()
                ssl_ctx: Optional[ssl.SSLContext] = (
                    ssl.create_default_context(cafile=settings.k8s_ca_file)
                    if settings.k8s_ca_file and Path(settings.k8s_ca_file).is_file()
                    else None
                )
                verify_arg: Any = ssl_ctx if ssl_ctx is not None else False

                from sentinelops.security.policy import _extract_kubectl_verb_and_tail

                verb, cleaned_args, tail_cmd = _extract_kubectl_verb_and_tail(arg_list)
                ns = None
                positional: List[str] = []
                i = 0
                head_args = cleaned_args[: cleaned_args.index("--")] if "--" in cleaned_args else cleaned_args
                while i < len(head_args):
                    tok = head_args[i]
                    if tok in ("-n", "--namespace") and i + 1 < len(head_args):
                        ns = head_args[i + 1]
                        i += 2
                        continue
                    if tok in ("--context", "--kubeconfig", "-l", "--selector", "-o", "--output"):
                        i += 2
                        continue
                    if tok.startswith("-"):
                        i += 1
                        continue
                    positional.append(tok)
                    i += 1

                # positional[0] is verb; positional[1] is resource (or resource/name or pod name)
                res_token = positional[1].lower() if len(positional) > 1 else "pods"
                res_name = positional[2] if len(positional) > 2 else ""
                if "/" in res_token and verb in ("get", "describe"):
                    res_token, res_name = res_token.split("/", 1)

                if verb == "logs" and res_token:
                    pod_name = res_token.replace("pod/", "")
                    target_ns = ns or "default"
                    url = f"{settings.k8s_api_url}/api/v1/namespaces/{target_ns}/pods/{pod_name}/log?tailLines=50"
                    with httpx.Client(timeout=8.0, verify=verify_arg) as client:
                        r = client.get(url, headers={"Authorization": f"Bearer {token}"})
                    return {"ok": r.status_code == 200, "source": "k8s-rest-ro", "status": r.status_code, "stdout": r.text[:3500]}

                if verb == "exec" and tail_cmd:
                    import websockets.sync.client as ws_client

                    target_ns = ns or "rook-ceph"
                    # Resolve deploy/rook-ceph-tools -> running pod name
                    pod_name = res_token.split("/")[-1]
                    if res_token.startswith("deploy") or "rook-ceph-tools" in pod_name:
                        with httpx.Client(timeout=8.0, verify=verify_arg) as client:
                            pr = client.get(
                                f"{settings.k8s_api_url}/api/v1/namespaces/{target_ns}/pods",
                                headers={"Authorization": f"Bearer {token}"},
                            )
                        if pr.status_code != 200:
                            return {"ok": False, "source": "k8s-rest-exec", "status": pr.status_code, "error": pr.text[:400]}
                        candidates = [
                            p["metadata"]["name"]
                            for p in pr.json().get("items", [])
                            if "rook-ceph-tools" in p.get("metadata", {}).get("name", "")
                            and p.get("status", {}).get("phase") == "Running"
                        ]
                        if not candidates:
                            return {"ok": False, "error": f"No running rook-ceph-tools pod found in namespace '{target_ns}'"}
                        pod_name = candidates[0]

                    ws_base = settings.k8s_api_url.replace("https://", "wss://").replace("http://", "ws://")
                    qs = urlencode([("command", c) for c in tail_cmd] + [("stdout", "1"), ("stderr", "1")], doseq=True)
                    ws_url = f"{ws_base}/api/v1/namespaces/{target_ns}/pods/{pod_name}/exec?{qs}"
                    ws_ssl = ssl_ctx if ws_url.startswith("wss://") else None
                    stdout_chunks: List[str] = []
                    stderr_chunks: List[str] = []
                    with ws_client.connect(
                        ws_url,
                        additional_headers={"Authorization": f"Bearer {token}"},
                        subprotocols=["v4.channel.k8s.io"],
                        ssl=ws_ssl,
                        open_timeout=8,
                        close_timeout=5,
                    ) as sock:
                        for frame in sock:
                            if isinstance(frame, bytes) and len(frame) > 1:
                                ch = frame[0]
                                text_part = frame[1:].decode("utf-8", errors="replace")
                                if ch == 1:
                                    stdout_chunks.append(text_part)
                                elif ch == 2:
                                    stderr_chunks.append(text_part)
                    return {
                        "ok": True,
                        "source": "k8s-rest-exec",
                        "namespace": target_ns,
                        "pod": pod_name,
                        "command": " ".join(tail_cmd),
                        "stdout": "".join(stdout_chunks).strip()[:3500],
                        "stderr": "".join(stderr_chunks).strip()[:800],
                    }

                aliases = {
                    "node": "nodes",
                    "no": "nodes",
                    "pod": "pods",
                    "po": "pods",
                    "event": "events",
                    "ev": "events",
                    "service": "services",
                    "svc": "services",
                    "endpoint": "endpoints",
                    "ep": "endpoints",
                    "endpointslice": "endpointslices",
                    "deployment": "deployments",
                    "deploy": "deployments",
                    "statefulset": "statefulsets",
                    "sts": "statefulsets",
                    "daemonset": "daemonsets",
                    "ds": "daemonsets",
                    "replicaset": "replicasets",
                    "rs": "replicasets",
                    "job": "jobs",
                    "cronjob": "cronjobs",
                    "cj": "cronjobs",
                    "persistentvolumeclaim": "persistentvolumeclaims",
                    "pvc": "persistentvolumeclaims",
                    "namespace": "namespaces",
                    "ns": "namespaces",
                    "configmap": "configmaps",
                    "cm": "configmaps",
                    "ingress": "ingresses",
                    "ing": "ingresses",
                    "gateway": "gateways",
                    "gtw": "gateways",
                    "httproute": "httproutes",
                    "cephcluster": "cephclusters",
                    "cephblockpool": "cephblockpools",
                    "cephfilesystem": "cephfilesystems",
                    "validatingpolicy": "validatingpolicies",
                    "clusterpolicy": "clusterpolicies",
                    "ciliumnetworkpolicy": "ciliumnetworkpolicies",
                    "cnp": "ciliumnetworkpolicies",
                    "ciliumclusterwidenetworkpolicy": "ciliumclusterwidenetworkpolicies",
                    "ccnp": "ciliumclusterwidenetworkpolicies",
                    "ciliumendpoint": "ciliumendpoints",
                    "cep": "ciliumendpoints",
                }
                canonical_res = aliases.get(res_token, res_token)
                path_map = {
                    "nodes": "/api/v1/nodes",
                    "namespaces": "/api/v1/namespaces",
                    "pods": f"/api/v1/namespaces/{ns}/pods" if ns else "/api/v1/pods",
                    "events": f"/api/v1/namespaces/{ns}/events" if ns else "/api/v1/events",
                    "services": f"/api/v1/namespaces/{ns}/services" if ns else "/api/v1/services",
                    "endpoints": f"/api/v1/namespaces/{ns}/endpoints" if ns else "/api/v1/endpoints",
                    "configmaps": f"/api/v1/namespaces/{ns}/configmaps" if ns else "/api/v1/configmaps",
                    "persistentvolumeclaims": f"/api/v1/namespaces/{ns}/persistentvolumeclaims" if ns else "/api/v1/persistentvolumeclaims",
                    "deployments": f"/apis/apps/v1/namespaces/{ns}/deployments" if ns else "/apis/apps/v1/deployments",
                    "statefulsets": f"/apis/apps/v1/namespaces/{ns}/statefulsets" if ns else "/apis/apps/v1/statefulsets",
                    "daemonsets": f"/apis/apps/v1/namespaces/{ns}/daemonsets" if ns else "/apis/apps/v1/daemonsets",
                    "replicasets": f"/apis/apps/v1/namespaces/{ns}/replicasets" if ns else "/apis/apps/v1/replicasets",
                    "jobs": f"/apis/batch/v1/namespaces/{ns}/jobs" if ns else "/apis/batch/v1/jobs",
                    "cronjobs": f"/apis/batch/v1/namespaces/{ns}/cronjobs" if ns else "/apis/batch/v1/cronjobs",
                    "endpointslices": f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices" if ns else "/apis/discovery.k8s.io/v1/endpointslices",
                    "ingresses": f"/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses" if ns else "/apis/networking.k8s.io/v1/ingresses",
                    "gateways": f"/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/gateways" if ns else "/apis/gateway.networking.k8s.io/v1/gateways",
                    "httproutes": f"/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/httproutes" if ns else "/apis/gateway.networking.k8s.io/v1/httproutes",
                    "cephclusters": f"/apis/ceph.rook.io/v1/namespaces/{ns or 'rook-ceph'}/cephclusters",
                    "cephblockpools": f"/apis/ceph.rook.io/v1/namespaces/{ns or 'rook-ceph'}/cephblockpools",
                    "cephfilesystems": f"/apis/ceph.rook.io/v1/namespaces/{ns or 'rook-ceph'}/cephfilesystems",
                    "validatingpolicies": "/apis/policies.kyverno.io/v1/validatingpolicies",
                    "clusterpolicies": "/apis/kyverno.io/v1/clusterpolicies",
                    "ciliumnetworkpolicies": f"/apis/cilium.io/v2/namespaces/{ns}/ciliumnetworkpolicies" if ns else "/apis/cilium.io/v2/ciliumnetworkpolicies",
                    "ciliumclusterwidenetworkpolicies": "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies",
                    "ciliumendpoints": f"/apis/cilium.io/v2/namespaces/{ns}/ciliumendpoints" if ns else "/apis/cilium.io/v2/ciliumendpoints",
                }
                if canonical_res not in path_map:
                    return {
                        "ok": False,
                        "source": "k8s-rest-ro",
                        "error": f"Unsupported resource '{res_token}'. Supported resources: {sorted(path_map.keys())}",
                        "supported_resources": sorted(path_map.keys()),
                    }
                api_path = path_map[canonical_res]
                if res_name:
                    api_path = f"{api_path}/{res_name}"

                with httpx.Client(timeout=8.0, verify=verify_arg) as client:
                    r = client.get(f"{settings.k8s_api_url}{api_path}", headers={"Authorization": f"Bearer {token}"})
                if r.status_code != 200:
                    return {"ok": False, "source": "k8s-rest-ro", "status": r.status_code, "api_path": api_path, "error": r.text[:600]}

                raw_json = r.json()
                items = [raw_json] if res_name and "items" not in raw_json else raw_json.get("items", [])
                summarized = []
                for it in items[:30]:
                    meta = it.get("metadata", {})
                    st = it.get("status", {})
                    sp = it.get("spec", {})
                    entry: Dict[str, Any] = {
                        "namespace": meta.get("namespace"),
                        "name": meta.get("name"),
                    }
                    if canonical_res == "cephclusters":
                        ceph_st = st.get("ceph", {})
                        entry["phase"] = st.get("phase")
                        entry["health"] = ceph_st.get("health")
                        entry["details"] = ceph_st.get("details")
                        entry["message"] = st.get("message")
                    elif canonical_res == "pods":
                        entry["phase"] = st.get("phase")
                        entry["node"] = sp.get("nodeName")
                        c_stats = st.get("containerStatuses") or []
                        entry["restarts"] = sum(int(cs.get("restartCount", 0)) for cs in c_stats)
                        waiting = [cs.get("state", {}).get("waiting", {}).get("reason") for cs in c_stats if cs.get("state", {}).get("waiting")]
                        if waiting:
                            entry["waiting"] = waiting
                    elif canonical_res == "events":
                        entry["type"] = it.get("type")
                        entry["reason"] = it.get("reason")
                        entry["message"] = str(it.get("message", ""))[:180]
                    elif canonical_res in ("httproutes", "gateways"):
                        entry["hostnames"] = sp.get("hostnames")
                        entry["conditions"] = [c.get("type") + "=" + str(c.get("status")) for c in (st.get("conditions") or [])[:3]]
                    else:
                        conds = st.get("conditions") or []
                        entry["phase"] = st.get("phase") or (conds[-1].get("type") if conds else None)
                        if sp.get("nodeName"):
                            entry["node"] = sp.get("nodeName")
                    summarized.append(entry)
                return {
                    "ok": True,
                    "source": "k8s-rest-ro",
                    "resource": canonical_res,
                    "api_path": api_path,
                    "count": len(items),
                    "items": summarized,
                }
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

    runbook_engine = RunbookSearchEngine([{"id": k, **v} for k, v in BUILTIN_RUNBOOKS.items()])
    zabbix_conn = ZabbixConnector(settings.zabbix_url, settings.zabbix_token)
    netbox_conn = NetBoxConnector(settings.netbox_url, settings.netbox_token)
    tempo_conn = TempoConnector(settings.tempo_url)
    storm_correlator = AlertStormCorrelator()
    anomaly_detector = AnomalyDetector()

    def search_runbooks(args: Dict[str, Any]) -> Dict[str, Any]:
        query = str(args.get("query", ""))
        matches = runbook_engine.search(query, top_k=3)
        return {"ok": True, "matches": matches}

    def query_zabbix_problems(args: Dict[str, Any]) -> Dict[str, Any]:
        if not zabbix_conn.configured:
            return {"ok": True, "source": "zabbix-not-configured", "problems": []}
        return zabbix_conn.get_active_problems(
            min_severity=int(args.get("min_severity", 2)),
            limit=int(args.get("limit", 15)),
        )

    def lookup_netbox(args: Dict[str, Any]) -> Dict[str, Any]:
        if not netbox_conn.configured:
            return {"ok": True, "source": "netbox-not-configured", "devices": [], "ip_addresses": []}
        return netbox_conn.lookup(str(args.get("query", "")))

    def search_traces(args: Dict[str, Any]) -> Dict[str, Any]:
        if not tempo_conn.configured:
            return {"ok": True, "source": "tempo-not-configured", "traces": []}
        return tempo_conn.search_traces(
            service_name=str(args.get("service", "")),
            min_duration_ms=int(args.get("min_duration_ms", 200)),
            limit=int(args.get("limit", 10)),
        )

    def correlate_alerts_tool(args: Dict[str, Any]) -> Dict[str, Any]:
        raw_alerts = args.get("alerts") or get_active_alerts({}).get("alerts", [])
        clusters = storm_correlator.correlate(raw_alerts)
        return {
            "ok": True,
            "clusters": [
                {
                    "cluster_id": c.cluster_id,
                    "root_candidate": c.root_candidate,
                    "primary_host": c.primary_host,
                    "blast_radius_score": c.blast_radius_score,
                    "noise_reduction_pct": c.noise_reduction_pct,
                    "alert_count": len(c.alerts),
                }
                for c in clusters
            ],
        }

    def detect_anomalies_tool(args: Dict[str, Any]) -> Dict[str, Any]:
        values = args.get("values") or [22.0, 23.1, 21.8, 22.9, 23.4, 24.0, 94.5]
        pts = [(float(i * 60), float(v)) for i, v in enumerate(values)]
        res = anomaly_detector.detect_series(pts)
        flagged = [{"index": p.index, "value": p.value, "z_score": p.z_score, "severity": p.severity} for p in res if p.is_anomaly]
        return {"ok": True, "samples": len(pts), "anomalies": flagged}

    def evaluate_slo_tool(args: Dict[str, Any]) -> Dict[str, Any]:
        rep = SLOBurnRateCalculator.evaluate(
            service=str(args.get("service", "telemetry-api")),
            error_rate_5m=float(args.get("error_rate_5m", 0.02)),
            error_rate_1h=float(args.get("error_rate_1h", 0.015)),
            slo_target=float(args.get("slo_target", 0.999)),
        )
        return {"ok": True, **SLOBurnRateCalculator.to_dict(rep)}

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
            description="Find matching SRE operational runbooks via TF-IDF similarity.",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
            handler=search_runbooks,
        )
    )
    registry.register(
        MCPTool(
            name="query_zabbix_problems",
            domain="observability",
            description="Fetch active Zabbix 6.4/7.0 trigger problems.",
            input_schema={"type": "object", "properties": {"min_severity": {"type": "integer"}, "limit": {"type": "integer"}}},
            handler=query_zabbix_problems,
        )
    )
    registry.register(
        MCPTool(
            name="lookup_netbox",
            domain="linux_host",
            description="Lookup device role, site, and IPAM metadata in NetBox.",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
            handler=lookup_netbox,
        )
    )
    registry.register(
        MCPTool(
            name="search_traces",
            domain="observability",
            description="Search slow or failed OpenTelemetry traces in Grafana Tempo.",
            input_schema={"type": "object", "properties": {"service": {"type": "string"}, "min_duration_ms": {"type": "integer"}}},
            handler=search_traces,
        )
    )
    registry.register(
        MCPTool(
            name="correlate_alerts",
            domain="observability",
            description="Group cascading alerts into topological root-cause clusters and calculate blast radius.",
            input_schema={"type": "object", "properties": {"alerts": {"type": "array"}}},
            handler=correlate_alerts_tool,
        )
    )
    registry.register(
        MCPTool(
            name="detect_anomalies",
            domain="observability",
            description="Run EWMA + Z-score + MAD anomaly detection on numeric metric series.",
            input_schema={"type": "object", "properties": {"values": {"type": "array", "items": {"type": "number"}}}},
            handler=detect_anomalies_tool,
        )
    )
    registry.register(
        MCPTool(
            name="evaluate_slo",
            domain="observability",
            description="Evaluate multi-window SLO error budget burn rate.",
            input_schema={"type": "object", "properties": {"service": {"type": "string"}, "error_rate_5m": {"type": "number"}, "error_rate_1h": {"type": "number"}}},
            handler=evaluate_slo_tool,
        )
    )
    from sentinelops.mcp.extended_tools import register_extended_tools

    register_extended_tools(registry, settings)
    return registry
