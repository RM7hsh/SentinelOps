"""Deep Read-Only Kubernetes diagnostic analyzers (Nodes, Pods, Events, Workloads)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class PodDiagnostic:
    namespace: str
    name: str
    node: str
    phase: str
    ready_containers: int
    total_containers: int
    restarts: int
    waiting_reason: str
    last_termination_reason: str
    healthy: bool


@dataclass(frozen=True)
class NodeDiagnostic:
    name: str
    ready: bool
    memory_pressure: bool
    disk_pressure: bool
    pid_pressure: bool
    kubelet_version: str
    internal_ip: str


class KubernetesDeepAnalyzer:
    """Pure-Python analyzer for Kubernetes API JSON responses."""

    @staticmethod
    def analyze_pods(pod_list_json: Dict[str, Any]) -> Dict[str, Any]:
        items = pod_list_json.get("items") or []
        diagnostics: List[PodDiagnostic] = []
        unhealthy: List[Dict[str, Any]] = []

        for item in items:
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            c_statuses = status.get("containerStatuses") or []

            total_c = len(c_statuses) or len(spec.get("containers") or [])
            ready_c = sum(1 for c in c_statuses if c.get("ready"))
            restarts = sum(int(c.get("restartCount") or 0) for c in c_statuses)

            waiting_reason = ""
            last_term = ""
            for c in c_statuses:
                st = c.get("state") or {}
                if "waiting" in st:
                    waiting_reason = str(st["waiting"].get("reason") or "")
                ls = c.get("lastState") or {}
                if "terminated" in ls:
                    last_term = str(ls["terminated"].get("reason") or "")

            phase = str(status.get("phase") or "Unknown")
            is_healthy = phase == "Succeeded" or (phase == "Running" and ready_c == total_c and not waiting_reason)

            diag = PodDiagnostic(
                namespace=str(meta.get("namespace") or "default"),
                name=str(meta.get("name") or "unknown"),
                node=str(spec.get("nodeName") or ""),
                phase=phase,
                ready_containers=ready_c,
                total_containers=total_c,
                restarts=restarts,
                waiting_reason=waiting_reason,
                last_termination_reason=last_term,
                healthy=is_healthy,
            )
            diagnostics.append(diag)
            if not is_healthy or restarts >= 3:
                unhealthy.append(
                    {
                        "namespace": diag.namespace,
                        "name": diag.name,
                        "node": diag.node,
                        "phase": diag.phase,
                        "ready": f"{diag.ready_containers}/{diag.total_containers}",
                        "restarts": diag.restarts,
                        "waiting_reason": diag.waiting_reason,
                        "last_termination": diag.last_termination_reason,
                    }
                )

        return {
            "total_pods": len(diagnostics),
            "healthy_pods": sum(1 for d in diagnostics if d.healthy),
            "unhealthy_count": len(unhealthy),
            "unhealthy_pods": unhealthy[:25],
        }

    @staticmethod
    def analyze_nodes(node_list_json: Dict[str, Any]) -> Dict[str, Any]:
        items = node_list_json.get("items") or []
        nodes: List[Dict[str, Any]] = []
        pressured: List[str] = []

        for item in items:
            meta = item.get("metadata") or {}
            status = item.get("status") or {}
            conds = {c.get("type"): c.get("status") for c in (status.get("conditions") or [])}
            addrs = {a.get("type"): a.get("address") for a in (status.get("addresses") or [])}
            info = status.get("nodeInfo") or {}

            ready = conds.get("Ready") == "True"
            mem_p = conds.get("MemoryPressure") == "True"
            disk_p = conds.get("DiskPressure") == "True"
            pid_p = conds.get("PIDPressure") == "True"

            name = str(meta.get("name") or "unknown")
            if not ready or mem_p or disk_p or pid_p:
                pressured.append(name)

            nodes.append(
                {
                    "name": name,
                    "ready": ready,
                    "memory_pressure": mem_p,
                    "disk_pressure": disk_p,
                    "pid_pressure": pid_p,
                    "kubelet": info.get("kubeletVersion", ""),
                    "ip": addrs.get("InternalIP", ""),
                }
            )

        return {
            "total_nodes": len(nodes),
            "ready_nodes": sum(1 for n in nodes if n["ready"]),
            "pressured_nodes": pressured,
            "nodes": nodes,
        }

    @staticmethod
    def analyze_events(events_json: Dict[str, Any]) -> Dict[str, Any]:
        items = events_json.get("items") or []
        warnings: List[Dict[str, Any]] = []
        for ev in items:
            if str(ev.get("type") or "").lower() == "warning":
                inv = ev.get("involvedObject") or {}
                warnings.append(
                    {
                        "namespace": (ev.get("metadata") or {}).get("namespace", ""),
                        "kind": inv.get("kind", ""),
                        "name": inv.get("name", ""),
                        "reason": ev.get("reason", ""),
                        "count": int(ev.get("count") or 1),
                        "message": str(ev.get("message") or "")[:240],
                    }
                )
        warnings.sort(key=lambda w: w["count"], reverse=True)
        return {"total_events": len(items), "warning_count": len(warnings), "top_warnings": warnings[:20]}
