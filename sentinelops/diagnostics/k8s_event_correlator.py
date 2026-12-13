"""Kubernetes Cross-Resource Event Correlator (Pod Restarts + Node Pressure + PVC Pending)."""

from __future__ import annotations

from typing import Any, Dict, List


class KubernetesEventCorrelator:
    """Links Warning events across Pods, Nodes, and PVCs to surface root-cause chains."""

    @staticmethod
    def correlate_cluster_signals(
        pods_summary: Dict[str, Any],
        nodes_summary: Dict[str, Any],
        events_summary: Dict[str, Any],
        pvcs_summary: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        findings: List[Dict[str, str]] = []
        pressured_nodes = set(nodes_summary.get("pressured_nodes") or [])
        unbound_pvcs = (pvcs_summary or {}).get("unbound_pvcs") or []

        for pod in pods_summary.get("unhealthy_pods") or []:
            node = str(pod.get("node") or "")
            pod_name = str(pod.get("name") or "")
            ns = str(pod.get("namespace") or "default")
            reason = str(pod.get("waiting_reason") or pod.get("last_termination") or pod.get("phase") or "")

            if node in pressured_nodes:
                findings.append(
                    {
                        "type": "node_pressure_cascade",
                        "target": f"{ns}/{pod_name}",
                        "cause": f"Pod running on pressured node '{node}' ({reason})",
                    }
                )
            elif "CrashLoop" in reason or "OOMKilled" in reason:
                findings.append(
                    {
                        "type": "container_crash_or_oom",
                        "target": f"{ns}/{pod_name}",
                        "cause": f"Container failing ({reason}), restarts={pod.get('restarts', 0)}",
                    }
                )

        for pvc in unbound_pvcs:
            findings.append(
                {
                    "type": "storage_provisioning_stall",
                    "target": f"{pvc.get('namespace')}/{pvc.get('name')}",
                    "cause": f"PVC stuck in phase '{pvc.get('phase')}' (class={pvc.get('storage_class')})",
                }
            )

        for ev in (events_summary.get("top_warnings") or [])[:10]:
            if ev.get("reason") in ("FailedScheduling", "FailedMount", "Evicted"):
                findings.append(
                    {
                        "type": "scheduler_or_mount_failure",
                        "target": f"{ev.get('namespace')}/{ev.get('name')}",
                        "cause": f"{ev.get('reason')}: {ev.get('message')}",
                    }
                )

        return {
            "correlated_findings_count": len(findings),
            "findings": findings,
            "cluster_healthy": len(findings) == 0 and pods_summary.get("unhealthy_count", 0) == 0,
        }
