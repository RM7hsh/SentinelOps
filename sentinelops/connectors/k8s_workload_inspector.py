"""Deep Read-Only Kubernetes Workload, PVC, Gateway/HTTPRoute, and ArgoCD Application analyzers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class WorkloadHealth:
    kind: str
    namespace: str
    name: str
    desired: int
    ready: int
    available: int
    healthy: bool


class KubernetesWorkloadInspector:
    """Pure-Python analyzer for Deployments, StatefulSets, PVCs, and ArgoCD Apps."""

    @staticmethod
    def analyze_deployments(deploy_list_json: Dict[str, Any]) -> Dict[str, Any]:
        items = deploy_list_json.get("items") or []
        results: List[WorkloadHealth] = []
        degraded: List[Dict[str, Any]] = []
        for item in items:
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            desired = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
            ready = int(status.get("readyReplicas") or 0)
            avail = int(status.get("availableReplicas") or 0)
            ok = ready >= desired and avail >= desired
            wh = WorkloadHealth(
                kind="Deployment",
                namespace=str(meta.get("namespace") or "default"),
                name=str(meta.get("name") or "unknown"),
                desired=desired,
                ready=ready,
                available=avail,
                healthy=ok,
            )
            results.append(wh)
            if not ok:
                degraded.append({"namespace": wh.namespace, "name": wh.name, "desired": desired, "ready": ready, "available": avail})
        return {"total": len(results), "healthy": sum(1 for r in results if r.healthy), "degraded": degraded}

    @staticmethod
    def analyze_pvcs(pvc_list_json: Dict[str, Any]) -> Dict[str, Any]:
        items = pvc_list_json.get("items") or []
        unbound: List[Dict[str, str]] = []
        for item in items:
            meta = item.get("metadata") or {}
            phase = str((item.get("status") or {}).get("phase") or "Unknown")
            if phase != "Bound":
                unbound.append(
                    {
                        "namespace": str(meta.get("namespace") or "default"),
                        "name": str(meta.get("name") or "unknown"),
                        "phase": phase,
                        "storage_class": str((item.get("spec") or {}).get("storageClassName") or ""),
                    }
                )
        return {"total_pvcs": len(items), "unbound_count": len(unbound), "unbound_pvcs": unbound}

    @staticmethod
    def analyze_argocd_apps(app_list_json: Dict[str, Any]) -> Dict[str, Any]:
        items = app_list_json.get("items") or []
        out_of_sync: List[Dict[str, str]] = []
        for app in items:
            name = str((app.get("metadata") or {}).get("name") or "unknown")
            st = app.get("status") or {}
            sync_st = str((st.get("sync") or {}).get("status") or "Unknown")
            health_st = str((st.get("health") or {}).get("status") or "Unknown")
            if sync_st != "Synced" or health_st != "Healthy":
                out_of_sync.append({"name": name, "sync": sync_st, "health": health_st})
        return {"total_apps": len(items), "unhealthy_count": len(out_of_sync), "unhealthy_apps": out_of_sync}
