"""Deep Read-Only analyzers for Kubernetes CRDs: CloudNativePG, cert-manager, ExternalSecrets, Velero."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class CNPGClusterHealth:
    namespace: str
    name: str
    instances: int
    ready_instances: int
    phase: str
    current_primary: str
    healthy: bool


class KubernetesCRDAnalyzer:
    """Inspects state of CloudNativePG, cert-manager, ExternalSecrets, and Velero backups."""

    @staticmethod
    def analyze_cnpg_clusters(clusters_json: Dict[str, Any]) -> Dict[str, Any]:
        items = clusters_json.get("items") or []
        degraded: List[Dict[str, Any]] = []
        healthy_cnt = 0
        for item in items:
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            desired = int(spec.get("instances") or 1)
            ready = int(status.get("readyInstances") or 0)
            phase = str(status.get("phase") or "Unknown")
            ok = ready >= desired and "healthy" in phase.lower()
            if ok:
                healthy_cnt += 1
            else:
                degraded.append(
                    {
                        "namespace": meta.get("namespace", "default"),
                        "name": meta.get("name", "unknown"),
                        "desired": desired,
                        "ready": ready,
                        "phase": phase,
                        "primary": status.get("currentPrimary", ""),
                    }
                )
        return {"total_clusters": len(items), "healthy": healthy_cnt, "degraded": degraded}

    @staticmethod
    def analyze_certificates(certs_json: Dict[str, Any]) -> Dict[str, Any]:
        items = certs_json.get("items") or []
        unready: List[Dict[str, str]] = []
        for cert in items:
            meta = cert.get("metadata") or {}
            conds = (cert.get("status") or {}).get("conditions") or []
            ready_cond = next((c for c in conds if c.get("type") == "Ready"), {})
            if ready_cond.get("status") != "True":
                unready.append(
                    {
                        "namespace": str(meta.get("namespace") or "default"),
                        "name": str(meta.get("name") or "unknown"),
                        "reason": str(ready_cond.get("reason") or "NotReady"),
                        "message": str(ready_cond.get("message") or "")[:180],
                    }
                )
        return {"total_certs": len(items), "unready_count": len(unready), "unready_certs": unready}

    @staticmethod
    def analyze_external_secrets(es_json: Dict[str, Any]) -> Dict[str, Any]:
        items = es_json.get("items") or []
        failed: List[Dict[str, str]] = []
        for es in items:
            meta = es.get("metadata") or {}
            conds = (es.get("status") or {}).get("conditions") or []
            ready_cond = next((c for c in conds if c.get("type") == "Ready"), {})
            if ready_cond.get("status") != "True":
                failed.append(
                    {
                        "namespace": str(meta.get("namespace") or "default"),
                        "name": str(meta.get("name") or "unknown"),
                        "reason": str(ready_cond.get("reason") or "SecretSyncedError"),
                        "message": str(ready_cond.get("message") or "")[:180],
                    }
                )
        return {"total": len(items), "failed_count": len(failed), "failed": failed}

    @staticmethod
    def analyze_velero_backups(backups_json: Dict[str, Any]) -> Dict[str, Any]:
        items = backups_json.get("items") or []
        failed: List[Dict[str, Any]] = []
        for b in items:
            meta = b.get("metadata") or {}
            st = b.get("status") or {}
            phase = str(st.get("phase") or "Unknown")
            if phase not in ("Completed", "InProgress"):
                failed.append(
                    {
                        "name": meta.get("name", ""),
                        "phase": phase,
                        "errors": int(st.get("errors") or 0),
                        "warnings": int(st.get("warnings") or 0),
                    }
                )
        return {"total_backups": len(items), "failed_count": len(failed), "failed_backups": failed}
