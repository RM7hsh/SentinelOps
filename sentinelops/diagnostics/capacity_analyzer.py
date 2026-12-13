"""Deep Kubernetes & Linux Resource Quota, Capacity, and Limits Analyzer."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class QuotaViolation:
    namespace: str
    resource: str
    used_pct: float
    hard: str
    used: str


class CapacityAndQuotaAnalyzer:
    """Analyzes Kubernetes ResourceQuotas, LimitRanges, and container resource definitions."""

    @staticmethod
    def _parse_cpu_m(val: str) -> float:
        s = str(val or "0").strip()
        if s.endswith("m"):
            return float(s[:-1] or 0)
        return float(s) * 1000.0

    @staticmethod
    def _parse_mem_mi(val: str) -> float:
        s = str(val or "0").strip()
        if s.endswith("Gi"):
            return float(s[:-2]) * 1024.0
        if s.endswith("Mi"):
            return float(s[:-2])
        if s.endswith("Ki"):
            return float(s[:-2]) / 1024.0
        if s.endswith("G"):
            return float(s[:-1]) * 953.67
        if s.endswith("M"):
            return float(s[:-1]) * 0.9537
        try:
            return float(s) / (1024.0 * 1024.0)
        except ValueError:
            return 0.0

    @classmethod
    def analyze_quotas(cls, quota_list_json: Dict[str, Any], warn_pct: float = 85.0) -> Dict[str, Any]:
        items = quota_list_json.get("items") or []
        violations: List[QuotaViolation] = []
        for q in items:
            ns = str((q.get("metadata") or {}).get("namespace") or "default")
            st = q.get("status") or {}
            hard = st.get("hard") or {}
            used = st.get("used") or {}
            for res_name, hard_val in hard.items():
                used_val = used.get(res_name, "0")
                if "cpu" in res_name:
                    h_num = cls._parse_cpu_m(str(hard_val))
                    u_num = cls._parse_cpu_m(str(used_val))
                elif "memory" in res_name:
                    h_num = cls._parse_mem_mi(str(hard_val))
                    u_num = cls._parse_mem_mi(str(used_val))
                else:
                    try:
                        h_num = float(hard_val)
                        u_num = float(used_val)
                    except ValueError:
                        continue
                if h_num <= 0:
                    continue
                pct = round((u_num / h_num) * 100.0, 2)
                if pct >= warn_pct:
                    violations.append(QuotaViolation(ns, res_name, pct, str(hard_val), str(used_val)))

        return {
            "quotas_inspected": len(items),
            "near_limit_count": len(violations),
            "violations": [
                {"namespace": v.namespace, "resource": v.resource, "used_pct": v.used_pct, "used": v.used, "hard": v.hard}
                for v in violations
            ],
        }

    @staticmethod
    def audit_pod_limits(pod_list_json: Dict[str, Any]) -> Dict[str, Any]:
        """Identify running containers lacking memory/CPU limits (OOM blast-radius risk)."""
        items = pod_list_json.get("items") or []
        missing_limits: List[Dict[str, str]] = []
        for pod in items:
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "default")
            name = str(meta.get("name") or "unknown")
            for c in (pod.get("spec") or {}).get("containers") or []:
                limits = (c.get("resources") or {}).get("limits") or {}
                if "memory" not in limits or "cpu" not in limits:
                    missing_limits.append(
                        {"namespace": ns, "pod": name, "container": str(c.get("name") or ""), "missing": ",".join(k for k in ("cpu", "memory") if k not in limits)}
                    )
        return {"pods_checked": len(items), "missing_limits_count": len(missing_limits), "containers": missing_limits[:30]}
