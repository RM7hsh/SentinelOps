"""Multi-Resource Infrastructure Capacity & Right-Sizing Planner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class HeadroomAssessment:
    resource: str
    used_pct: float
    headroom_pct: float
    recommendation: str
    risk: str


class CapacityPlanner:
    """Evaluates CPU, RAM, Disk, and Connection Pool headroom for SRE planning."""

    @staticmethod
    def assess_node(
        host: str,
        cpu_used_pct: float,
        ram_used_pct: float,
        disk_used_pct: float,
        conn_used_pct: float = 0.0,
    ) -> Dict[str, Any]:
        assessments: List[HeadroomAssessment] = []
        metrics = [
            ("CPU", cpu_used_pct, 85.0, "Scale horizontally or profile CPU-bound workers"),
            ("Memory", ram_used_pct, 85.0, "Audit RSS consumers and set systemd MemoryMax / K8s limits"),
            ("Disk", disk_used_pct, 80.0, "Configure logrotate / journalctl SystemMaxUse or expand volume"),
        ]
        if conn_used_pct > 0:
            metrics.append(("DB Connections", conn_used_pct, 80.0, "Tune PgBouncer / connection pool max_idle"))

        overall_risk = "low"
        for name, val, warn_thr, advice in metrics:
            headroom = round(max(0.0, 100.0 - val), 2)
            if val >= 92.0:
                risk = "critical"
                overall_risk = "critical"
                rec = f"URGENT: {advice}"
            elif val >= warn_thr:
                risk = "high"
                if overall_risk != "critical":
                    overall_risk = "high"
                rec = advice
            elif val <= 15.0 and name in ("CPU", "Memory"):
                risk = "overprovisioned"
                rec = f"{name} utilization {val:.1f}% — candidate for right-sizing down"
            else:
                risk = "healthy"
                rec = "Headroom within nominal SRE target"

            assessments.append(HeadroomAssessment(name, round(val, 2), headroom, rec, risk))

        return {
            "host": host,
            "overall_risk": overall_risk,
            "assessments": [
                {
                    "resource": a.resource,
                    "used_pct": a.used_pct,
                    "headroom_pct": a.headroom_pct,
                    "risk": a.risk,
                    "recommendation": a.recommendation,
                }
                for a in assessments
            ],
        }
