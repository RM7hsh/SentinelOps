"""Rook-Ceph & Ceph cluster diagnostic analyzer (PGs, OSDs, nearfull, slow ops, clock skew)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class CephHealthReport:
    health_status: str  # HEALTH_OK | HEALTH_WARN | HEALTH_ERR
    osd_total: int
    osd_up: int
    osd_in: int
    pg_total: int
    pg_active_clean: int
    degraded_pgs: int
    full_ratio_max_pct: float
    checks: List[Dict[str, str]]
    recommendations: List[str]


class CephDiagnosticAnalyzer:
    """Analyzes Ceph `status -f json` and `osd df -f json` outputs in read-only mode."""

    @staticmethod
    def analyze_status(status_json: Dict[str, Any], osd_df_json: Dict[str, Any] | None = None) -> CephHealthReport:
        health = status_json.get("health") or {}
        h_status = str(health.get("status") or "HEALTH_ERR")
        raw_checks = health.get("checks") or {}
        checks: List[Dict[str, str]] = []
        for code, info in raw_checks.items():
            sev = str(info.get("severity") or "HEALTH_WARN")
            msg = str((info.get("summary") or {}).get("message") or code)
            checks.append({"code": code, "severity": sev, "message": msg})

        osdmap = (status_json.get("osdmap") or {}).get("osdmap") or status_json.get("osdmap") or {}
        osd_total = int(osdmap.get("num_osds") or 0)
        osd_up = int(osdmap.get("num_up_osds") or 0)
        osd_in = int(osdmap.get("num_in_osds") or 0)

        pgmap = status_json.get("pgmap") or {}
        pg_total = int(pgmap.get("num_pgs") or 0)
        pgs_by_state = pgmap.get("pgs_by_state") or []
        pg_active_clean = 0
        for st in pgs_by_state:
            if st.get("state_name") == "active+clean":
                pg_active_clean += int(st.get("count") or 0)
        degraded_pgs = max(0, pg_total - pg_active_clean)

        max_fill = 0.0
        if osd_df_json:
            for node in osd_df_json.get("nodes") or []:
                util = float(node.get("utilization") or 0.0)
                if util > max_fill:
                    max_fill = round(util, 2)

        recs: List[str] = []
        if osd_up < osd_total:
            recs.append(f"{osd_total - osd_up} OSD(s) down — inspect OSD pods/disks and dmesg I/O errors.")
        if degraded_pgs > 0:
            recs.append(f"{degraded_pgs} PGs not active+clean — check recovery/backfill rate and OSD networking.")
        if max_fill >= 80.0:
            recs.append(f"OSD utilization reached {max_fill}% — expand Ceph pool or clean stale snapshots.")
        if any("CLOCK_SKEW" in c["code"] for c in checks):
            recs.append("Monitor clock skew detected — verify chrony/NTP synchronization across control plane.")
        if not recs and h_status == "HEALTH_OK":
            recs.append("Ceph cluster healthy; all PGs active+clean and OSDs balanced.")

        return CephHealthReport(
            health_status=h_status,
            osd_total=osd_total,
            osd_up=osd_up,
            osd_in=osd_in,
            pg_total=pg_total,
            pg_active_clean=pg_active_clean,
            degraded_pgs=degraded_pgs,
            full_ratio_max_pct=max_fill,
            checks=checks,
            recommendations=recs,
        )
