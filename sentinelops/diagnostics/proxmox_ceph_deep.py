"""Deep Proxmox VE Hypervisor, Ceph Cluster, and ZFS Storage Pool Read-Only Analyzer.

Parses sanitized telemetry from:
- `ceph status -f json` & `ceph osd df` (PG health, slow ops, nearfull thresholds, recovery ETA)
- Proxmox `qm list` / node memory overcommit & swap thrashing indicators
- `zpool list -Hp` / `zpool status` (ARC pressure, scrub errors, degraded vdevs)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class CephOsdMetric:
    osd_id: int
    device_class: str = "nvme"
    status: str = "up"
    in_cluster: bool = True
    utilization_pct: float = 0.0
    pgs: int = 0
    apply_latency_ms: float = 0.0
    commit_latency_ms: float = 0.0

    @property
    def is_slow_or_full(self) -> bool:
        return (
            self.status != "up"
            or not self.in_cluster
            or self.utilization_pct >= 85.0
            or self.apply_latency_ms >= 40.0
            or self.commit_latency_ms >= 40.0
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "osd_id": self.osd_id,
            "device_class": self.device_class,
            "status": self.status,
            "in": self.in_cluster,
            "utilization_pct": round(self.utilization_pct, 2),
            "pgs": self.pgs,
            "apply_latency_ms": self.apply_latency_ms,
            "commit_latency_ms": self.commit_latency_ms,
            "at_risk": self.is_slow_or_full,
        }


@dataclass
class ProxmoxVmRecord:
    vmid: int
    name: str
    status: str  # running | stopped | paused
    mem_mb: int = 0
    maxdisk_gb: float = 0.0
    cpu_pct: float = 0.0
    pid: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vmid": self.vmid,
            "name": self.name,
            "status": self.status,
            "mem_mb": self.mem_mb,
            "maxdisk_gb": self.maxdisk_gb,
            "cpu_pct": self.cpu_pct,
        }


@dataclass
class ZfsPoolStatus:
    pool_name: str
    health: str  # ONLINE | DEGRADED | FAULTED | OFFLINE
    capacity_pct: float = 0.0
    fragmentation_pct: float = 0.0
    read_errors: int = 0
    write_errors: int = 0
    checksum_errors: int = 0

    @property
    def has_io_corruption(self) -> bool:
        return (
            self.health != "ONLINE"
            or self.read_errors > 0
            or self.write_errors > 0
            or self.checksum_errors > 0
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pool_name": self.pool_name,
            "health": self.health,
            "capacity_pct": self.capacity_pct,
            "fragmentation_pct": self.fragmentation_pct,
            "errors": {
                "read": self.read_errors,
                "write": self.write_errors,
                "checksum": self.checksum_errors,
            },
            "corrupted_or_degraded": self.has_io_corruption,
        }


class ProxmoxCephAnalyzer:
    """Stateless hypervisor & distributed storage diagnostic engine."""

    @staticmethod
    def parse_ceph_status_json(raw_json: str) -> Dict[str, Any]:
        """Analyzes `ceph status -f json` output safely."""
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            return {"valid": False, "error": f"Invalid Ceph JSON: {exc}"}

        health_obj = data.get("health") or {}
        health_status = str(health_obj.get("status", "HEALTH_UNKNOWN"))
        checks = list((health_obj.get("checks") or {}).keys())

        osdmap = ((data.get("osdmap") or {}).get("osdmap")) or (data.get("osdmap") or {})
        num_osds = int(osdmap.get("num_osds") or 0)
        num_up = int(osdmap.get("num_up_osds") or 0)
        num_in = int(osdmap.get("num_in_osds") or 0)

        pgmap = data.get("pgmap") or {}
        num_pgs = int(pgmap.get("num_pgs") or 0)
        degraded_objects = int(pgmap.get("degraded_objects") or 0)
        misplaced_objects = int(pgmap.get("misplaced_objects") or 0)
        bytes_used = int(pgmap.get("bytes_used") or 0)
        bytes_total = int(pgmap.get("bytes_total") or 0)
        used_pct = round((bytes_used / bytes_total) * 100.0, 2) if bytes_total > 0 else 0.0

        recovering_bps = float(pgmap.get("recovering_bytes_per_sec") or 0.0)
        recovery_eta_min: Optional[float] = None
        if recovering_bps > 0 and degraded_objects > 0:
            # Estimate 4MB default RADOS object size if exact degraded_bytes missing
            approx_bytes = float(pgmap.get("degraded_total") or (degraded_objects * 4 * 1024 * 1024))
            recovery_eta_min = round((approx_bytes / recovering_bps) / 60.0, 1)

        findings: List[str] = []
        if num_up < num_osds:
            findings.append(f"{num_osds - num_up} OSD(s) are DOWN out of {num_osds}")
        if used_pct >= 85.0:
            findings.append(f"Ceph raw capacity at {used_pct}% (nearfull risk >= 85%)")
        if degraded_objects > 0:
            findings.append(f"{degraded_objects} degraded RADOS objects detected")
        if checks:
            findings.append(f"Active health checks: {', '.join(checks)}")

        return {
            "valid": True,
            "health": health_status,
            "checks": checks,
            "osds": {"total": num_osds, "up": num_up, "in": num_in},
            "pgs": num_pgs,
            "capacity_used_pct": used_pct,
            "degraded_objects": degraded_objects,
            "misplaced_objects": misplaced_objects,
            "recovery_eta_minutes": recovery_eta_min,
            "findings": findings,
        }

    @staticmethod
    def parse_qm_list(raw_qm_list: str) -> List[ProxmoxVmRecord]:
        """Parses tabular output of Proxmox `qm list`."""
        vms: List[ProxmoxVmRecord] = []
        for line in raw_qm_list.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("VMID"):
                continue
            parts = clean.split()
            if len(parts) < 5:
                continue
            try:
                vmid = int(parts[0])
                name = parts[1]
                status = parts[2].lower()
                mem_mb = int(parts[3])
                bootdisk = float(parts[4])
                pid = int(parts[5]) if len(parts) >= 6 and parts[5].isdigit() else 0
            except ValueError:
                continue
            vms.append(
                ProxmoxVmRecord(
                    vmid=vmid,
                    name=name,
                    status=status,
                    mem_mb=mem_mb,
                    maxdisk_gb=bootdisk,
                    pid=pid,
                )
            )
        return vms

    @staticmethod
    def audit_host_overcommit(
        host_ram_mb: int,
        vms: Sequence[ProxmoxVmRecord],
        osds: Optional[Sequence[CephOsdMetric]] = None,
        zfs_pools: Optional[Sequence[ZfsPoolStatus]] = None,
    ) -> Dict[str, Any]:
        """Computes KVM memory overcommit ratio and storage hardware risk."""
        running_vms = [v for v in vms if v.status == "running"]
        allocated_ram_mb = sum(v.mem_mb for v in running_vms)
        overcommit_ratio = round(allocated_ram_mb / max(1, host_ram_mb), 3)

        risks: List[str] = []
        if overcommit_ratio > 1.0:
            risks.append(
                f"Proxmox RAM overcommit ratio {overcommit_ratio}x ({allocated_ram_mb} MiB allocated > {host_ram_mb} MiB physical)"
            )
        bad_osds = [o.to_dict() for o in (osds or []) if o.is_slow_or_full]
        if bad_osds:
            risks.append(f"{len(bad_osds)} Ceph OSD(s) slow or nearfull")
        bad_zfs = [z.to_dict() for z in (zfs_pools or []) if z.has_io_corruption]
        if bad_zfs:
            risks.append(f"{len(bad_zfs)} ZFS pool(s) degraded or showing checksum errors")

        return {
            "host_ram_mb": host_ram_mb,
            "running_vm_count": len(running_vms),
            "allocated_ram_mb": allocated_ram_mb,
            "memory_overcommit_ratio": overcommit_ratio,
            "risk_level": "critical" if (bad_zfs or overcommit_ratio >= 1.25) else (
                "warning" if risks else "healthy"
            ),
            "at_risk_osds": bad_osds,
            "degraded_zfs_pools": bad_zfs,
            "findings": risks,
        }

    @staticmethod
    def parse_zpool_list_hp(raw_text: str) -> List[ZfsPoolStatus]:
        """Parses tab/space output of `zpool list -Ho name,cap,frag,health`."""
        pools: List[ZfsPoolStatus] = []
        for line in raw_text.splitlines():
            clean = line.strip()
            if not clean:
                continue
            parts = clean.split()
            if len(parts) < 4:
                continue
            name = parts[0]
            try:
                cap = float(parts[1].rstrip("%"))
                frag_raw = parts[2].rstrip("%")
                frag = 0.0 if frag_raw == "-" else float(frag_raw)
                health = parts[3].upper()
            except ValueError:
                continue
            pools.append(
                ZfsPoolStatus(
                    pool_name=name,
                    health=health,
                    capacity_pct=cap,
                    fragmentation_pct=frag,
                )
            )
        return pools
