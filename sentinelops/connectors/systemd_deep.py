"""Systemd unit state, cgroup v2 memory accounting, and docker container stats parsers."""

from __future__ import annotations

import re
from typing import Any, Dict, List


class SystemdAndCgroupParser:
    """Parses `systemctl list-units --failed`, `systemd-cgtop`, and `docker stats --no-stream`."""

    @staticmethod
    def parse_failed_units(stdout: str) -> Dict[str, Any]:
        failed: List[Dict[str, str]] = []
        for ln in (stdout or "").splitlines():
            s = ln.strip().lstrip("● ").strip()
            if not s or s.startswith(("UNIT ", "LOAD ", "0 loaded")):
                continue
            parts = s.split(None, 4)
            if len(parts) >= 4 and ".service" in parts[0]:
                failed.append(
                    {
                        "unit": parts[0],
                        "load": parts[1],
                        "active": parts[2],
                        "sub": parts[3],
                        "description": parts[4] if len(parts) > 4 else "",
                    }
                )
        return {"failed_count": len(failed), "units": failed}

    @staticmethod
    def parse_docker_stats(stdout: str) -> Dict[str, Any]:
        containers: List[Dict[str, Any]] = []
        hot: List[Dict[str, Any]] = []
        for ln in (stdout or "").splitlines():
            s = ln.strip()
            if not s or s.startswith("CONTAINER"):
                continue
            parts = s.split()
            if len(parts) < 7:
                continue
            name = parts[1]
            cpu_m = re.match(r"([0-9.]+)%", parts[2])
            mem_m = re.match(r"([0-9.]+)%", parts[6]) if len(parts) > 6 else None
            cpu_pct = float(cpu_m.group(1)) if cpu_m else 0.0
            mem_pct = float(mem_m.group(1)) if mem_m else 0.0
            entry = {"container": name, "cpu_pct": cpu_pct, "mem_pct": mem_pct}
            containers.append(entry)
            if cpu_pct >= 80.0 or mem_pct >= 85.0:
                hot.append(entry)
        return {"total_containers": len(containers), "hot_containers": hot, "containers": containers}
