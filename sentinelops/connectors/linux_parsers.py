"""Structured Linux OS telemetry parsers for Read-Only SSH diagnostic outputs.

Converts raw stdout from `free`, `df`, `ps`, `ss`, `vmstat`, `iostat`, `dmesg`,
`systemctl status`, and `docker stats` into typed dictionaries so AI agents reason
on structured evidence rather than noisy raw terminal tables.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class MemorySnapshot:
    total_mib: float
    used_mib: float
    free_mib: float
    available_mib: float
    swap_total_mib: float
    swap_used_mib: float
    used_pct: float
    pressure_level: str


@dataclass(frozen=True)
class DiskPartition:
    filesystem: str
    size: str
    used: str
    avail: str
    use_pct: int
    mountpoint: str
    critical: bool


@dataclass(frozen=True)
class ProcessEntry:
    user: str
    pid: int
    cpu_pct: float
    mem_pct: float
    vsz_kib: int
    rss_kib: int
    stat: str
    command: str


@dataclass(frozen=True)
class SocketBinding:
    protocol: str
    state: str
    recv_q: int
    send_q: int
    local_addr: str
    port: int
    process: str


def _parse_size_to_mib(token: str) -> float:
    raw = token.strip()
    if not raw:
        return 0.0
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]?i?B?)?$", raw, re.IGNORECASE)
    if not m:
        try:
            return float(raw)
        except ValueError:
            return 0.0
    val = float(m.group(1))
    unit = (m.group(2) or "M").upper()
    factors = {
        "B": 1.0 / (1024 * 1024),
        "K": 1.0 / 1024,
        "KI": 1.0 / 1024,
        "KB": 1.0 / 1024,
        "M": 1.0,
        "MI": 1.0,
        "MB": 1.0,
        "G": 1024.0,
        "GI": 1024.0,
        "GB": 1024.0,
        "T": 1024.0 * 1024.0,
        "TI": 1024.0 * 1024.0,
    }
    return round(val * factors.get(unit, 1.0), 2)


class LinuxOutputParser:
    """Deterministic parsers for whitelisted Read-Only Linux diagnostic utilities."""

    @staticmethod
    def parse_free(stdout: str) -> Optional[MemorySnapshot]:
        mem_line = None
        swap_line = None
        for line in (stdout or "").splitlines():
            low = line.strip().lower()
            if low.startswith("mem:"):
                mem_line = line.split()
            elif low.startswith("swap:"):
                swap_line = line.split()
        if not mem_line or len(mem_line) < 4:
            return None

        total = _parse_size_to_mib(mem_line[1])
        used = _parse_size_to_mib(mem_line[2])
        free = _parse_size_to_mib(mem_line[3])
        avail = _parse_size_to_mib(mem_line[6]) if len(mem_line) >= 7 else free

        swap_total = _parse_size_to_mib(swap_line[1]) if swap_line and len(swap_line) >= 3 else 0.0
        swap_used = _parse_size_to_mib(swap_line[2]) if swap_line and len(swap_line) >= 3 else 0.0

        used_pct = round(((total - avail) / total) * 100.0, 2) if total > 0 else 0.0
        if used_pct >= 92.0:
            pressure = "critical"
        elif used_pct >= 80.0:
            pressure = "high"
        elif used_pct >= 65.0:
            pressure = "elevated"
        else:
            pressure = "normal"

        return MemorySnapshot(
            total_mib=total,
            used_mib=used,
            free_mib=free,
            available_mib=avail,
            swap_total_mib=swap_total,
            swap_used_mib=swap_used,
            used_pct=used_pct,
            pressure_level=pressure,
        )

    @staticmethod
    def parse_df(stdout: str, critical_pct: int = 85) -> List[DiskPartition]:
        partitions: List[DiskPartition] = []
        for line in (stdout or "").splitlines():
            s = line.strip()
            if not s or s.lower().startswith("filesystem"):
                continue
            parts = s.split()
            if len(parts) < 6:
                continue
            pct_str = parts[4].rstrip("%")
            if not pct_str.isdigit():
                continue
            pct = int(pct_str)
            partitions.append(
                DiskPartition(
                    filesystem=parts[0],
                    size=parts[1],
                    used=parts[2],
                    avail=parts[3],
                    use_pct=pct,
                    mountpoint=" ".join(parts[5:]),
                    critical=pct >= critical_pct,
                )
            )
        partitions.sort(key=lambda p: p.use_pct, reverse=True)
        return partitions

    @staticmethod
    def parse_ps_aux(stdout: str, limit: int = 15) -> List[ProcessEntry]:
        entries: List[ProcessEntry] = []
        for line in (stdout or "").splitlines():
            s = line.strip()
            if not s or s.upper().startswith("USER "):
                continue
            parts = s.split(None, 10)
            if len(parts) < 7:
                continue
            try:
                user = parts[0]
                pid = int(parts[1])
                cpu = float(parts[2])
                mem = float(parts[3])
                vsz = int(parts[4])
                rss = int(parts[5])
                if len(parts) >= 11:
                    stat = parts[7]
                    cmd = parts[10]
                else:
                    stat = "?"
                    cmd = " ".join(parts[6:])
                entries.append(ProcessEntry(user, pid, cpu, mem, vsz, rss, stat, cmd[:220]))
            except ValueError:
                continue
        entries.sort(key=lambda p: (p.rss_kib, p.cpu_pct), reverse=True)
        return entries[:limit]

    @staticmethod
    def parse_ss_listeners(stdout: str) -> List[SocketBinding]:
        bindings: List[SocketBinding] = []
        for line in (stdout or "").splitlines():
            s = line.strip()
            if not s or s.lower().startswith(("netid", "state")):
                continue
            parts = s.split()
            if len(parts) < 5:
                continue
            proto = parts[0] if parts[0] in ("tcp", "udp", "u_str", "raw") else "tcp"
            offset = 1 if parts[0] in ("tcp", "udp", "u_str", "raw") else 0
            if len(parts) <= offset + 3:
                continue
            state = parts[offset]
            try:
                recv_q = int(parts[offset + 1])
                send_q = int(parts[offset + 2])
            except ValueError:
                recv_q, send_q = 0, 0
            local = parts[offset + 3]
            port = 0
            if ":" in local:
                tail = local.rsplit(":", 1)[-1]
                if tail.isdigit():
                    port = int(tail)
            proc = " ".join(parts[offset + 5 :]) if len(parts) > offset + 5 else ""
            bindings.append(SocketBinding(proto, state, recv_q, send_q, local, port, proc[:120]))
        return bindings

    @staticmethod
    def parse_vmstat(stdout: str) -> Dict[str, Any]:
        lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
        data_lines = [ln for ln in lines if re.match(r"^\d+", ln)]
        if not data_lines:
            return {"ok": False, "error": "No numeric vmstat samples"}
        last = data_lines[-1].split()
        if len(last) < 16:
            return {"ok": False, "error": "Incomplete vmstat columns"}
        return {
            "ok": True,
            "runnable_procs": int(last[0]),
            "blocked_d_state": int(last[1]),
            "swap_in": int(last[6]),
            "swap_out": int(last[7]),
            "blocks_in": int(last[8]),
            "blocks_out": int(last[9]),
            "user_cpu_pct": int(last[12]),
            "system_cpu_pct": int(last[13]),
            "idle_cpu_pct": int(last[14]),
            "iowait_pct": int(last[15]),
        }

    @staticmethod
    def parse_dmesg_oom(stdout: str) -> Dict[str, Any]:
        events: List[Dict[str, str]] = []
        for line in (stdout or "").splitlines():
            if re.search(r"(?i)(out of memory|oom-killer|killed process|memory cgroup)", line):
                proc_m = re.search(r"Killed process \d+ \(([^)]+)\)", line)
                rss_m = re.search(r"anon-rss:(\d+\w+)", line)
                events.append(
                    {
                        "line": line.strip()[:260],
                        "process": proc_m.group(1) if proc_m else "unknown",
                        "anon_rss": rss_m.group(1) if rss_m else "",
                    }
                )
        return {"oom_detected": len(events) > 0, "count": len(events), "events": events[:15]}

    @staticmethod
    def parse_systemctl_status(stdout: str) -> Dict[str, Any]:
        unit = ""
        loaded = ""
        active = ""
        main_pid = ""
        lines = (stdout or "").splitlines()
        for ln in lines:
            s = ln.strip()
            if s.startswith("●") or ".service" in s and not unit:
                unit = s.lstrip("● ").split(" - ")[0].strip()
            elif s.startswith("Loaded:"):
                loaded = s.split(":", 1)[1].strip()
            elif s.startswith("Active:"):
                active = s.split(":", 1)[1].strip()
            elif s.startswith("Main PID:"):
                main_pid = s.split(":", 1)[1].strip()
        healthy = "active (running)" in active.lower()
        return {
            "unit": unit,
            "loaded": loaded,
            "active": active,
            "main_pid": main_pid,
            "healthy": healthy,
        }

    @classmethod
    def summarize_host_bundle(cls, outputs: Dict[str, str]) -> Dict[str, Any]:
        """Parse a full dictionary of command outputs into a unified host health report."""
        summary: Dict[str, Any] = {}
        if "free" in outputs:
            mem = cls.parse_free(outputs["free"])
            if mem:
                summary["memory"] = {
                    "total_mib": mem.total_mib,
                    "available_mib": mem.available_mib,
                    "used_pct": mem.used_pct,
                    "pressure": mem.pressure_level,
                }
        if "df" in outputs:
            parts = cls.parse_df(outputs["df"])
            summary["disks"] = [
                {"mount": p.mountpoint, "use_pct": p.use_pct, "avail": p.avail, "critical": p.critical}
                for p in parts
            ]
        if "ps" in outputs:
            procs = cls.parse_ps_aux(outputs["ps"], limit=5)
            summary["top_processes"] = [
                {"pid": p.pid, "cpu": p.cpu_pct, "mem": p.mem_pct, "rss_kib": p.rss_kib, "cmd": p.command}
                for p in procs
            ]
        if "dmesg" in outputs:
            summary["oom"] = cls.parse_dmesg_oom(outputs["dmesg"])
        if "vmstat" in outputs:
            summary["vmstat"] = cls.parse_vmstat(outputs["vmstat"])
        if "systemctl" in outputs:
            summary["service"] = cls.parse_systemctl_status(outputs["systemctl"])
        return summary
