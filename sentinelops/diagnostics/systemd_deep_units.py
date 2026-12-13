"""Deep Systemd unit, cgroup v2 PSI, dependency graph, and sandboxing posture analyzer.

Parses real output from:
- `systemctl show <unit> --all --no-pager`
- `/proc/pressure/{cpu,memory,io}` (Pressure Stall Information)
- `systemctl list-dependencies <unit> --plain --no-pager`
- `systemd-analyze security <unit> --no-pager`
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple


class UnitHealthState(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    THRASHING = "thrashing"
    OOM_KILLED = "oom_killed"
    STOPPED = "stopped"
    FAILED = "failed"
    MASKED = "masked"


class SandboxingGrade(str, Enum):
    EXCELLENT = "A+"
    STRONG = "A"
    MODERATE = "B"
    WEAK = "C"
    EXPOSED = "F"


@dataclass
class PressureStallSample:
    """Represents parsed Linux PSI (`some` / `full`) stall averages."""

    resource: str
    some_avg10: float = 0.0
    some_avg60: float = 0.0
    some_avg300: float = 0.0
    some_total_us: int = 0
    full_avg10: float = 0.0
    full_avg60: float = 0.0
    full_avg300: float = 0.0
    full_total_us: int = 0

    @property
    def severity(self) -> str:
        if self.full_avg10 >= 15.0 or self.some_avg10 >= 40.0:
            return "critical"
        if self.full_avg10 >= 3.0 or self.some_avg10 >= 15.0:
            return "high"
        if self.full_avg60 >= 1.0 or self.some_avg60 >= 5.0:
            return "medium"
        return "ok"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "resource": self.resource,
            "some_avg10": self.some_avg10,
            "some_avg60": self.some_avg60,
            "some_avg300": self.some_avg300,
            "full_avg10": self.full_avg10,
            "full_avg60": self.full_avg60,
            "full_avg300": self.full_avg300,
            "severity": self.severity,
        }


@dataclass
class CgroupResourceProfile:
    """Cgroup v2 resource accounting extracted from `systemctl show`."""

    memory_current_bytes: int = 0
    memory_high_bytes: Optional[int] = None
    memory_max_bytes: Optional[int] = None
    memory_peak_bytes: int = 0
    cpu_usage_ns: int = 0
    cpu_quota_per_sec_us: Optional[int] = None
    cpu_weight: int = 100
    tasks_current: int = 0
    tasks_max: Optional[int] = None
    io_read_bytes: int = 0
    io_write_bytes: int = 0
    oom_kill_count: int = 0

    @property
    def memory_utilization_pct(self) -> Optional[float]:
        limit = self.memory_max_bytes or self.memory_high_bytes
        if not limit or limit <= 0:
            return None
        return round((self.memory_current_bytes / limit) * 100.0, 2)

    @property
    def tasks_utilization_pct(self) -> Optional[float]:
        if not self.tasks_max or self.tasks_max <= 0:
            return None
        return round((self.tasks_current / self.tasks_max) * 100.0, 2)

    def detect_bottlenecks(self) -> List[str]:
        findings: List[str] = []
        mem_pct = self.memory_utilization_pct
        if mem_pct is not None:
            if mem_pct >= 95.0:
                findings.append(f"Cgroup memory saturation critical: {mem_pct:.1f}% of limit")
            elif mem_pct >= 85.0:
                findings.append(f"Cgroup memory pressure elevated: {mem_pct:.1f}% of limit")
        if self.oom_kill_count > 0:
            findings.append(f"Kernel cgroup OOM killer triggered {self.oom_kill_count} time(s)")
        tasks_pct = self.tasks_utilization_pct
        if tasks_pct is not None and tasks_pct >= 85.0:
            findings.append(f"TasksCurrent near TasksMax PIDs limit: {tasks_pct:.1f}%")
        if self.cpu_quota_per_sec_us is not None and self.cpu_quota_per_sec_us < 100_000:
            findings.append(
                f"Tight CPU quota enforced ({self.cpu_quota_per_sec_us / 1000.0:.1f}ms/s < 100ms/s)"
            )
        return findings

    def to_dict(self) -> Dict[str, Any]:
        return {
            "memory_current_mb": round(self.memory_current_bytes / (1024 * 1024), 2),
            "memory_max_mb": round(self.memory_max_bytes / (1024 * 1024), 2)
            if self.memory_max_bytes
            else None,
            "memory_utilization_pct": self.memory_utilization_pct,
            "tasks_current": self.tasks_current,
            "tasks_max": self.tasks_max,
            "tasks_utilization_pct": self.tasks_utilization_pct,
            "oom_kill_count": self.oom_kill_count,
            "cpu_weight": self.cpu_weight,
            "bottlenecks": self.detect_bottlenecks(),
        }


@dataclass
class UnitSandboxAudit:
    """Evaluates systemd security hardening directives for FSTEC / CIS compliance."""

    unit_name: str
    dynamic_user: bool = False
    user: str = "root"
    no_new_privileges: bool = False
    protect_system: str = "no"
    protect_home: str = "no"
    private_tmp: bool = False
    private_devices: bool = False
    protect_kernel_tunables: bool = False
    protect_kernel_modules: bool = False
    protect_control_groups: bool = False
    restrict_namespaces: bool = False
    restrict_suid_sgid: bool = False
    lock_personality: bool = False
    memory_deny_write_execute: bool = False
    capability_bounding_set: str = ""
    system_call_filter: str = ""
    read_only_paths: List[str] = field(default_factory=list)

    def exposure_score(self) -> float:
        """Calculates normalized exposure score (0.0 = locked down, 10.0 = wide open)."""
        exposure = 0.0
        if self.user in ("", "root") and not self.dynamic_user:
            exposure += 2.2
        if not self.no_new_privileges:
            exposure += 1.4
        ps = self.protect_system.lower()
        if ps in ("no", ""):
            exposure += 1.5
        elif ps == "true":
            exposure += 0.6
        elif ps == "full":
            exposure += 0.2
        ph = self.protect_home.lower()
        if ph in ("no", ""):
            exposure += 0.8
        elif ph == "read-only":
            exposure += 0.2
        if not self.private_tmp:
            exposure += 0.6
        if not self.private_devices:
            exposure += 0.7
        if not self.protect_kernel_tunables:
            exposure += 0.5
        if not self.protect_kernel_modules:
            exposure += 0.5
        if not self.protect_control_groups:
            exposure += 0.4
        if not self.restrict_namespaces:
            exposure += 0.5
        if not self.restrict_suid_sgid:
            exposure += 0.4
        if not self.memory_deny_write_execute:
            exposure += 0.5
        if not self.capability_bounding_set or self.capability_bounding_set == "~":
            exposure += 0.4
        elif "~CAP_SYS_ADMIN" not in self.capability_bounding_set and "CAP_SYS_ADMIN" in self.capability_bounding_set:
            exposure += 0.6
        return round(min(10.0, max(0.0, exposure)), 2)

    @property
    def grade(self) -> SandboxingGrade:
        score = self.exposure_score()
        if score <= 1.5:
            return SandboxingGrade.EXCELLENT
        if score <= 3.0:
            return SandboxingGrade.STRONG
        if score <= 5.5:
            return SandboxingGrade.MODERATE
        if score <= 7.5:
            return SandboxingGrade.WEAK
        return SandboxingGrade.EXPOSED

    def missing_hardening_controls(self) -> List[str]:
        missing: List[str] = []
        if self.user in ("", "root") and not self.dynamic_user:
            missing.append("Set non-root User= or DynamicUser=yes")
        if not self.no_new_privileges:
            missing.append("Enable NoNewPrivileges=yes")
        if self.protect_system.lower() not in ("strict", "full"):
            missing.append("Set ProtectSystem=strict")
        if self.protect_home.lower() not in ("yes", "read-only", "tmpfs"):
            missing.append("Set ProtectHome=yes")
        if not self.private_tmp:
            missing.append("Enable PrivateTmp=yes")
        if not self.private_devices:
            missing.append("Enable PrivateDevices=yes")
        if not self.restrict_namespaces:
            missing.append("Set RestrictNamespaces=yes")
        if not self.system_call_filter:
            missing.append("Restrict SystemCallFilter=@system-service")
        return missing

    def to_dict(self) -> Dict[str, Any]:
        return {
            "unit_name": self.unit_name,
            "user": "DynamicUser" if self.dynamic_user else (self.user or "root"),
            "exposure_score": self.exposure_score(),
            "grade": self.grade.value,
            "missing_controls": self.missing_hardening_controls(),
        }


@dataclass
class SystemdUnitReport:
    """Comprehensive diagnostic report for a single systemd unit."""

    unit_name: str
    load_state: str = "loaded"
    active_state: str = "active"
    sub_state: str = "running"
    unit_file_state: str = "enabled"
    result: str = "success"
    main_pid: int = 0
    exec_main_status: int = 0
    exec_main_code: int = 0
    n_restarts: int = 0
    restart_policy: str = "no"
    restart_sec_us: int = 100_000
    active_enter_monotonic_us: int = 0
    state_change_timestamp_monotonic_us: int = 0
    cgroup: CgroupResourceProfile = field(default_factory=CgroupResourceProfile)
    sandbox: Optional[UnitSandboxAudit] = None
    requires: List[str] = field(default_factory=list)
    wants: List[str] = field(default_factory=list)
    after: List[str] = field(default_factory=list)
    triggered_by: List[str] = field(default_factory=list)

    @property
    def health_state(self) -> UnitHealthState:
        if self.load_state == "masked" or self.unit_file_state == "masked":
            return UnitHealthState.MASKED
        if self.result == "oom-kill" or self.cgroup.oom_kill_count > 0:
            return UnitHealthState.OOM_KILLED
        if self.active_state == "failed" or self.result not in ("success", ""):
            return UnitHealthState.FAILED
        if self.n_restarts >= 3 and self.sub_state in ("auto-restart", "activating", "running"):
            return UnitHealthState.THRASHING
        if self.active_state == "inactive":
            return UnitHealthState.STOPPED
        if self.cgroup.detect_bottlenecks():
            return UnitHealthState.DEGRADED
        return UnitHealthState.HEALTHY

    def diagnosis_summary(self) -> str:
        st = self.health_state
        if st == UnitHealthState.OOM_KILLED:
            return (
                f"Unit {self.unit_name} was terminated by Linux OOM Killer "
                f"(result={self.result}, oom_kills={self.cgroup.oom_kill_count}, "
                f"mem_current={round(self.cgroup.memory_current_bytes / (1024*1024), 1)} MiB)."
            )
        if st == UnitHealthState.THRASHING:
            return (
                f"Unit {self.unit_name} is in a restart loop (NRestarts={self.n_restarts}, "
                f"last_status={self.exec_main_status}, restart_policy={self.restart_policy})."
            )
        if st == UnitHealthState.FAILED:
            return (
                f"Unit {self.unit_name} failed: active_state={self.active_state}, "
                f"sub_state={self.sub_state}, result={self.result}, exit_status={self.exec_main_status}."
            )
        if st == UnitHealthState.DEGRADED:
            return (
                f"Unit {self.unit_name} is running but experiencing cgroup resource pressure: "
                + "; ".join(self.cgroup.detect_bottlenecks())
            )
        return f"Unit {self.unit_name} is {st.value} (pid={self.main_pid}, restarts={self.n_restarts})."

    def to_dict(self) -> Dict[str, Any]:
        return {
            "unit_name": self.unit_name,
            "health_state": self.health_state.value,
            "load_state": self.load_state,
            "active_state": self.active_state,
            "sub_state": self.sub_state,
            "result": self.result,
            "main_pid": self.main_pid,
            "n_restarts": self.n_restarts,
            "exec_main_status": self.exec_main_status,
            "cgroup": self.cgroup.to_dict(),
            "sandbox": self.sandbox.to_dict() if self.sandbox else None,
            "diagnosis": self.diagnosis_summary(),
        }


def _parse_int_or_none(val: str) -> Optional[int]:
    v = (val or "").strip().lower()
    if not v or v in ("infinity", "[not set]", "max", "none"):
        return None
    try:
        parsed = int(v)
        if parsed >= 18446744073709551615:
            return None
        return parsed
    except ValueError:
        return None


def _parse_bool(val: str) -> bool:
    return (val or "").strip().lower() in ("yes", "true", "1", "on")


def _parse_space_list(val: str) -> List[str]:
    return [tok for tok in (val or "").strip().split() if tok]


class SystemdDeepAnalyzer:
    """Stateless parser & diagnostic synthesizer for systemd properties, PSI, and unit graphs."""

    @staticmethod
    def parse_show_output(raw_text: str) -> SystemdUnitReport:
        """Parses key=value lines emitted by `systemctl show <unit> --all --no-pager`."""
        props: Dict[str, str] = {}
        for line in raw_text.splitlines():
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

        unit_name = props.get("Id") or props.get("Names") or "unknown.service"
        cgroup = CgroupResourceProfile(
            memory_current_bytes=_parse_int_or_none(props.get("MemoryCurrent", "0")) or 0,
            memory_high_bytes=_parse_int_or_none(props.get("MemoryHigh", "")),
            memory_max_bytes=_parse_int_or_none(props.get("MemoryMax", "")),
            memory_peak_bytes=_parse_int_or_none(props.get("MemoryPeak", "0")) or 0,
            cpu_usage_ns=_parse_int_or_none(props.get("CPUUsageNSec", "0")) or 0,
            cpu_quota_per_sec_us=_parse_int_or_none(props.get("CPUQuotaPerSecUSec", "")),
            cpu_weight=_parse_int_or_none(props.get("CPUWeight", "100")) or 100,
            tasks_current=_parse_int_or_none(props.get("TasksCurrent", "0")) or 0,
            tasks_max=_parse_int_or_none(props.get("TasksMax", "")),
            io_read_bytes=_parse_int_or_none(props.get("IOReadBytes", "0")) or 0,
            io_write_bytes=_parse_int_or_none(props.get("IOWriteBytes", "0")) or 0,
            oom_kill_count=_parse_int_or_none(props.get("ManagedOOMKills", "0"))
            or (1 if props.get("Result") == "oom-kill" else 0),
        )

        sandbox = UnitSandboxAudit(
            unit_name=unit_name,
            dynamic_user=_parse_bool(props.get("DynamicUser", "no")),
            user=props.get("User", "root") or "root",
            no_new_privileges=_parse_bool(props.get("NoNewPrivileges", "no")),
            protect_system=props.get("ProtectSystem", "no") or "no",
            protect_home=props.get("ProtectHome", "no") or "no",
            private_tmp=_parse_bool(props.get("PrivateTmp", "no")),
            private_devices=_parse_bool(props.get("PrivateDevices", "no")),
            protect_kernel_tunables=_parse_bool(props.get("ProtectKernelTunables", "no")),
            protect_kernel_modules=_parse_bool(props.get("ProtectKernelModules", "no")),
            protect_control_groups=_parse_bool(props.get("ProtectControlGroups", "no")),
            restrict_namespaces=_parse_bool(props.get("RestrictNamespaces", "no")),
            restrict_suid_sgid=_parse_bool(props.get("RestrictSUIDSGID", "no")),
            lock_personality=_parse_bool(props.get("LockPersonality", "no")),
            memory_deny_write_execute=_parse_bool(props.get("MemoryDenyWriteExecute", "no")),
            capability_bounding_set=props.get("CapabilityBoundingSet", ""),
            system_call_filter=props.get("SystemCallFilter", ""),
            read_only_paths=_parse_space_list(props.get("ReadOnlyPaths", "")),
        )

        return SystemdUnitReport(
            unit_name=unit_name,
            load_state=props.get("LoadState", "loaded"),
            active_state=props.get("ActiveState", "unknown"),
            sub_state=props.get("SubState", "unknown"),
            unit_file_state=props.get("UnitFileState", "static"),
            result=props.get("Result", "success"),
            main_pid=_parse_int_or_none(props.get("MainPID", "0")) or 0,
            exec_main_status=_parse_int_or_none(props.get("ExecMainStatus", "0")) or 0,
            exec_main_code=_parse_int_or_none(props.get("ExecMainCode", "0")) or 0,
            n_restarts=_parse_int_or_none(props.get("NRestarts", "0")) or 0,
            restart_policy=props.get("Restart", "no"),
            restart_sec_us=_parse_int_or_none(props.get("RestartUSec", "100000")) or 100_000,
            active_enter_monotonic_us=_parse_int_or_none(
                props.get("ActiveEnterTimestampMonotonic", "0")
            )
            or 0,
            state_change_timestamp_monotonic_us=_parse_int_or_none(
                props.get("StateChangeTimestampMonotonic", "0")
            )
            or 0,
            cgroup=cgroup,
            sandbox=sandbox,
            requires=_parse_space_list(props.get("Requires", "")),
            wants=_parse_space_list(props.get("Wants", "")),
            after=_parse_space_list(props.get("After", "")),
            triggered_by=_parse_space_list(props.get("TriggeredBy", "")),
        )

    @staticmethod
    def parse_psi_file(resource: str, raw_psi: str) -> PressureStallSample:
        """Parses Linux `/proc/pressure/{cpu,memory,io}` contents."""
        sample = PressureStallSample(resource=resource)
        pattern = re.compile(
            r"^(some|full)\s+avg10=([\d.]+)\s+avg60=([\d.]+)\s+avg300=([\d.]+)\s+total=(\d+)"
        )
        for line in raw_psi.splitlines():
            m = pattern.match(line.strip())
            if not m:
                continue
            kind, a10, a60, a300, tot = m.groups()
            if kind == "some":
                sample.some_avg10 = float(a10)
                sample.some_avg60 = float(a60)
                sample.some_avg300 = float(a300)
                sample.some_total_us = int(tot)
            else:
                sample.full_avg10 = float(a10)
                sample.full_avg60 = float(a60)
                sample.full_avg300 = float(a300)
                sample.full_total_us = int(tot)
        return sample

    @staticmethod
    def analyze_dependency_cascade(reports: Sequence[SystemdUnitReport]) -> Dict[str, Any]:
        """Traces upstream failed units that explain downstream unit failures."""
        by_name = {r.unit_name: r for r in reports}
        failed_or_stopped = {
            r.unit_name
            for r in reports
            if r.health_state in (UnitHealthState.FAILED, UnitHealthState.OOM_KILLED, UnitHealthState.STOPPED)
        }
        cascades: List[Dict[str, Any]] = []
        root_causes: List[str] = []

        for rep in reports:
            if rep.unit_name not in failed_or_stopped:
                continue
            upstream_broken = [dep for dep in rep.requires if dep in failed_or_stopped]
            if upstream_broken:
                cascades.append(
                    {
                        "victim_unit": rep.unit_name,
                        "blocked_by_requires": upstream_broken,
                        "victim_state": rep.health_state.value,
                    }
                )
            else:
                root_causes.append(rep.unit_name)

        return {
            "total_units_analyzed": len(reports),
            "unhealthy_units": sorted(failed_or_stopped),
            "probable_root_cause_units": sorted(root_causes),
            "dependency_cascades": cascades,
            "blast_radius_ratio": round(len(failed_or_stopped) / max(1, len(reports)), 3),
        }

    @staticmethod
    def parse_unit_table(raw_list_units: str) -> List[Dict[str, str]]:
        """Parses tabular output of `systemctl list-units --type=service --all --no-pager --plain`."""
        parsed: List[Dict[str, str]] = []
        for line in raw_list_units.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("UNIT ") or clean.startswith("LOAD ") or "loaded units listed" in clean:
                continue
            parts = clean.split(None, 4)
            if len(parts) < 4:
                continue
            unit_name, load_s, active_s, sub_s = parts[:4]
            desc = parts[4] if len(parts) == 5 else ""
            if not ("." in unit_name):
                continue
            parsed.append(
                {
                    "unit": unit_name,
                    "load": load_s,
                    "active": active_s,
                    "sub": sub_s,
                    "description": desc,
                }
            )
        return parsed

    @staticmethod
    def evaluate_fleet_systemd(
        units: Sequence[SystemdUnitReport],
        psi_samples: Optional[Sequence[PressureStallSample]] = None,
    ) -> Dict[str, Any]:
        """Produces fleet-level readiness and security posture across analyzed units."""
        cascade = SystemdDeepAnalyzer.analyze_dependency_cascade(units)
        thrashing = [u.unit_name for u in units if u.health_state == UnitHealthState.THRASHING]
        oomed = [u.unit_name for u in units if u.health_state == UnitHealthState.OOM_KILLED]
        weak_sandbox = [
            u.unit_name
            for u in units
            if u.sandbox and u.sandbox.grade in (SandboxingGrade.WEAK, SandboxingGrade.EXPOSED)
        ]
        psi_alerts = [
            p.to_dict() for p in (psi_samples or []) if p.severity in ("high", "critical")
        ]

        avg_exposure = 0.0
        sandboxed = [u.sandbox.exposure_score() for u in units if u.sandbox]
        if sandboxed:
            avg_exposure = round(sum(sandboxed) / len(sandboxed), 2)

        return {
            "status": "critical" if (oomed or cascade["probable_root_cause_units"] or psi_alerts) else (
                "warning" if thrashing else "healthy"
            ),
            "total_units": len(units),
            "oom_killed_units": oomed,
            "thrashing_units": thrashing,
            "weak_sandbox_units": weak_sandbox,
            "mean_exposure_score": avg_exposure,
            "psi_alerts": psi_alerts,
            "cascade_analysis": cascade,
        }
