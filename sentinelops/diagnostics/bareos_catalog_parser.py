"""Bareos & PostgreSQL WAL Disaster Recovery catalog parser and RPO/RTO SLA auditor.

Analyzes read-only outputs from:
- Bareos `bconsole`: `status dir`, `list jobs`, `list volumes`
- PostgreSQL system views: `pg_stat_replication`, `pg_stat_archiver`
- Computes RPO lag, incremental backup chain integrity, volume pool exhaustion, and RTO readiness.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence


class BackupLevel(str, Enum):
    FULL = "F"
    DIFFERENTIAL = "D"
    INCREMENTAL = "I"
    VIRTUAL_FULL = "V"
    UNKNOWN = "?"


class JobOutcome(str, Enum):
    OK = "T"
    OK_WITH_WARNINGS = "W"
    ERROR = "E"
    FATAL = "f"
    CANCELED = "A"
    RUNNING = "R"
    QUEUED = "C"


@dataclass
class BareosJobRecord:
    """Single backup job row from Bareos catalog (`list jobs`)."""

    job_id: int
    name: str
    start_time: Optional[datetime]
    job_type: str = "B"
    level: BackupLevel = BackupLevel.INCREMENTAL
    job_files: int = 0
    job_bytes: int = 0
    status: str = "T"
    client_name: str = ""
    pool_name: str = ""
    duration_seconds: float = 0.0

    @property
    def is_success(self) -> bool:
        return self.status in ("T", "W")

    @property
    def throughput_mb_s(self) -> float:
        if self.duration_seconds <= 0:
            return 0.0
        return round((self.job_bytes / (1024 * 1024)) / self.duration_seconds, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "level": self.level.value,
            "job_files": self.job_files,
            "job_mb": round(self.job_bytes / (1024 * 1024), 2),
            "status": self.status,
            "success": self.is_success,
            "throughput_mb_s": self.throughput_mb_s,
        }


@dataclass
class BareosVolumeRecord:
    """Represents a Bareos storage volume parsed from `list volumes`."""

    media_id: int
    volume_name: str
    pool_name: str
    vol_status: str
    enabled: bool = True
    vol_bytes: int = 0
    max_vol_bytes: int = 0
    retention_seconds: int = 0
    last_written: Optional[datetime] = None

    @property
    def utilization_pct(self) -> Optional[float]:
        if self.max_vol_bytes <= 0:
            return None
        return round((self.vol_bytes / self.max_vol_bytes) * 100.0, 2)

    @property
    def is_healthy_writable(self) -> bool:
        return self.enabled and self.vol_status in ("Append", "Purged", "Recycle")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "media_id": self.media_id,
            "volume_name": self.volume_name,
            "pool_name": self.pool_name,
            "status": self.vol_status,
            "enabled": self.enabled,
            "size_gb": round(self.vol_bytes / (1024**3), 3),
            "utilization_pct": self.utilization_pct,
            "writable": self.is_healthy_writable,
        }


@dataclass
class PgWalArchiverStatus:
    """PostgreSQL `pg_stat_archiver` + `pg_stat_replication` telemetry snapshot."""

    cluster_name: str
    archived_count: int = 0
    failed_count: int = 0
    last_archived_wal: str = ""
    last_archived_time: Optional[datetime] = None
    last_failed_wal: str = ""
    last_failed_time: Optional[datetime] = None
    replication_lag_bytes: int = 0
    replication_replay_lag_seconds: float = 0.0
    sync_standby_count: int = 0
    async_standby_count: int = 0

    @property
    def archiver_broken(self) -> bool:
        if self.failed_count == 0:
            return False
        if self.last_failed_time and self.last_archived_time:
            return self.last_failed_time > self.last_archived_time
        return self.failed_count > 0 and not self.last_archived_time

    def rpo_seconds(self, now: Optional[datetime] = None) -> float:
        ref = now or datetime.now(timezone.utc)
        lag_arch = 0.0
        if self.last_archived_time:
            ts = (
                self.last_archived_time
                if self.last_archived_time.tzinfo
                else self.last_archived_time.replace(tzinfo=timezone.utc)
            )
            lag_arch = max(0.0, (ref - ts).total_seconds())
        return round(max(lag_arch, self.replication_replay_lag_seconds), 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cluster_name": self.cluster_name,
            "archived_count": self.archived_count,
            "failed_count": self.failed_count,
            "last_archived_wal": self.last_archived_wal,
            "last_failed_wal": self.last_failed_wal,
            "archiver_broken": self.archiver_broken,
            "replication_lag_mb": round(self.replication_lag_bytes / (1024 * 1024), 2),
            "replay_lag_s": self.replication_replay_lag_seconds,
            "rpo_seconds": self.rpo_seconds(),
        }


class BareosDRAnalyzer:
    """Parses Bareos `bconsole` tables and audits backup chain RPO/RTO compliance."""

    @staticmethod
    def _parse_dt(raw: str) -> Optional[datetime]:
        s = (raw or "").strip()
        if not s or s in ("0000-00-00 00:00:00", "NULL", "None", "-"):
            return None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d-%b-%y %H:%M", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    @staticmethod
    def _split_pipe_row(line: str) -> List[str]:
        return [col.strip() for col in line.strip().strip("|").split("|")]

    @classmethod
    def parse_list_jobs(cls, raw_output: str) -> List[BareosJobRecord]:
        """Parses standard `bconsole` ASCII pipe table emitted by `list jobs`."""
        jobs: List[BareosJobRecord] = []
        headers: List[str] = []

        for line in raw_output.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("+") or clean.startswith("Automatically"):
                continue
            if not clean.startswith("|"):
                continue
            cols = cls._split_pipe_row(clean)
            if not headers and any(c.lower() == "jobid" for c in cols):
                headers = [c.lower().replace(" ", "_") for c in cols]
                continue
            if not headers or len(cols) < 6:
                continue

            row = dict(zip(headers, cols))
            try:
                jid = int(row.get("jobid", "0").replace(",", ""))
            except ValueError:
                continue

            lvl_raw = (row.get("level") or "?").strip()[:1].upper()
            try:
                lvl = BackupLevel(lvl_raw)
            except ValueError:
                lvl = BackupLevel.UNKNOWN

            def _to_int(key: str) -> int:
                raw_n = (row.get(key) or "0").replace(",", "").strip()
                try:
                    return int(raw_n)
                except ValueError:
                    return 0

            jobs.append(
                BareosJobRecord(
                    job_id=jid,
                    name=row.get("name", "unknown"),
                    start_time=cls._parse_dt(row.get("starttime", "")),
                    job_type=(row.get("type") or "B")[:1],
                    level=lvl,
                    job_files=_to_int("jobfiles"),
                    job_bytes=_to_int("jobbytes"),
                    status=(row.get("jobstatus") or "?")[:1],
                    client_name=row.get("client", ""),
                    pool_name=row.get("pool", ""),
                )
            )
        return jobs

    @classmethod
    def parse_list_volumes(cls, raw_output: str) -> List[BareosVolumeRecord]:
        """Parses Bareos `list volumes` pipe table."""
        vols: List[BareosVolumeRecord] = []
        headers: List[str] = []

        for line in raw_output.splitlines():
            clean = line.strip()
            if not clean.startswith("|"):
                continue
            cols = cls._split_pipe_row(clean)
            if not headers and any(c.lower() == "mediaid" for c in cols):
                headers = [c.lower().replace(" ", "_") for c in cols]
                continue
            if not headers or len(cols) < 5:
                continue

            row = dict(zip(headers, cols))
            try:
                mid = int((row.get("mediaid") or "0").replace(",", ""))
            except ValueError:
                continue

            def _int_col(key: str) -> int:
                try:
                    return int((row.get(key) or "0").replace(",", ""))
                except ValueError:
                    return 0

            vols.append(
                BareosVolumeRecord(
                    media_id=mid,
                    volume_name=row.get("volumename", f"vol-{mid}"),
                    pool_name=row.get("pool", "Default"),
                    vol_status=row.get("volstatus", "Unknown"),
                    enabled=str(row.get("enabled", "1")).strip() in ("1", "yes", "true"),
                    vol_bytes=_int_col("volbytes"),
                    max_vol_bytes=_int_col("maxvolbytes"),
                    retention_seconds=_int_col("volretention"),
                    last_written=cls._parse_dt(row.get("lastwritten", "")),
                )
            )
        return vols

    @staticmethod
    def validate_backup_chains(
        jobs: Sequence[BareosJobRecord],
        rpo_max_hours: float = 24.0,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Audits per-job-name restore chain integrity (Full anchor + unbroken Incr/Diff)."""
        ref = now or datetime.now(timezone.utc)
        by_job: Dict[str, List[BareosJobRecord]] = {}
        for j in jobs:
            if j.job_type != "B":
                continue
            by_job.setdefault(j.name, []).append(j)

        broken_chains: List[Dict[str, Any]] = []
        rpo_breaches: List[Dict[str, Any]] = []
        healthy_jobs: List[str] = []

        for job_name, records in sorted(by_job.items()):
            ordered = sorted(
                records,
                key=lambda x: (x.start_time or datetime.min.replace(tzinfo=timezone.utc), x.job_id),
            )
            successful = [r for r in ordered if r.is_success]
            full_backups = [r for r in successful if r.level in (BackupLevel.FULL, BackupLevel.VIRTUAL_FULL)]

            if not full_backups:
                broken_chains.append(
                    {"job": job_name, "reason": "No successful Full or VirtualFull anchor backup in catalog"}
                )
                continue

            last_full = full_backups[-1]
            tail = [r for r in ordered if r.job_id >= last_full.job_id]
            failed_tail = [r for r in tail if not r.is_success]

            if not successful:
                broken_chains.append({"job": job_name, "reason": "All backups failed"})
                continue

            latest_ok = successful[-1]
            if latest_ok.start_time:
                age_hours = max(0.0, (ref - latest_ok.start_time).total_seconds() / 3600.0)
                if age_hours > rpo_max_hours:
                    rpo_breaches.append(
                        {
                            "job": job_name,
                            "hours_since_last_ok": round(age_hours, 2),
                            "rpo_limit_hours": rpo_max_hours,
                        }
                    )

            if failed_tail and tail[-1] in failed_tail:
                broken_chains.append(
                    {
                        "job": job_name,
                        "reason": f"Latest backup JobId={tail[-1].job_id} failed with status={tail[-1].status}",
                    }
                )
            else:
                healthy_jobs.append(job_name)

        return {
            "total_backup_definitions": len(by_job),
            "healthy_chains": healthy_jobs,
            "broken_chains": broken_chains,
            "rpo_breaches": rpo_breaches,
            "dr_readiness_score": round(
                (len(healthy_jobs) - 0.5 * len(rpo_breaches)) / max(1, len(by_job)) * 100.0, 1
            ),
        }

    @staticmethod
    def estimate_restore_rto(
        jobs: Sequence[BareosJobRecord],
        job_name: str,
        network_limit_mb_s: float = 125.0,
    ) -> Dict[str, Any]:
        """Estimates Worst-Case Restore Time Objective (Full + Diff + Incr chain replay)."""
        candidates = [j for j in jobs if j.name == job_name and j.is_success]
        if not candidates:
            return {"job": job_name, "restorable": False, "estimated_rto_minutes": None}

        ordered = sorted(candidates, key=lambda x: x.job_id)
        full_idx = -1
        for idx in range(len(ordered) - 1, -1, -1):
            if ordered[idx].level in (BackupLevel.FULL, BackupLevel.VIRTUAL_FULL):
                full_idx = idx
                break
        if full_idx == -1:
            return {"job": job_name, "restorable": False, "estimated_rto_minutes": None}

        chain = ordered[full_idx:]
        total_bytes = sum(j.job_bytes for j in chain)
        total_files = sum(j.job_files for j in chain)
        total_mb = total_bytes / (1024 * 1024)
        # Account for tape/disk seek + DB catalog metadata hydration overhead (~35ms per 100 files)
        metadata_overhead_s = (total_files / 100.0) * 0.035 + len(chain) * 18.0
        transfer_s = total_mb / max(1.0, network_limit_mb_s)
        total_s = transfer_s + metadata_overhead_s
        return {
            "job": job_name,
            "restorable": True,
            "chain_length": len(chain),
            "restore_mb": round(total_mb, 2),
            "restore_files": total_files,
            "estimated_rto_minutes": round(total_s / 60.0, 2),
        }

    @staticmethod
    def audit_postgres_wal_dr(
        pg: PgWalArchiverStatus,
        jobs: Sequence[BareosJobRecord],
        volumes: Sequence[BareosVolumeRecord],
        rpo_max_seconds: float = 300.0,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Correlates PostgreSQL WAL archiving + replication lag with Bareos physical basebackups."""
        chain_audit = BareosDRAnalyzer.validate_backup_chains(jobs, rpo_max_hours=24.0, now=now)
        pg_rpo = pg.rpo_seconds(now=now)
        pool_issues: List[str] = []

        pools: Dict[str, List[BareosVolumeRecord]] = {}
        for v in volumes:
            pools.setdefault(v.pool_name, []).append(v)

        for pool, pvols in pools.items():
            writable = [v for v in pvols if v.is_healthy_writable]
            err_vols = [v.volume_name for v in pvols if v.vol_status in ("Error", "Disabled")]
            if not writable:
                pool_issues.append(f"Pool '{pool}' has ZERO writable volumes remaining")
            if err_vols:
                pool_issues.append(f"Pool '{pool}' contains volumes in Error state: {', '.join(err_vols)}")

        issues: List[str] = list(pool_issues)
        if pg.archiver_broken:
            issues.append(
                f"PostgreSQL WAL archive failing on {pg.last_failed_wal} (failed_count={pg.failed_count})"
            )
        if pg_rpo > rpo_max_seconds:
            issues.append(
                f"PostgreSQL DR RPO lag {pg_rpo}s exceeds threshold {rpo_max_seconds}s"
            )
        if chain_audit["broken_chains"]:
            issues.append(f"{len(chain_audit['broken_chains'])} Bareos backup chain(s) broken")

        severity = "critical" if (pg.archiver_broken or any("ZERO writable" in x for x in issues)) else (
            "warning" if issues else "healthy"
        )
        return {
            "status": severity,
            "postgres": pg.to_dict(),
            "bareos_chains": chain_audit,
            "pool_count": len(pools),
            "issues": issues,
        }
