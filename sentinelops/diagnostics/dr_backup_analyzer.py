"""Backup & Disaster Recovery (Bareos / pgBackRest / Velero) RPO/SLO Compliance Analyzer."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class BackupAuditResult:
    system: str
    total_jobs: int
    failed_jobs: int
    rpo_breached: bool
    max_age_hours: float
    issues: List[str]


class DisasterRecoveryAnalyzer:
    """Evaluates backup job metadata to verify RPO targets without touching backup storage."""

    @staticmethod
    def audit_jobs(system: str, jobs: List[Dict[str, Any]], max_rpo_hours: float = 24.0) -> BackupAuditResult:
        failed = [j for j in jobs if str(j.get("status") or "").lower() not in ("completed", "ok", "success", "t")]
        ages = [float(j.get("age_hours") or 0.0) for j in jobs]
        max_age = max(ages, default=999.0)
        rpo_breach = max_age > max_rpo_hours or len(jobs) == 0

        issues: List[str] = []
        if len(jobs) == 0:
            issues.append(f"No {system} backup records found — RPO cannot be verified.")
        if failed:
            issues.append(f"{len(failed)} {system} backup job(s) failed or partially completed.")
        if max_age > max_rpo_hours and jobs:
            issues.append(f"Latest {system} backup age ({max_age:.1f}h) exceeds RPO ({max_rpo_hours:.1f}h).")

        return BackupAuditResult(
            system=system,
            total_jobs=len(jobs),
            failed_jobs=len(failed),
            rpo_breached=rpo_breach,
            max_age_hours=round(max_age, 2),
            issues=issues,
        )
