"""PostgreSQL & MySQL Read-Only diagnostic parsers (locks, pool saturation, replication lag)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class DatabaseHealthSummary:
    engine: str  # postgresql | mysql
    active_connections: int
    max_connections: int
    connection_usage_pct: float
    waiting_locks: int
    longest_query_sec: float
    replication_lag_sec: float
    issues: List[str]


class DatabaseDiagnosticAnalyzer:
    """Analyzes read-only metrics and text diagnostics for PostgreSQL and MySQL."""

    @staticmethod
    def analyze_postgresql(
        activity_rows: List[Dict[str, Any]],
        max_connections: int = 200,
        replication_lag_sec: float = 0.0,
    ) -> DatabaseHealthSummary:
        total = len(activity_rows)
        waiting = sum(1 for r in activity_rows if r.get("wait_event_type") == "Lock" or r.get("waiting"))
        longest = max((float(r.get("duration_sec") or 0.0) for r in activity_rows), default=0.0)
        pct = round((total / max(1, max_connections)) * 100.0, 2)

        issues: List[str] = []
        if pct >= 85.0:
            issues.append(f"PostgreSQL connection pool saturation at {pct}% ({total}/{max_connections}).")
        if waiting >= 3:
            issues.append(f"{waiting} sessions blocked on Lock wait_event_type.")
        if longest >= 60.0:
            issues.append(f"Long-running query detected ({longest:.1f}s), risking autovacuum/lock pileup.")
        if replication_lag_sec >= 10.0:
            issues.append(f"Streaming replication lag elevated: {replication_lag_sec:.1f}s.")

        return DatabaseHealthSummary(
            engine="postgresql",
            active_connections=total,
            max_connections=max_connections,
            connection_usage_pct=pct,
            waiting_locks=waiting,
            longest_query_sec=round(longest, 2),
            replication_lag_sec=round(replication_lag_sec, 2),
            issues=issues,
        )

    @staticmethod
    def analyze_mysql(
        processlist_rows: List[Dict[str, Any]],
        innodb_status_text: str = "",
        max_connections: int = 200,
    ) -> DatabaseHealthSummary:
        total = len(processlist_rows)
        waiting = sum(
            1
            for r in processlist_rows
            if "lock" in str(r.get("state") or "").lower() or "waiting" in str(r.get("state") or "").lower()
        )
        longest = max((float(r.get("time") or 0.0) for r in processlist_rows), default=0.0)
        pct = round((total / max(1, max_connections)) * 100.0, 2)

        deadlock_found = "LATEST DETECTED DEADLOCK" in (innodb_status_text or "").upper()
        lock_waits_m = re.findall(r"LOCK WAIT\s+\d+\s+lock struct", innodb_status_text or "", re.IGNORECASE)
        waiting = max(waiting, len(lock_waits_m))

        issues: List[str] = []
        if pct >= 85.0:
            issues.append(f"MySQL connections near max_connections: {total}/{max_connections} ({pct}%).")
        if waiting > 0:
            issues.append(f"Detected {waiting} InnoDB lock-waiting transactions.")
        if deadlock_found:
            issues.append("Recent InnoDB deadlock recorded in SHOW ENGINE INNODB STATUS.")
        if longest >= 30.0:
            issues.append(f"Slow MySQL thread running for {longest:.0f}s.")

        return DatabaseHealthSummary(
            engine="mysql",
            active_connections=total,
            max_connections=max_connections,
            connection_usage_pct=pct,
            waiting_locks=waiting,
            longest_query_sec=round(longest, 2),
            replication_lag_sec=0.0,
            issues=issues,
        )
