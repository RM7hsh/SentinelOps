"""Database Lock-Wait Graph, Deadlock Cycle Detector, and Connection Pool Saturation Analyzer.

Supports read-only triage for:
- PostgreSQL `pg_stat_activity` + `pg_blocking_pids()` lock chains (identifies head blocker PID & idle-in-transaction roots)
- MySQL/InnoDB `SHOW ENGINE INNODB STATUS` deadlock transactions & buffer pool hit ratio
- PgBouncer / connection pool saturation & active-vs-idle ratio analysis
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set


@dataclass
class PgSessionLockRow:
    """Normalized row from PostgreSQL `pg_stat_activity` with `pg_blocking_pids(pid)`."""

    pid: int
    usename: str
    state: str  # active | idle in transaction | idle | fastpath function call
    wait_event_type: str = ""
    wait_event: str = ""
    duration_seconds: float = 0.0
    blocking_pids: List[int] = field(default_factory=list)
    query_fingerprint: str = ""

    @property
    def is_blocked(self) -> bool:
        return len(self.blocking_pids) > 0

    @property
    def is_idle_in_tx(self) -> bool:
        return "idle in transaction" in self.state.lower()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "user": self.usename,
            "state": self.state,
            "wait_event": f"{self.wait_event_type}:{self.wait_event}".strip(":"),
            "duration_seconds": round(self.duration_seconds, 2),
            "blocking_pids": self.blocking_pids,
            "query": self.query_fingerprint[:120],
        }


@dataclass
class PoolerMetrics:
    """Connection pool saturation telemetry (PgBouncer / HikariCP / ProxySQL)."""

    pool_name: str
    active_clients: int
    waiting_clients: int
    server_active: int
    server_idle: int
    max_client_conn: int
    pool_size: int
    avg_wait_ms: float = 0.0

    @property
    def pool_saturation_pct(self) -> float:
        if self.pool_size <= 0:
            return 0.0
        return round((self.server_active / self.pool_size) * 100.0, 2)

    @property
    def is_congested(self) -> bool:
        return self.waiting_clients > 0 or self.pool_saturation_pct >= 90.0 or self.avg_wait_ms >= 50.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pool_name": self.pool_name,
            "waiting_clients": self.waiting_clients,
            "server_active": self.server_active,
            "pool_size": self.pool_size,
            "saturation_pct": self.pool_saturation_pct,
            "avg_wait_ms": self.avg_wait_ms,
            "congested": self.is_congested,
        }


class DatabaseLockAndPoolAnalyzer:
    """Constructs blocking trees, parses InnoDB deadlocks, and diagnoses DB stalls safely."""

    @staticmethod
    def build_pg_blocking_tree(sessions: Sequence[PgSessionLockRow]) -> Dict[str, Any]:
        """Identifies root head blockers (`blocking_pids=[]` that block other sessions) and cycles."""
        by_pid = {s.pid: s for s in sessions}
        all_blockers: Set[int] = set()
        blocked_sessions: List[PgSessionLockRow] = []

        for s in sessions:
            if s.blocking_pids:
                blocked_sessions.append(s)
                all_blockers.update(s.blocking_pids)

        head_blockers: List[PgSessionLockRow] = []
        idle_tx_blockers: List[PgSessionLockRow] = []
        for bpid in sorted(all_blockers):
            holder = by_pid.get(bpid)
            if not holder:
                continue
            if not holder.blocking_pids:
                head_blockers.append(holder)
            if holder.is_idle_in_tx:
                idle_tx_blockers.append(holder)

        # Detect cycles via DFS
        cycles: List[List[int]] = []
        visiting: Set[int] = set()
        visited: Set[int] = set()

        def dfs(pid: int, path: List[int]) -> None:
            if pid in visited:
                return
            if pid in visiting:
                idx = path.index(pid)
                cycles.append(path[idx:] + [pid])
                return
            visiting.add(pid)
            sess = by_pid.get(pid)
            if sess:
                for nxt in sess.blocking_pids:
                    dfs(nxt, path + [nxt])
            visiting.remove(pid)
            visited.add(pid)

        for s in blocked_sessions:
            if s.pid not in visited:
                dfs(s.pid, [s.pid])

        max_wait_s = max((s.duration_seconds for s in blocked_sessions), default=0.0)
        findings: List[str] = []
        if cycles:
            findings.append(f"Lock cycle / deadlock detected across PIDs: {cycles[0]}")
        if idle_tx_blockers:
            findings.append(
                f"{len(idle_tx_blockers)} head blocker(s) stuck in 'idle in transaction' state (app leaked TX)"
            )
        if blocked_sessions:
            findings.append(
                f"{len(blocked_sessions)} blocked PostgreSQL session(s); worst wait={max_wait_s:.1f}s"
            )

        status = "critical" if (cycles or len(blocked_sessions) >= 5 or max_wait_s >= 30.0) else (
            "warning" if blocked_sessions else "healthy"
        )
        return {
            "status": status,
            "total_sessions": len(sessions),
            "blocked_count": len(blocked_sessions),
            "max_blocked_duration_s": round(max_wait_s, 2),
            "head_blockers": [h.to_dict() for h in head_blockers],
            "idle_in_tx_blockers": [i.to_dict() for i in idle_tx_blockers],
            "cycles": cycles,
            "findings": findings,
        }

    @staticmethod
    def parse_innodb_deadlock_section(raw_status: str) -> Dict[str, Any]:
        """Extracts transaction IDs, lock tables, and victim TX from `SHOW ENGINE INNODB STATUS`."""
        has_deadlock = "LATEST DETECTED DEADLOCK" in raw_status
        tx_ids = re.findall(r"TRANSACTION\s+(\d+),\s+ACTIVE\s+(\d+)\s+sec", raw_status)
        tables = sorted(set(re.findall(r"RECORD LOCKS.*?table\s+`([^`]+)`\.`([^`]+)`", raw_status)))
        victim_m = re.search(r"WE ROLL BACK TRANSACTION\s+\((\d+)\)", raw_status)
        bp_hit_m = re.search(r"Buffer pool hit rate\s+(\d+)\s*/\s*(\d+)", raw_status)
        bp_hit_pct: Optional[float] = None
        if bp_hit_m:
            num, den = int(bp_hit_m.group(1)), max(1, int(bp_hit_m.group(2)))
            bp_hit_pct = round((num / den) * 100.0, 2)

        return {
            "deadlock_detected": has_deadlock,
            "involved_transactions": [{"tx_id": t[0], "active_sec": int(t[1])} for t in tx_ids],
            "contended_tables": [f"{db}.{tbl}" for db, tbl in tables],
            "rolled_back_victim": victim_m.group(1) if victim_m else None,
            "buffer_pool_hit_pct": bp_hit_pct,
        }

    @staticmethod
    def audit_connection_pools(pools: Sequence[PoolerMetrics]) -> Dict[str, Any]:
        """Assesses connection pooler queue pressure."""
        congested = [p.to_dict() for p in pools if p.is_congested]
        total_waiting = sum(p.waiting_clients for p in pools)
        return {
            "status": "critical" if total_waiting >= 10 else ("warning" if congested else "healthy"),
            "pool_count": len(pools),
            "total_waiting_clients": total_waiting,
            "congested_pools": congested,
        }
