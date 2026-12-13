"""Kubernetes etcd Quorum, Raft Latency, WAL Fsync, and Control Plane API Server Analyzer.

Parses sanitized read-only outputs from:
- `etcdctl endpoint status --write-out=json`
- `etcdctl endpoint health --write-out=json`
- Prometheus metrics (`etcd_disk_wal_fsync_duration_seconds_bucket`, `etcd_mvcc_db_total_size_in_bytes`,
  `etcd_server_leader_changes_seen_total`, `apiserver_request_duration_seconds`)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class EtcdMemberHealth:
    """Telemetry snapshot for a single etcd cluster member."""

    endpoint: str
    member_id: str
    is_leader: bool = False
    healthy: bool = True
    raft_term: int = 0
    raft_index: int = 0
    db_size_bytes: int = 0
    db_size_in_use_bytes: int = 0
    db_quota_bytes: int = 8 * 1024**3  # Default 8 GiB quota
    wal_fsync_p99_ms: float = 0.0
    backend_commit_p99_ms: float = 0.0
    leader_changes_1h: int = 0
    peer_rtt_ms: float = 0.0

    @property
    def db_utilization_pct(self) -> float:
        if self.db_quota_bytes <= 0:
            return 0.0
        return round((self.db_size_bytes / self.db_quota_bytes) * 100.0, 2)

    @property
    def fragmentation_ratio(self) -> float:
        if self.db_size_bytes <= 0:
            return 0.0
        waste = max(0, self.db_size_bytes - self.db_size_in_use_bytes)
        return round(waste / self.db_size_bytes, 3)

    def diagnose_member(self) -> List[str]:
        issues: List[str] = []
        if not self.healthy:
            issues.append(f"Member {self.endpoint} failed health check")
        if self.db_utilization_pct >= 80.0:
            issues.append(
                f"etcd DB size {self.db_utilization_pct}% of quota — NOSPACE alarm imminent (requires compaction + defrag)"
            )
        if self.wal_fsync_p99_ms >= 25.0:
            issues.append(
                f"WAL fsync p99 latency {self.wal_fsync_p99_ms:.1f}ms exceeds 25ms threshold (disk I/O saturation)"
            )
        if self.backend_commit_p99_ms >= 50.0:
            issues.append(
                f"Backend BoltDB commit latency {self.backend_commit_p99_ms:.1f}ms elevated"
            )
        if self.leader_changes_1h >= 3:
            issues.append(
                f"Raft leader election flapping ({self.leader_changes_1h} changes/1h)"
            )
        if self.fragmentation_ratio >= 0.45 and self.db_size_bytes > 512 * 1024 * 1024:
            issues.append(
                f"High BoltDB fragmentation ({self.fragmentation_ratio * 100:.1f}% reclaimable space)"
            )
        return issues

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "member_id": self.member_id,
            "is_leader": self.is_leader,
            "healthy": self.healthy,
            "raft_term": self.raft_term,
            "db_size_mb": round(self.db_size_bytes / (1024 * 1024), 2),
            "db_utilization_pct": self.db_utilization_pct,
            "fragmentation_ratio": self.fragmentation_ratio,
            "wal_fsync_p99_ms": self.wal_fsync_p99_ms,
            "leader_changes_1h": self.leader_changes_1h,
            "issues": self.diagnose_member(),
        }


class EtcdControlPlaneAnalyzer:
    """Evaluates etcd quorum fault tolerance, Raft drift, and API server saturation."""

    @staticmethod
    def quorum_needed(cluster_size: int) -> int:
        return (cluster_size // 2) + 1

    @staticmethod
    def parse_etcdctl_status_json(raw_json: str) -> List[EtcdMemberHealth]:
        """Parses output of `etcdctl endpoint status --write-out=json`."""
        try:
            items = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
        if not isinstance(items, list):
            return []

        members: List[EtcdMemberHealth] = []
        for entry in items:
            endpoint = str(entry.get("Endpoint") or entry.get("endpoint") or "unknown")
            st = entry.get("Status") or entry.get("status") or {}
            hdr = st.get("header") or {}
            mid = str(hdr.get("member_id") or "")
            leader = str(st.get("leader") or "")
            members.append(
                EtcdMemberHealth(
                    endpoint=endpoint,
                    member_id=mid,
                    is_leader=bool(mid and leader and mid == leader),
                    healthy=True,
                    raft_term=int(hdr.get("raft_term") or 0),
                    raft_index=int(st.get("raftIndex") or hdr.get("revision") or 0),
                    db_size_bytes=int(st.get("dbSize") or 0),
                    db_size_in_use_bytes=int(st.get("dbSizeInUse") or st.get("dbSize") or 0),
                )
            )
        return members

    @classmethod
    def audit_cluster(
        cls,
        members: Sequence[EtcdMemberHealth],
        apiserver_inflight_mutating: int = 0,
        apiserver_5xx_rate: float = 0.0,
    ) -> Dict[str, Any]:
        """Determines Raft quorum safety margin and aggregates control-plane bottlenecks."""
        total = len(members)
        healthy_members = [m for m in members if m.healthy]
        quorum = cls.quorum_needed(total) if total > 0 else 1
        fault_tolerance = max(0, len(healthy_members) - quorum)
        quorum_intact = len(healthy_members) >= quorum and total > 0

        leaders = [m.endpoint for m in healthy_members if m.is_leader]
        all_issues: List[str] = []
        if not quorum_intact:
            all_issues.append(
                f"CRITICAL QUORUM LOSS: only {len(healthy_members)}/{total} etcd members healthy (need {quorum})"
            )
        elif fault_tolerance == 0 and total >= 3:
            all_issues.append(
                f"Zero quorum fault tolerance remaining ({len(healthy_members)}/{total} healthy — losing 1 more node breaks cluster)"
            )
        if quorum_intact and len(leaders) != 1 and members:
            all_issues.append(f"Unexpected etcd leader count={len(leaders)}: {leaders}")

        for m in members:
            all_issues.extend(m.diagnose_member())

        if apiserver_inflight_mutating >= 200 or apiserver_5xx_rate >= 0.02:
            all_issues.append(
                f"kube-apiserver overload: inflight_mutating={apiserver_inflight_mutating}, 5xx_rate={apiserver_5xx_rate * 100:.2f}%"
            )

        status = "critical" if (not quorum_intact or any("NOSPACE" in i for i in all_issues)) else (
            "warning" if all_issues else "healthy"
        )
        return {
            "status": status,
            "cluster_size": total,
            "healthy_count": len(healthy_members),
            "quorum_required": quorum,
            "quorum_intact": quorum_intact,
            "fault_tolerance_remaining": fault_tolerance,
            "leaders": leaders,
            "issues": all_issues,
            "members": [m.to_dict() for m in members],
        }
