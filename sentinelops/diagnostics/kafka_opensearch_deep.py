"""Deep Apache Kafka, ZooKeeper/KRaft, and OpenSearch/Elasticsearch Diagnostics Engine.

Provides zero-mutation analytical parsers and failure triage for:
- Kafka Consumer Group lag velocity (messages/s accumulation rate & drain ETA)
- Under-replicated / offline partitions & ISR shrink detection
- OpenSearch/Elasticsearch cluster health (`green`/`yellow`/`red`), unassigned shard root causes,
  JVM OldGen heap pressure, and search/index threadpool rejection storms
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class KafkaPartitionState:
    """Single Kafka topic-partition replica & ISR state."""

    topic: str
    partition: int
    leader: int
    replicas: List[int] = field(default_factory=list)
    isr: List[int] = field(default_factory=list)

    @property
    def is_offline(self) -> bool:
        return self.leader < 0

    @property
    def is_under_replicated(self) -> bool:
        return len(self.isr) < len(self.replicas)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "topic": self.topic,
            "partition": self.partition,
            "leader": self.leader,
            "replicas": self.replicas,
            "isr": self.isr,
            "under_replicated": self.is_under_replicated,
            "offline": self.is_offline,
        }


@dataclass
class ConsumerGroupLagSample:
    """Lag metrics for a Kafka consumer group partition."""

    group: str
    topic: str
    partition: int
    current_offset: int
    log_end_offset: int
    lag_previous: Optional[int] = None
    sample_interval_seconds: float = 60.0
    consumer_id: str = ""

    @property
    def lag(self) -> int:
        return max(0, self.log_end_offset - self.current_offset)

    @property
    def lag_velocity_msg_s(self) -> float:
        if self.lag_previous is None or self.sample_interval_seconds <= 0:
            return 0.0
        return round((self.lag - self.lag_previous) / self.sample_interval_seconds, 2)

    @property
    def estimated_drain_minutes(self) -> Optional[float]:
        vel = self.lag_velocity_msg_s
        if self.lag == 0:
            return 0.0
        if vel >= 0:
            return None  # Growing or stalled; will never drain without scaling consumers
        drain_rate = abs(vel)
        return round((self.lag / drain_rate) / 60.0, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "group": self.group,
            "topic": self.topic,
            "partition": self.partition,
            "lag": self.lag,
            "lag_velocity_msg_s": self.lag_velocity_msg_s,
            "drain_eta_minutes": self.estimated_drain_minutes,
            "has_consumer": bool(self.consumer_id and self.consumer_id != "-"),
        }


@dataclass
class OpenSearchNodeStats:
    """JVM, threadpool, and disk watermark telemetry for an OpenSearch/ES node."""

    node_name: str
    roles: List[str] = field(default_factory=list)
    heap_used_pct: float = 0.0
    disk_used_pct: float = 0.0
    cpu_pct: float = 0.0
    old_gc_count: int = 0
    old_gc_time_ms: int = 0
    search_rejected: int = 0
    write_rejected: int = 0
    circuit_breaker_tripped: int = 0

    @property
    def is_memory_stressed(self) -> bool:
        return self.heap_used_pct >= 85.0 or self.circuit_breaker_tripped > 0 or self.old_gc_time_ms >= 5000

    @property
    def is_disk_watermark_breached(self) -> bool:
        return self.disk_used_pct >= 85.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_name": self.node_name,
            "roles": self.roles,
            "heap_used_pct": self.heap_used_pct,
            "disk_used_pct": self.disk_used_pct,
            "search_rejected": self.search_rejected,
            "write_rejected": self.write_rejected,
            "circuit_breaker_tripped": self.circuit_breaker_tripped,
            "memory_stressed": self.is_memory_stressed,
            "disk_watermark_breached": self.is_disk_watermark_breached,
        }


class KafkaOpenSearchAnalyzer:
    """Analyzes Kafka CLI/metrics outputs and OpenSearch cluster health JSON payloads."""

    @staticmethod
    def parse_kafka_topics_describe(raw_text: str) -> List[KafkaPartitionState]:
        """Parses lines from `kafka-topics.sh --describe`."""
        parts: List[KafkaPartitionState] = []
        pattern = re.compile(
            r"Topic:\s*(\S+)\s+Partition:\s*(\d+)\s+Leader:\s*(-?\d+)\s+Replicas:\s*([\d,]+)\s+Isr:\s*([\d,]*)"
        )
        for line in raw_text.splitlines():
            m = pattern.search(line)
            if not m:
                continue
            topic, p_str, leader_str, reps_str, isr_str = m.groups()
            replicas = [int(x) for x in reps_str.split(",") if x.strip().isdigit()]
            isr = [int(x) for x in isr_str.split(",") if x.strip().isdigit()]
            parts.append(
                KafkaPartitionState(
                    topic=topic,
                    partition=int(p_str),
                    leader=int(leader_str),
                    replicas=replicas,
                    isr=isr,
                )
            )
        return parts

    @staticmethod
    def audit_kafka_cluster(
        partitions: Sequence[KafkaPartitionState],
        consumer_lags: Sequence[ConsumerGroupLagSample] = (),
        lag_threshold: int = 10_000,
    ) -> Dict[str, Any]:
        """Synthesizes broker replication faults and consumer backlog trends."""
        offline = [p.to_dict() for p in partitions if p.is_offline]
        under_rep = [p.to_dict() for p in partitions if p.is_under_replicated]
        growing_lags = [
            c.to_dict()
            for c in consumer_lags
            if c.lag >= lag_threshold or c.lag_velocity_msg_s > 0
        ]
        stalled_no_consumer = [
            c.to_dict()
            for c in consumer_lags
            if c.lag > 0 and not (c.consumer_id and c.consumer_id != "-")
        ]

        findings: List[str] = []
        if offline:
            findings.append(f"{len(offline)} OFFLINE Kafka partition(s) (Leader=-1) — active data unavailability")
        if under_rep:
            findings.append(f"{len(under_rep)} under-replicated partition(s) — broker failure or network ISR drop")
        if stalled_no_consumer:
            findings.append(f"{len(stalled_no_consumer)} partition(s) have active lag with NO attached consumer")
        if growing_lags:
            findings.append(f"{len(growing_lags)} partition(s) show high/accelerating consumer lag")

        status = "critical" if (offline or stalled_no_consumer) else (
            "warning" if (under_rep or growing_lags) else "healthy"
        )
        return {
            "status": status,
            "total_partitions": len(partitions),
            "offline_count": len(offline),
            "under_replicated_count": len(under_rep),
            "offline_partitions": offline[:10],
            "under_replicated_partitions": under_rep[:10],
            "high_or_growing_lags": growing_lags[:10],
            "findings": findings,
        }

    @staticmethod
    def analyze_opensearch_health(
        cluster_health_json: str,
        nodes: Sequence[OpenSearchNodeStats] = (),
    ) -> Dict[str, Any]:
        """Diagnoses OpenSearch/ES RED/YELLOW status, unassigned shards, and JVM bottlenecks."""
        try:
            health = json.loads(cluster_health_json)
        except json.JSONDecodeError as exc:
            return {"valid": False, "error": f"Invalid cluster health JSON: {exc}"}

        cluster_status = str(health.get("status", "unknown")).lower()
        unassigned = int(health.get("unassigned_shards") or 0)
        relocating = int(health.get("relocating_shards") or 0)
        active_pct = float(health.get("active_shards_percent_as_number") or 100.0)
        num_nodes = int(health.get("number_of_nodes") or len(nodes))

        mem_stressed = [n.to_dict() for n in nodes if n.is_memory_stressed]
        disk_breached = [n.to_dict() for n in nodes if n.is_disk_watermark_breached]
        rejected_writes = sum(n.write_rejected for n in nodes)
        rejected_searches = sum(n.search_rejected for n in nodes)

        findings: List[str] = []
        if cluster_status == "red":
            findings.append(f"Cluster status RED: {unassigned} unassigned primary/replica shards ({active_pct:.1f}% active)")
        elif cluster_status == "yellow":
            findings.append(f"Cluster status YELLOW: {unassigned} unassigned replica shards")
        if disk_breached:
            findings.append(
                f"{len(disk_breached)} node(s) exceeded 85% disk watermark blocking shard allocation"
            )
        if mem_stressed:
            findings.append(
                f"{len(mem_stressed)} node(s) experiencing JVM OldGen GC / parent circuit breaker pressure"
            )
        if rejected_writes > 0 or rejected_searches > 0:
            findings.append(
                f"Threadpool saturation detected: write_rejected={rejected_writes}, search_rejected={rejected_searches}"
            )

        return {
            "valid": True,
            "cluster_name": health.get("cluster_name", "unknown"),
            "cluster_status": cluster_status,
            "number_of_nodes": num_nodes,
            "unassigned_shards": unassigned,
            "relocating_shards": relocating,
            "active_shards_percent": round(active_pct, 2),
            "memory_stressed_nodes": mem_stressed,
            "disk_watermark_nodes": disk_breached,
            "rejected_operations": {"write": rejected_writes, "search": rejected_searches},
            "findings": findings,
        }
