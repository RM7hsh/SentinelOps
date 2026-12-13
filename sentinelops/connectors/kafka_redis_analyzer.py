"""Kafka Consumer Lag & Redis/Valkey Memory/Eviction Read-Only Analyzers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class KafkaHealthReport:
    total_lag: int
    under_replicated_partitions: int
    offline_partitions: int
    hot_consumer_groups: List[Dict[str, Any]]
    healthy: bool
    recommendations: List[str]


class KafkaDiagnosticAnalyzer:
    """Analyzes Kafka broker/partition/consumer-group lag telemetry in read-only mode."""

    @staticmethod
    def analyze(
        consumer_groups: List[Dict[str, Any]],
        under_replicated: int = 0,
        offline_partitions: int = 0,
        lag_threshold: int = 5000,
    ) -> KafkaHealthReport:
        total_lag = 0
        hot_groups: List[Dict[str, Any]] = []
        for grp in consumer_groups:
            lag = int(grp.get("lag") or 0)
            total_lag += lag
            if lag >= lag_threshold:
                hot_groups.append({"group": grp.get("group", "unknown"), "topic": grp.get("topic", ""), "lag": lag})

        hot_groups.sort(key=lambda g: g["lag"], reverse=True)
        recs: List[str] = []
        if offline_partitions > 0:
            recs.append(f"CRITICAL: {offline_partitions} offline partition(s) — check broker ISR & disk health.")
        if under_replicated > 0:
            recs.append(f"WARN: {under_replicated} under-replicated partitions — inspect broker network/disk IO.")
        if hot_groups:
            recs.append(f"Consumer lag elevated in {len(hot_groups)} group(s) (max {hot_groups[0]['lag']}) — scale consumers.")
        if not recs:
            recs.append("Kafka cluster healthy; ISR nominal and consumer lag within bounds.")

        return KafkaHealthReport(
            total_lag=total_lag,
            under_replicated_partitions=under_replicated,
            offline_partitions=offline_partitions,
            hot_consumer_groups=hot_groups,
            healthy=(offline_partitions == 0 and under_replicated == 0 and len(hot_groups) == 0),
            recommendations=recs,
        )


class ValkeyRedisAnalyzer:
    """Parses Redis / Valkey `INFO` output for fragmentation, evictions, and blocked clients."""

    @staticmethod
    def parse_info(info_text: str) -> Dict[str, Any]:
        kv: Dict[str, str] = {}
        for raw in (info_text or "").splitlines():
            s = raw.strip()
            if not s or s.startswith("#") or ":" not in s:
                continue
            k, v = s.split(":", 1)
            kv[k.strip()] = v.strip()

        used_mem = int(kv.get("used_memory") or 0)
        max_mem = int(kv.get("maxmemory") or 0)
        frag_ratio = float(kv.get("mem_fragmentation_ratio") or 1.0)
        evicted = int(kv.get("evicted_keys") or 0)
        blocked = int(kv.get("blocked_clients") or 0)
        connected = int(kv.get("connected_clients") or 0)

        mem_pct = round((used_mem / max_mem) * 100.0, 2) if max_mem > 0 else 0.0
        issues: List[str] = []
        if max_mem > 0 and mem_pct >= 90.0:
            issues.append(f"Memory near maxmemory ({mem_pct}%) — eviction risk.")
        if evicted > 0:
            issues.append(f"Key evictions observed (evicted_keys={evicted}).")
        if frag_ratio >= 1.8:
            issues.append(f"High memory fragmentation ratio ({frag_ratio}).")
        if blocked >= 10:
            issues.append(f"{blocked} blocked clients waiting on list/stream ops.")

        return {
            "connected_clients": connected,
            "blocked_clients": blocked,
            "memory_used_pct": mem_pct,
            "fragmentation_ratio": frag_ratio,
            "evicted_keys": evicted,
            "issues": issues,
            "healthy": len(issues) == 0,
        }
