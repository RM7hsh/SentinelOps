"""Tests for KafkaOpenSearchAnalyzer, CapacityForecastEngine, and extended /api/v2 routes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinelops.analytics.capacity_forecast_engine import CapacityForecastEngine
from sentinelops.api.app import create_app
from sentinelops.config import Settings
from sentinelops.diagnostics.kafka_opensearch_deep import (
    ConsumerGroupLagSample,
    KafkaOpenSearchAnalyzer,
    OpenSearchNodeStats,
)


KAFKA_TOPICS_SAMPLE = """Topic: orders.events   Partition: 0    Leader: 1   Replicas: 1,2,3 Isr: 1,2,3
Topic: orders.events   Partition: 1    Leader: 2   Replicas: 2,3,1 Isr: 2
Topic: audit.deadletter Partition: 0   Leader: -1  Replicas: 3,1,2 Isr: 
"""


def test_kafka_topic_and_consumer_lag_diagnostics() -> None:
    parts = KafkaOpenSearchAnalyzer.parse_kafka_topics_describe(KAFKA_TOPICS_SAMPLE)
    assert len(parts) == 3
    assert parts[0].is_under_replicated is False
    assert parts[1].is_under_replicated is True
    assert parts[2].is_offline is True

    lags = [
        ConsumerGroupLagSample("billing-cg", "orders.events", 1, current_offset=50000, log_end_offset=85000, lag_previous=20000, sample_interval_seconds=60.0, consumer_id="c-1"),
        ConsumerGroupLagSample("dlq-cg", "audit.deadletter", 0, current_offset=10, log_end_offset=500, consumer_id="-"),
        ConsumerGroupLagSample("draining-cg", "orders.events", 0, current_offset=9000, log_end_offset=10200, lag_previous=2400, sample_interval_seconds=60.0, consumer_id="c-2"),
    ]
    assert lags[0].lag == 35000
    assert lags[0].lag_velocity_msg_s > 0
    assert lags[0].estimated_drain_minutes is None
    assert lags[2].estimated_drain_minutes == 1.0

    audit = KafkaOpenSearchAnalyzer.audit_kafka_cluster(parts, lags)
    assert audit["status"] == "critical"
    assert audit["offline_count"] == 1
    assert audit["under_replicated_count"] >= 2


def test_opensearch_red_cluster_diagnostics() -> None:
    health_json = json.dumps(
        {
            "cluster_name": "logs-opensearch",
            "status": "red",
            "number_of_nodes": 3,
            "unassigned_shards": 14,
            "relocating_shards": 0,
            "active_shards_percent_as_number": 78.4,
        }
    )
    nodes = [
        OpenSearchNodeStats("os-data-01", roles=["data"], heap_used_pct=91.5, disk_used_pct=88.2, write_rejected=45, circuit_breaker_tripped=2),
        OpenSearchNodeStats("os-data-02", roles=["data"], heap_used_pct=62.0, disk_used_pct=55.0),
    ]
    diag = KafkaOpenSearchAnalyzer.analyze_opensearch_health(health_json, nodes)
    assert diag["valid"] is True
    assert diag["cluster_status"] == "red"
    assert len(diag["memory_stressed_nodes"]) == 1
    assert len(diag["disk_watermark_nodes"]) == 1
    assert diag["rejected_operations"]["write"] == 45


def test_capacity_exhaustion_ols_and_holt_forecast() -> None:
    # Linear leak: +10 GB/hour from 100 GB toward 200 GB ceiling
    pts = [(float(h * 3600), 100.0 + h * 10.0) for h in range(6)]
    res = CapacityForecastEngine.forecast_exhaustion("/var/lib/victoriametrics", pts, limit_value=200.0)
    assert res.status == "critical"
    assert res.r_squared == pytest.approx(1.0, abs=1e-4)
    assert res.slope_per_hour == pytest.approx(10.0, abs=1e-3)
    assert res.hours_until_exhaustion == pytest.approx(5.0, abs=0.2)

    holt = CapacityForecastEngine.holt_linear_smooth([10, 12, 14, 16, 18], horizon_steps=4)
    assert holt["trend_per_step"] > 0
    assert holt["forecast"][-1] > 18.0

    rs_up = CapacityForecastEngine.recommend_rightsizing("api", p99_memory_mb=490.0, current_limit_mb=512.0, p99_cpu_cores=0.4, current_cpu_limit=0.5)
    assert rs_up["action"] == "scale_up_oom_risk"

    rs_down = CapacityForecastEngine.recommend_rightsizing("idle-job", p99_memory_mb=64.0, current_limit_mb=1024.0, p99_cpu_cores=0.05, current_cpu_limit=1.0)
    assert rs_down["action"] == "reclaim_overprovisioned"
