"""Tests for EtcdControlPlaneAnalyzer, OnCallAlertRouter, and remaining FastAPI v2 endpoints."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings
from sentinelops.diagnostics.etcd_controlplane_analyzer import EtcdControlPlaneAnalyzer, EtcdMemberHealth
from sentinelops.integrations.pagerduty_alert_router import MaintenanceWindow, OnCallAlertRouter


def test_etcd_quorum_and_disk_diagnostics() -> None:
    raw = json.dumps(
        [
            {"Endpoint": "10.0.0.1:2379", "Status": {"header": {"member_id": "1", "raft_term": 12, "revision": 5000}, "leader": "1", "dbSize": 7 * 1024**3, "dbSizeInUse": 2 * 1024**3}},
            {"Endpoint": "10.0.0.2:2379", "Status": {"header": {"member_id": "2", "raft_term": 12, "revision": 5000}, "leader": "1", "dbSize": 100 * 1024**2, "dbSizeInUse": 90 * 1024**2}},
            {"Endpoint": "10.0.0.3:2379", "Status": {"header": {"member_id": "3", "raft_term": 12, "revision": 4990}, "leader": "1", "dbSize": 100 * 1024**2, "dbSizeInUse": 90 * 1024**2}},
        ]
    )
    members = EtcdControlPlaneAnalyzer.parse_etcdctl_status_json(raw)
    assert len(members) == 3
    members[0].wal_fsync_p99_ms = 42.0
    members[2].healthy = False

    audit = EtcdControlPlaneAnalyzer.audit_cluster(members, apiserver_inflight_mutating=250)
    assert audit["quorum_intact"] is True
    assert audit["fault_tolerance_remaining"] == 0
    assert audit["status"] == "critical"
    assert any("NOSPACE" in i for i in audit["issues"])

    # Simulate second node loss -> quorum lost!
    members[1].healthy = False
    lost = EtcdControlPlaneAnalyzer.audit_cluster(members)
    assert lost["quorum_intact"] is False
    assert lost["status"] == "critical"


def test_oncall_alert_router_and_maintenance_suppression() -> None:
    now = datetime(2026, 12, 13, 18, 0, tzinfo=timezone.utc)
    mw = MaintenanceWindow(
        window_id="MW-PG-UPGRADE",
        target_hosts=["db-01"],
        services=["postgres"],
        starts_at=now - timedelta(minutes=15),
        ends_at=now + timedelta(minutes=45),
        reason="Planned PostgreSQL minor upgrade",
    )
    router = OnCallAlertRouter(maintenance_windows=[mw])

    suppressed = router.route_alert("PostgresDown", "critical", host="db-01", service="postgres", domain="database", at_time=now)
    assert suppressed["action"] == "suppressed_maintenance"
    assert suppressed["auto_investigate"] is False

    active = router.route_alert("PostgresDown", "critical", host="db-02", service="postgres", domain="database", at_time=now)
    assert active["action"] == "routed"
    assert active["team_name"] == "DBA-OnCall"
    assert "pager" in active["channels"]

    fp1 = router.fingerprint("HighCPU", "web-1", "api", "linux_host")
    fp2 = router.fingerprint(" highcpu ", "WEB-1", "API", "linux_host")
    assert fp1 == fp2


def test_api_v2_kafka_and_capacity_endpoints(tmp_path: Path) -> None:
    cfg = Settings(db_path=str(tmp_path / "v2_kafka_cap.db"), llm_provider="deterministic")
    client = TestClient(create_app(cfg))

    r_kafka = client.post(
        "/api/v2/diagnostics/kafka-opensearch",
        json={
            "kafka_topics_raw": "Topic: ev   Partition: 0    Leader: -1   Replicas: 1,2 Isr: \n",
            "opensearch_health_json": '{"cluster_name":"logs","status":"red","unassigned_shards":5}',
        },
    )
    assert r_kafka.status_code == 200
    assert r_kafka.json()["kafka"]["status"] == "critical"
    assert r_kafka.json()["opensearch"]["cluster_status"] == "red"

    r_cap = client.post(
        "/api/v2/analytics/capacity-forecast",
        json={
            "resource_name": "pvc-vmstorage",
            "points": [[0, 100.0], [3600, 110.0], [7200, 120.0]],
            "limit_value": 200.0,
        },
    )
    assert r_cap.status_code == 200
    assert r_cap.json()["hours_until_exhaustion"] == 8.0
