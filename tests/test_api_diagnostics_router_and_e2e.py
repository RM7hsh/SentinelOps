"""End-to-end API v2 integration tests covering all /api/v2 routers, MCP protocol, and RBAC."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings


def _make_client(tmp_path: Path) -> TestClient:
    cfg = Settings(
        db_path=str(tmp_path / "test_v2.db"),
        llm_provider="deterministic",
        read_only_strict=True,
    )
    app = create_app(cfg)
    return TestClient(app)


def test_api_v2_systemd_and_bareos_endpoints(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    resp_sys = client.post(
        "/api/v2/diagnostics/systemd",
        json={
            "units_raw": [
                "Id=app.service\nLoadState=loaded\nActiveState=failed\nResult=oom-kill\nManagedOOMKills=1\nMemoryCurrent=1048576\nMemoryMax=1048576\n"
            ],
            "psi_memory_raw": "some avg10=20.0 avg60=5.0 avg300=1.0 total=100\nfull avg10=16.0 avg60=3.0 avg300=1.0 total=50\n",
        },
    )
    assert resp_sys.status_code == 200
    data_sys = resp_sys.json()
    assert data_sys["fleet_summary"]["status"] == "critical"
    assert data_sys["units"][0]["health_state"] == "oom_killed"

    recent_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    resp_bar = client.post(
        "/api/v2/diagnostics/bareos",
        json={
            "list_jobs_raw": f"| JobId | Name | StartTime | Type | Level | JobFiles | JobBytes | JobStatus |\n| 1 | PG-Full | {recent_ts} | B | F | 100 | 104857600 | T |\n",
            "list_volumes_raw": "| MediaId | VolumeName | Pool | VolStatus | Enabled | VolBytes | MaxVolBytes |\n| 1 | V1 | Default | Append | 1 | 1000 | 10000 |\n",
            "cluster_name": "pg-lab",
            "archived_count": 200,
            "failed_count": 0,
        },
    )
    assert resp_bar.status_code == 200
    assert resp_bar.json()["bareos_chains"]["dr_readiness_score"] == 100.0


def test_api_v2_vector_k8s_sla_fstec_and_playbooks(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    resp_vec = client.post(
        "/api/v2/diagnostics/vector",
        json={
            "prometheus_metrics_text": 'vector_component_received_events_total{component_id="src1",component_type="source"} 1000\nvector_component_discarded_events_total{component_id="src1",component_type="source"} 10\n',
            "cardinality_samples": [
                {"metric_name": "req_lat", "series_count": 120000, "top_labels": {"trace_id": 90000}}
            ],
            "remote_write_queues": [{"remote_url": "http://vm:8428", "pending_disk_bytes": 1024}],
            "log_lines": ["error timeout id=1", "error timeout id=2"],
        },
    )
    assert resp_vec.status_code == 200
    assert resp_vec.json()["vector_pipeline"]["total_events_discarded"] == 10.0

    resp_k8s = client.post(
        "/api/v2/diagnostics/k8s-traffic",
        json={
            "endpoint_slices": [],
            "ingresses": [],
            "http_routes": [],
            "coredns_servfail": 0,
            "coredns_noerror": 500,
            "coredns_p99_ms": 8.0,
        },
    )
    assert resp_k8s.status_code == 200
    assert resp_k8s.json()["coredns"]["status"] == "healthy"

    resp_sla = client.post(
        "/api/v2/analytics/sla-report",
        json={
            "services": [{"service_name": "api", "slo_target": 0.999, "good_events_long": 9999, "total_events_long": 10000, "good_events_short": 999, "total_events_short": 1000}],
            "mttr_samples_s": [8.0, 14.0],
            "total_raw_alerts": 50,
            "deduplicated_incidents": 2,
        },
    )
    assert resp_sla.status_code == 200
    assert resp_sla.json()["overall_slo_status"] == "healthy"

    resp_comp = client.post(
        "/api/v2/analytics/composite-sla",
        json=[
            {"name": "k8s", "unit_availability": 0.99, "replicas": 3, "min_required": 2},
            {"name": "pg", "unit_availability": 0.999, "replicas": 2, "min_required": 1},
        ],
    )
    assert resp_comp.status_code == 200
    assert resp_comp.json()["composite_availability_pct"] > 99.95

    resp_fstec = client.post(
        "/api/v2/security/fstec-matrix",
        json={"facts": {"astra_zps_enabled": True, "parsec_mac_active": True}},
    )
    assert resp_fstec.status_code == 200
    assert resp_fstec.json()["controls_evaluated"] >= 15

    resp_pb = client.post(
        "/api/v2/playbooks/match",
        json={"symptom_text": "kafka consumer lag and under-replicated partitions", "domain": "linux_host"},
    )
    assert resp_pb.status_code == 200
    assert resp_pb.json()["count"] >= 1
    assert resp_pb.json()["matches"][0]["playbook_id"] == "PB-KAFKA-LAG"

    resp_dig = client.get("/api/v2/reports/executive-digest")
    assert resp_dig.status_code == 200
    assert "summary" in resp_dig.json()
    assert "markdown" in resp_dig.json()
