"""Tests for KafkaDiagnosticAnalyzer, ValkeyRedisAnalyzer, NetworkSegmentationAuditor, ChangeImpactScorer, EnterprisePlaybooks, and SentinelOpsClient SDK."""

from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.analytics.change_impact import ChangeImpactScorer
from sentinelops.api.app import create_app
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.connectors.kafka_redis_analyzer import KafkaDiagnosticAnalyzer, ValkeyRedisAnalyzer
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry
from sentinelops.playbooks.engine import PlaybookExecutor
from sentinelops.playbooks.enterprise_catalog import ENTERPRISE_PLAYBOOKS
from sentinelops.security.network_policy_auditor import NetworkSegmentationAuditor


def test_kafka_and_valkey_analyzers() -> None:
    k_rep = KafkaDiagnosticAnalyzer.analyze(
        [{"group": "telemetry-cg", "topic": "events", "lag": 18500}, {"group": "ok-cg", "topic": "t", "lag": 12}],
        under_replicated=3,
        offline_partitions=1,
    )
    assert k_rep.healthy is False
    assert k_rep.total_lag == 18512
    assert len(k_rep.hot_consumer_groups) == 1

    v_info = "connected_clients:42\nblocked_clients:14\nused_memory:950000000\nmaxmemory:1000000000\nmem_fragmentation_ratio:2.1\nevicted_keys:128\n"
    v_rep = ValkeyRedisAnalyzer.parse_info(v_info)
    assert v_rep["healthy"] is False
    assert v_rep["memory_used_pct"] == 95.0
    assert len(v_rep["issues"]) == 4


def test_network_segmentation_auditor_and_change_impact_scorer() -> None:
    net_res = NetworkSegmentationAuditor.audit_k8s_network_policies(
        ["telemetry", "auth", "kube-system"],
        {"items": [{"metadata": {"namespace": "telemetry", "name": "open-pol"}, "spec": {"ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]}}]},
        {"items": [{"metadata": {"namespace": "telemetry", "name": "pg-ext"}, "spec": {"type": "LoadBalancer", "ports": [{"port": 5432}]}}]},
    )
    assert net_res["compliant"] is False
    assert "auth" in net_res["uncovered_namespaces"]
    assert len(net_res["wildcard_ingress_policies"]) == 1
    assert len(net_res["exposed_sensitive_services"]) == 1

    risk = ChangeImpactScorer.score_action("systemctl restart mysql.service", "prod", blast_radius_score=4, has_rollback_plan=False, active_alerts_count=6)
    assert risk.risk_tier == "critical"
    assert risk.requires_senior_approval is True


def test_enterprise_playbooks_catalog_execution(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "epb.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)

    assert len(ENTERPRISE_PLAYBOOKS) >= 16
    for pb_id, pb in ENTERPRISE_PLAYBOOKS.items():
        res = PlaybookExecutor.run_playbook(pb, reg, host="obs-01", incident_id=f"inc-{pb_id}")
        assert res["playbook_id"] == pb_id
        assert res["steps_run"] == len(pb.steps)


def test_openapi_schema_contract(tmp_path: Path) -> None:
    app = create_app(Settings(llm_provider="replay", db_path=str(tmp_path / "oa.db")))
    client = TestClient(app)
    oa = client.get("/openapi.json").json()
    assert "/api/incidents" in oa["paths"]
    assert "/api/approvals/{approval_id}/decide" in oa["paths"]
    assert "/api/security/posture" in oa["paths"]
