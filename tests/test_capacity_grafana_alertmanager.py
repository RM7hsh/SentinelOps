"""Tests for AlertmanagerClient, GrafanaClient, KubernetesEventCorrelator, CapacityPlanner, and CLI TUI."""

from sentinelops.analytics.capacity_planner import CapacityPlanner
from sentinelops.cli.tui_dashboard import render_terminal_dashboard
from sentinelops.connectors.alertmanager_client import AlertmanagerClient
from sentinelops.connectors.grafana_client import GrafanaClient
from sentinelops.core.standalone_mocks import start_mock_server
from sentinelops.diagnostics.k8s_event_correlator import KubernetesEventCorrelator


def test_alertmanager_client_and_k8s_event_correlator() -> None:
    srv, url = start_mock_server()
    try:
        am = AlertmanagerClient(url)
        assert am.ready() is True
        al = am.list_alerts()
        assert al["ok"] is True and al["count"] == 1
    finally:
        srv.shutdown()
        srv.server_close()

    gf = GrafanaClient("")
    assert gf.configured is False

    corr = KubernetesEventCorrelator.correlate_cluster_signals(
        pods_summary={"unhealthy_count": 1, "unhealthy_pods": [{"namespace": "telemetry", "name": "api-1", "node": "k8s-w-02", "waiting_reason": "CrashLoopBackOff", "restarts": 8}]},
        nodes_summary={"pressured_nodes": ["k8s-w-02"]},
        events_summary={"top_warnings": [{"namespace": "telemetry", "name": "api-1", "reason": "FailedScheduling", "message": "0/3 nodes available"}]},
        pvcs_summary={"unbound_pvcs": [{"namespace": "db", "name": "pg-pvc", "phase": "Pending", "storage_class": "ceph-rbd"}]},
    )
    assert corr["correlated_findings_count"] == 3
    assert corr["cluster_healthy"] is False


def test_capacity_planner_and_terminal_dashboard() -> None:
    cap = CapacityPlanner.assess_node("obs-01", cpu_used_pct=10.0, ram_used_pct=94.0, disk_used_pct=86.0, conn_used_pct=90.0)
    assert cap["overall_risk"] == "critical"
    assert any(a["risk"] == "overprovisioned" for a in cap["assessments"])

    dash = render_terminal_dashboard(
        [{"id": "inc-1", "title": "OOM on worker", "target_host": "w-01", "status": "resolved", "confidence": 0.94, "tokens_saved": 58898}],
        {"llm_provider": "opencode", "llm_model": "deepseek", "ssh_hosts_count": 2, "kubeconfig_configured": True},
    )
    assert "SentinelOps SRE Console" in dash
    assert "inc-1" in dash
