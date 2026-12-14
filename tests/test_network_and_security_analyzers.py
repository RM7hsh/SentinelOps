"""Unit tests for NetworkDiagnosticAnalyzer, CloudNativeSecurityAnalyzer, GitOpsChangeCorrelator, PredictiveScheduler, K8sWorkloadInspector, and SystemdAndCgroupParser."""

from pathlib import Path

from sentinelops.config import Settings
from sentinelops.connectors.gitops_auditor import GitOpsChangeCorrelator
from sentinelops.connectors.k8s_workload_inspector import KubernetesWorkloadInspector
from sentinelops.connectors.systemd_deep import SystemdAndCgroupParser
from sentinelops.core.event_bus import EventBus
from sentinelops.core.scheduler import PredictiveScheduler
from sentinelops.core.standalone_mocks import start_mock_server
from sentinelops.diagnostics.k8s_storage_security import CloudNativeSecurityAnalyzer
from sentinelops.diagnostics.network_analyzer import NetworkDiagnosticAnalyzer


def test_network_diagnostic_analyzer_interfaces_and_routes() -> None:
    ifaces = [
        {"ifname": "lo", "operstate": "UNKNOWN", "mtu": 65536, "addr_info": []},
        {
            "ifname": "eth0",
            "operstate": "UP",
            "mtu": 1500,
            "addr_info": [{"family": "inet", "local": "192.168.77.248", "prefixlen": 24}],
            "stats64": {"rx": {"dropped": 0, "errors": 0}, "tx": {"dropped": 0, "errors": 0}},
        },
        {
            "ifname": "eth1",
            "operstate": "DOWN",
            "mtu": 1500,
            "addr_info": [],
            "stats64": {"rx": {"dropped": 250, "errors": 2}, "tx": {"dropped": 0, "errors": 0}},
        },
    ]
    res = NetworkDiagnosticAnalyzer.analyze_interfaces(ifaces)
    assert res["total_interfaces"] == 2
    assert res["degraded_count"] == 1
    assert "eth1" in res["degraded_interfaces"]

    routes = NetworkDiagnosticAnalyzer.analyze_routes(
        [{"dst": "default", "gateway": "192.168.77.1"}, {"dst": "10.99.0.0/16", "type": "blackhole"}]
    )
    assert routes["has_default_route"] is True
    assert routes["healthy"] is False


def test_cloud_native_security_analyzers() -> None:
    trivy = CloudNativeSecurityAnalyzer.summarize_trivy_reports(
        {
            "items": [
                {
                    "metadata": {"namespace": "telemetry", "name": "api"},
                    "report": {"summary": {"criticalCount": 2, "highCount": 5, "mediumCount": 3}, "artifact": {"repository": "api", "tag": "1.0"}},
                }
            ]
        }
    )
    assert trivy["totals"]["critical"] == 2

    kyv = CloudNativeSecurityAnalyzer.summarize_kyverno_policy_reports(
        {"items": [{"summary": {"pass": 10, "fail": 1}, "results": [{"result": "fail", "policy": "require-non-root", "rule": "check-uid", "message": "UID 0 forbidden"}]}]}
    )
    assert kyv["compliant"] is False

    tet = CloudNativeSecurityAnalyzer.parse_tetragon_events(
        [{"process_exec": {"process": {"binary": "/bin/sh", "arguments": "-c id", "pod": {"name": "api-1"}}}}]
    )
    assert tet["suspicious_exec_count"] == 1

    bao = CloudNativeSecurityAnalyzer.evaluate_openbao_health({"initialized": True, "sealed": False, "version": "2.7.3"})
    assert bao["healthy"] is True


def test_gitops_correlator_k8s_workloads_and_systemd_deep() -> None:
    ranked = GitOpsChangeCorrelator.rank_commits_against_incident(
        [
            {"repo": "rm-k8s-platform", "sha": "abc12345", "author": "rm7", "message": "deploy: update valkey networkpolicy"},
            {"repo": "docs", "sha": "def67890", "author": "rm7", "message": "fix typo in readme"},
        ],
        "Cilium policy drop blocking valkey in telemetry",
    )
    assert ranked[0].commit_sha == "abc12345"

    deps = KubernetesWorkloadInspector.analyze_deployments(
        {"items": [{"metadata": {"namespace": "telemetry", "name": "api"}, "spec": {"replicas": 2}, "status": {"readyReplicas": 0, "availableReplicas": 0}}]}
    )
    assert len(deps["degraded"]) == 1

    pvcs = KubernetesWorkloadInspector.analyze_pvcs(
        {"items": [{"metadata": {"namespace": "db", "name": "pg-data"}, "spec": {"storageClassName": "ceph-rbd"}, "status": {"phase": "Pending"}}]}
    )
    assert pvcs["unbound_count"] == 1

    argo = KubernetesWorkloadInspector.analyze_argocd_apps(
        {"items": [{"metadata": {"name": "telemetry-api"}, "status": {"sync": {"status": "OutOfSync"}, "health": {"status": "Degraded"}}}]}
    )
    assert argo["unhealthy_count"] == 1

    failed = SystemdAndCgroupParser.parse_failed_units("● telemetry-ingestor.service loaded failed failed Telemetry Ingestor")
    assert failed["failed_count"] == 1

    dstats = SystemdAndCgroupParser.parse_docker_stats(
        "CONTAINER ID   NAME   CPU %   MEM USAGE / LIMIT   MEM %   NET I/O\nabc   ingestor   91.2%   3.5GiB / 4GiB   88.4%   1MB / 1MB"
    )
    assert len(dstats["hot_containers"]) == 1


def test_predictive_scheduler_runs_cycle_against_mock(tmp_path: Path) -> None:
    srv, base_url = start_mock_server()
    try:
        cfg = Settings(vm_url=base_url, db_path=str(tmp_path / "sched.db"), llm_provider="replay")
        bus = EventBus()
        sched = PredictiveScheduler(cfg, bus, interval_seconds=60)
        res = sched.run_once()
        assert len(res) >= 1
    finally:
        srv.shutdown()
        srv.server_close()
