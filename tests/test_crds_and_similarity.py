"""Tests for KubernetesCRDAnalyzer, ZabbixProblemAnalyzer, IncidentSimilarityMatcher, and TimeSeriesMath."""

from sentinelops.analytics.incident_similarity import IncidentSimilarityMatcher
from sentinelops.analytics.timeseries_math import TimeSeriesMath
from sentinelops.connectors.docker_and_prom import DockerInspectAnalyzer, PrometheusExpositionParser
from sentinelops.connectors.zabbix_deep import ZabbixProblemAnalyzer
from sentinelops.diagnostics.kubernetes_deep_crds import KubernetesCRDAnalyzer


def test_k8s_crds_analyzers() -> None:
    cnpg = KubernetesCRDAnalyzer.analyze_cnpg_clusters(
        {"items": [{"metadata": {"namespace": "telemetry", "name": "pg"}, "spec": {"instances": 3}, "status": {"readyInstances": 2, "phase": "Cluster in unhealthy state"}}]}
    )
    assert len(cnpg["degraded"]) == 1

    certs = KubernetesCRDAnalyzer.analyze_certificates(
        {"items": [{"metadata": {"namespace": "gateway", "name": "tls"}, "status": {"conditions": [{"type": "Ready", "status": "False", "reason": "Pending"}]}}]}
    )
    assert certs["unready_count"] == 1

    es = KubernetesCRDAnalyzer.analyze_external_secrets(
        {"items": [{"metadata": {"namespace": "auth", "name": "kc-secret"}, "status": {"conditions": [{"type": "Ready", "status": "False", "reason": "SecretSyncedError"}]}}]}
    )
    assert es["failed_count"] == 1

    vel = KubernetesCRDAnalyzer.analyze_velero_backups(
        {"items": [{"metadata": {"name": "b1"}, "status": {"phase": "PartiallyFailed", "errors": 2, "warnings": 1}}]}
    )
    assert vel["failed_count"] == 1


def test_zabbix_flapping_and_incident_similarity() -> None:
    probs = [
        {"eventid": str(i), "objectid": "777", "name": "MySQL Lock", "severity": "4", "acknowledged": "0", "r_eventid": "0"}
        for i in range(4)
    ]
    zres = ZabbixProblemAnalyzer.summarize_problems(probs)
    assert len(zres["flapping_triggers"]) == 1
    assert len(zres["unacknowledged_high_or_disaster"]) == 4

    hist = [
        {"id": "inc-old1", "title": "OOM Killer telemetry-ingestor", "description": "RSS memory leak", "target_host": "worker-01", "status": "resolved", "mttr_seconds": 14.2},
        {"id": "inc-old2", "title": "Disk 97% full var log", "description": "journald unrotated", "target_host": "obs-01", "status": "resolved", "mttr_seconds": 9.5},
    ]
    sim = IncidentSimilarityMatcher.find_similar("OOM leak on worker-01", "telemetry-ingestor RSS exceeded", hist)
    assert len(sim) >= 1
    assert sim[0]["incident_id"] == "inc-old1"


def test_timeseries_math_docker_and_prom_parsers() -> None:
    s = TimeSeriesMath.summarize([10, 20, 30, 40, 50, 100])
    assert s.p50 == 35.0
    assert s.p95 > 80.0
    r = TimeSeriesMath.pearson_correlation([1, 2, 3, 4, 5], [2, 4, 6, 8, 10])
    assert r == 1.0
    pairs = TimeSeriesMath.find_correlated_pairs({"iowait": [1, 2, 3, 4], "latency": [10, 20, 30, 40], "noise": [5, 1, 5, 1]})
    assert len(pairs) == 1

    d_res = DockerInspectAnalyzer.analyze_containers(
        [{"Name": "/ingestor", "State": {"Running": False, "OOMKilled": True, "ExitCode": 137}, "RestartCount": 5, "Config": {}, "HostConfig": {"Memory": 1024 * 1024 * 512}}]
    )
    assert "ingestor" in d_res["oom_killed_containers"]

    prom_txt = '# HELP up Target up\n# TYPE up gauge\nup{job="vm"} 1\nup{job="vl"} 1\nhttp_requests_total{code="503"} 12\n'
    p_res = PrometheusExpositionParser.parse_text(prom_txt)
    assert p_res["total_series"] == 3
    assert p_res["unique_metric_names"] == 2
