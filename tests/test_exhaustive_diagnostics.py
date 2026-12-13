"""Exhaustive unit & scenario tests for deep diagnostics modules:
- SystemdDeepAnalyzer (cgroups, PSI, cascade propagation, sandboxing exposure)
- BareosDRAnalyzer & PostgreSQL WAL DR validation (backup chain integrity, RTO math)
- ObservabilityPipelineAnalyzer (Vector internal metrics, cardinality, vmagent, log storms)
- K8sTrafficPathAuditor (Ingress/HTTPRoute blackholes, Cilium BGP, CoreDNS, TLS SAN)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sentinelops.connectors.k8s_gateway_and_istio import (
    BgpPeerStatus,
    CoreDnsMetricsSnapshot,
    K8sTrafficPathAuditor,
    TlsCertMetadata,
)
from sentinelops.diagnostics.bareos_catalog_parser import (
    BackupLevel,
    BareosDRAnalyzer,
    BareosJobRecord,
    BareosVolumeRecord,
    PgWalArchiverStatus,
)
from sentinelops.diagnostics.systemd_deep_units import (
    SandboxingGrade,
    SystemdDeepAnalyzer,
    UnitHealthState,
)
from sentinelops.diagnostics.vector_pipeline_analyzer import (
    MetricCardinalitySample,
    ObservabilityPipelineAnalyzer,
    RemoteWriteQueueStatus,
)


SAMPLE_SYSTEMCTL_OOM = """Id=worker-ingest.service
LoadState=loaded
ActiveState=failed
SubState=failed
UnitFileState=enabled
Result=oom-kill
MainPID=0
ExecMainStatus=137
NRestarts=4
Restart=always
MemoryCurrent=2147483648
MemoryMax=2147483648
TasksCurrent=85
TasksMax=100
ManagedOOMKills=2
User=root
NoNewPrivileges=no
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
PrivateDevices=no
Requires=postgresql.service network-online.target
"""

SAMPLE_SYSTEMCTL_HARDENED = """Id=sentinel-ro-probe.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
Result=success
MainPID=4120
ExecMainStatus=0
NRestarts=0
MemoryCurrent=41943040
MemoryMax=536870912
TasksCurrent=6
TasksMax=256
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_NET_BIND_SERVICE
SystemCallFilter=@system-service
Requires=
"""


def test_systemd_oom_kill_and_weak_sandbox_scoring() -> None:
    report = SystemdDeepAnalyzer.parse_show_output(SAMPLE_SYSTEMCTL_OOM)
    assert report.unit_name == "worker-ingest.service"
    assert report.health_state == UnitHealthState.OOM_KILLED
    assert report.cgroup.oom_kill_count == 2
    assert report.cgroup.memory_utilization_pct == 100.0
    assert report.cgroup.tasks_utilization_pct == 85.0
    assert "OOM" in report.diagnosis_summary()
    assert report.sandbox is not None
    assert report.sandbox.grade == SandboxingGrade.EXPOSED
    assert len(report.sandbox.missing_hardening_controls()) >= 6


def test_systemd_hardened_unit_grade_and_cascade_graph() -> None:
    hardened = SystemdDeepAnalyzer.parse_show_output(SAMPLE_SYSTEMCTL_HARDENED)
    assert hardened.health_state == UnitHealthState.HEALTHY
    assert hardened.sandbox is not None
    assert hardened.sandbox.grade == SandboxingGrade.EXCELLENT
    assert hardened.sandbox.exposure_score() <= 1.5

    pg = SystemdDeepAnalyzer.parse_show_output(
        "Id=postgresql.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\n"
    )
    oomed = SystemdDeepAnalyzer.parse_show_output(SAMPLE_SYSTEMCTL_OOM)
    cascade = SystemdDeepAnalyzer.analyze_dependency_cascade([pg, oomed, hardened])
    assert cascade["total_units_analyzed"] == 3
    assert "postgresql.service" in cascade["probable_root_cause_units"]
    assert any(c["victim_unit"] == "worker-ingest.service" for c in cascade["dependency_cascades"])

    psi_mem = SystemdDeepAnalyzer.parse_psi_file(
        "memory",
        "some avg10=45.20 avg60=12.10 avg300=4.00 total=9123456\n"
        "full avg10=18.50 avg60=6.30 avg300=2.10 total=3456789\n",
    )
    assert psi_mem.severity == "critical"
    fleet = SystemdDeepAnalyzer.evaluate_fleet_systemd([pg, oomed, hardened], [psi_mem])
    assert fleet["status"] == "critical"
    assert "worker-ingest.service" in fleet["oom_killed_units"]


def test_systemd_list_units_table_parser() -> None:
    raw = """  UNIT                         LOAD   ACTIVE SUB     DESCRIPTION
  docker.service               loaded active running Docker Application Container Engine
  postgresql@16-main.service   loaded failed failed  PostgreSQL Cluster 16-main
1 loaded units listed.
"""
    rows = SystemdDeepAnalyzer.parse_unit_table(raw)
    assert len(rows) == 2
    assert rows[1]["unit"] == "postgresql@16-main.service"
    assert rows[1]["active"] == "failed"


BAREOS_JOBS_SAMPLE = """+-------+--------------------+---------------------+------+-------+----------+----------------+-----------+
| JobId | Name               | StartTime           | Type | Level | JobFiles | JobBytes       | JobStatus |
+-------+--------------------+---------------------+------+-------+----------+----------------+-----------+
| 101   | Backup-Postgres-DR | 2026-12-12 01:00:00 | B    | F     | 4500     | 10737418240    | T         |
| 102   | Backup-Postgres-DR | 2026-12-13 01:00:00 | B    | I     | 320      | 536870912      | T         |
| 103   | Backup-AppConfig   | 2026-12-13 02:00:00 | B    | I     | 15       | 20480          | E         |
+-------+--------------------+---------------------+------+-------+----------+----------------+-----------+
"""

BAREOS_VOLUMES_SAMPLE = """+---------+--------------+-------------+-----------+---------+------------+---------------+
| MediaId | VolumeName   | Pool        | VolStatus | Enabled | VolBytes   | MaxVolBytes   |
+---------+--------------+-------------+-----------+---------+------------+---------------+
| 1       | Vol-Full-001 | Daily-Pool  | Append    | 1       | 1073741824 | 10737418240   |
| 2       | Vol-Incr-002 | Broken-Pool | Error     | 0       | 536870912  | 10737418240   |
+---------+--------------+-------------+-----------+---------+------------+---------------+
"""


def test_bareos_catalog_and_pg_wal_audit() -> None:
    ref_now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
    jobs = BareosDRAnalyzer.parse_list_jobs(BAREOS_JOBS_SAMPLE)
    assert len(jobs) == 3
    assert jobs[0].level == BackupLevel.FULL
    assert jobs[0].is_success is True
    assert jobs[2].is_success is False

    vols = BareosDRAnalyzer.parse_list_volumes(BAREOS_VOLUMES_SAMPLE)
    assert len(vols) == 2
    assert vols[0].is_healthy_writable is True
    assert vols[1].is_healthy_writable is False

    rto = BareosDRAnalyzer.estimate_restore_rto(jobs, "Backup-Postgres-DR", network_limit_mb_s=100.0)
    assert rto["restorable"] is True
    assert rto["chain_length"] == 2
    assert rto["estimated_rto_minutes"] > 0

    pg = PgWalArchiverStatus(
        cluster_name="pg-prod-01",
        archived_count=5120,
        failed_count=4,
        last_archived_wal="0000000100000010000000A1",
        last_archived_time=ref_now - timedelta(minutes=25),
        last_failed_wal="0000000100000010000000A2",
        last_failed_time=ref_now - timedelta(minutes=2),
        replication_lag_bytes=16 * 1024 * 1024,
        replication_replay_lag_seconds=45.0,
    )
    audit = BareosDRAnalyzer.audit_postgres_wal_dr(pg, jobs, vols, rpo_max_seconds=300.0, now=ref_now)
    assert audit["status"] == "critical"
    assert audit["postgres"]["archiver_broken"] is True
    assert len(audit["bareos_chains"]["broken_chains"]) == 1
    assert any("ZERO writable" in i for i in audit["issues"])


VECTOR_PROM_TEXT = """
# TYPE vector_component_received_events_total counter
vector_component_received_events_total{component_id="journald_in",component_type="source",component_kind="journald"} 100000
vector_buffer_discarded_events_total{component_id="journald_in",component_type="source",component_kind="journald"} 450
vector_component_received_events_total{component_id="vlogs_out",component_type="sink",component_kind="http"} 95000
vector_component_errors_total{component_id="vlogs_out",component_type="sink",component_kind="http"} 120
vector_buffer_byte_size{component_id="vlogs_out",component_type="sink",component_kind="http"} 98000000
vector_buffer_max_byte_size{component_id="vlogs_out",component_type="sink",component_kind="http"} 100000000
"""


def test_vector_pipeline_cardinality_and_log_storm() -> None:
    comps = ObservabilityPipelineAnalyzer.parse_vector_internal_metrics(VECTOR_PROM_TEXT)
    assert len(comps) == 2
    diag = ObservabilityPipelineAnalyzer.diagnose_vector_pipeline(
        comps, topology_edges={"journald_in": ["vlogs_out"]}
    )
    assert diag["root_cause"] == "downstream_sink_backpressure"
    assert diag["total_events_discarded"] == 450.0
    assert len(diag["upstream_impacts"]) == 1

    card = ObservabilityPipelineAnalyzer.analyze_cardinality_explosion(
        [
            MetricCardinalitySample(
                "http_request_duration_seconds_bucket",
                series_count=240_000,
                top_labels={"request_id": 180_000, "le": 12, "method": 4},
                ingestion_rate_samples_s=8500.0,
            )
        ],
        series_budget=250_000,
    )
    assert card["status"] == "critical"
    assert card["top_culprits"][0]["unbounded_labels"][0]["label"] == "request_id"

    rw = ObservabilityPipelineAnalyzer.evaluate_vmagent_queues(
        [RemoteWriteQueueStatus("http://vm:8428/api/v1/write", pending_disk_bytes=1200 * 1024**2, retry_requests_total=15)]
    )
    assert rw["overall_health"] == "critical"

    storm_lines = [f"2026-12-13 10:00:{i:02d} ERROR upstream 10.1.2.{i} req 12345678-1234-1234-1234-1234567890ab failed code 503" for i in range(30)]
    storm = ObservabilityPipelineAnalyzer.detect_log_storm_patterns(storm_lines)
    assert storm["log_storm_detected"] is True
    assert storm["unique_templates"] == 1


def test_k8s_gateway_bgp_coredns_and_tls() -> None:
    slices = [
        {
            "metadata": {"namespace": "prod", "name": "api-slice-1", "labels": {"kubernetes.io/service-name": "api-svc"}},
            "ports": [{"port": 8080}],
            "endpoints": [{"addresses": ["10.244.1.5"], "conditions": {"ready": False}}],
        },
        {
            "metadata": {"namespace": "prod", "name": "auth-slice-1", "labels": {"kubernetes.io/service-name": "auth-svc"}},
            "ports": [{"port": 8080}],
            "endpoints": [{"addresses": ["10.244.1.9"], "conditions": {"ready": True}}],
        },
    ]
    ep_idx = K8sTrafficPathAuditor.build_endpoint_index(slices)
    assert ep_idx["prod/api-svc"].is_blackholed is True
    assert ep_idx["prod/auth-svc"].is_blackholed is False

    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    certs = [
        TlsCertMetadata(
            secret_name="api-tls",
            namespace="prod",
            common_name="*.example.org",
            sans=["api.example.org"],
            not_after=now + timedelta(days=5),
        )
    ]
    assert certs[0].matches_hostname("api.example.org") is True
    assert certs[0].matches_hostname("deep.sub.example.org") is False

    ingresses = [
        {
            "metadata": {"namespace": "prod", "name": "main-ing"},
            "spec": {
                "tls": [{"secretName": "api-tls", "hosts": ["api.example.org"]}],
                "rules": [
                    {
                        "host": "api.example.org",
                        "http": {"paths": [{"path": "/v1", "backend": {"service": {"name": "api-svc", "port": {"number": 8080}}}}]},
                    }
                ],
            },
        }
    ]
    routes = [
        {
            "metadata": {"namespace": "prod", "name": "auth-rt"},
            "spec": {
                "hostnames": ["auth.example.org"],
                "rules": [{"matches": [{"path": {"value": "/"}}], "backendRefs": [{"name": "auth-svc", "port": 8080}]}],
            },
        }
    ]
    audit = K8sTrafficPathAuditor.audit_ingresses_and_routes(ingresses, routes, ep_idx, certs=certs, now=now)
    assert audit["status"] == "critical"
    assert len(audit["broken_routes"]) == 2  # expiring TLS + blackholed api-svc

    bgp_cli = """Node      Local ASN   Peer Address   Peer ASN   State         Uptime   Advertised   Received
k8s-w-01  64512       192.168.77.1   64500      Established   4d       3            12
k8s-w-02  64512       192.168.77.1   64500      Active        10s      0            0
"""
    peers = K8sTrafficPathAuditor.parse_cilium_bgp_peers_cli(bgp_cli)
    assert len(peers) == 2
    bgp_report = K8sTrafficPathAuditor.audit_cilium_bgp(peers)
    assert bgp_report["status"] == "critical"
    assert bgp_report["established_sessions"] == 1

    dns_diag = CoreDnsMetricsSnapshot(
        servfail_total=120, noerror_total=1000, cache_hits_total=200, cache_misses_total=800, p99_latency_ms=220.0
    ).diagnose()
    assert dns_diag["status"] == "critical"
    assert len(dns_diag["findings"]) == 3


@pytest.mark.parametrize(
    "failures,total,expected_sev",
    [
        (0, 10000, "healthy"),
        (150, 10000, "degraded"),
        (600, 10000, "critical"),
    ],
)
def test_coredns_severity_matrix(failures: int, total: int, expected_sev: str) -> None:
    snap = CoreDnsMetricsSnapshot(servfail_total=float(failures), noerror_total=float(total), cache_hits_total=900, cache_misses_total=100)
    assert snap.diagnose()["status"] == expected_sev
