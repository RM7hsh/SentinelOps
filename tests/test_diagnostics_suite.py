"""Unit tests for Ceph, PostgreSQL/MySQL, HAProxy/TLS, Russian OS, and Disaster Recovery analyzers."""

from sentinelops.diagnostics.ceph_analyzer import CephDiagnosticAnalyzer
from sentinelops.diagnostics.dr_backup_analyzer import DisasterRecoveryAnalyzer
from sentinelops.diagnostics.haproxy_tls_analyzer import ProxyTrafficAnalyzer
from sentinelops.diagnostics.postgres_mysql_analyzer import DatabaseDiagnosticAnalyzer
from sentinelops.diagnostics.russian_os_auditor import RussianOSDiagnostics


def test_ceph_diagnostic_analyzer_detects_degraded_pgs_and_nearfull_osd() -> None:
    status = {
        "health": {
            "status": "HEALTH_WARN",
            "checks": {
                "PG_DEGRADED": {"severity": "HEALTH_WARN", "summary": {"message": "Degraded data redundancy"}},
                "MON_CLOCK_SKEW": {"severity": "HEALTH_WARN", "summary": {"message": "clock skew detected"}},
            },
        },
        "osdmap": {"osdmap": {"num_osds": 3, "num_up_osds": 2, "num_in_osds": 3}},
        "pgmap": {"num_pgs": 64, "pgs_by_state": [{"state_name": "active+clean", "count": 60}]},
    }
    osd_df = {"nodes": [{"name": "osd.0", "utilization": 84.5}, {"name": "osd.1", "utilization": 52.0}]}
    rep = CephDiagnosticAnalyzer.analyze_status(status, osd_df)
    assert rep.health_status == "HEALTH_WARN"
    assert rep.degraded_pgs == 4
    assert rep.full_ratio_max_pct == 84.5
    assert len(rep.recommendations) >= 3


def test_database_diagnostic_analyzer_postgresql_and_mysql() -> None:
    pg_rows = [{"wait_event_type": "Lock", "duration_sec": 75.0} for _ in range(5)]
    pg_rep = DatabaseDiagnosticAnalyzer.analyze_postgresql(pg_rows, max_connections=10, replication_lag_sec=15.0)
    assert pg_rep.waiting_locks == 5
    assert pg_rep.longest_query_sec == 75.0
    assert len(pg_rep.issues) >= 3

    my_rows = [{"state": "Waiting for table metadata lock", "time": 45} for _ in range(9)]
    my_rep = DatabaseDiagnosticAnalyzer.analyze_mysql(
        my_rows,
        innodb_status_text="LATEST DETECTED DEADLOCK\nLOCK WAIT 2 lock struct",
        max_connections=10,
    )
    assert my_rep.connection_usage_pct == 90.0
    assert my_rep.waiting_locks >= 1
    assert any("deadlock" in i.lower() for i in my_rep.issues)


def test_haproxy_csv_and_http2_coalescing_detector() -> None:
    row_ok = ["core_https_fe", "FRONTEND", "0", "0", "0", "0", "0", "100", "0", "0", "0", "0", "0", "0", "0", "0", "0", "OPEN"] + ["0"] * 30
    row_dn = ["wiki_bk", "wiki-01", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "DOWN"] + ["0"] * 25 + ["12"] + ["0"] * 4
    csv_txt = "\n".join([",".join(row_ok), ",".join(row_dn)])
    res = ProxyTrafficAnalyzer.analyze_haproxy_csv(csv_txt)
    assert res["rows_parsed"] == 2
    assert res["down_count"] == 1
    assert res["healthy"] is False

    h2 = ProxyTrafficAnalyzer.detect_http2_coalescing_503(
        ["HTTP/2 503 Misdirected Request on wildcard SAN", "GET /api HTTP/2 503"]
    )
    assert h2["http2_coalescing_suspected"] is True


def test_russian_os_diagnostics_and_dr_backup_audit() -> None:
    astra = RussianOSDiagnostics.detect_profile('NAME="Astra Linux"\nPRETTY_NAME="Astra Linux (Orel)"')
    assert astra.distro_family == "astra"
    assert "Parsec" in astra.security_subsystem

    redos = RussianOSDiagnostics.detect_profile('NAME="RED OS"\nVERSION="8.0"')
    assert redos.distro_family == "redos"

    avc = RussianOSDiagnostics.parse_selinux_avc_denials(["type=AVC msg=audit(1): avc: denied { read } for comm=nginx"])
    assert avc["avc_denials_count"] == 1

    dr = DisasterRecoveryAnalyzer.audit_jobs("Bareos", [{"status": "completed", "age_hours": 30.0}, {"status": "failed", "age_hours": 4.0}], max_rpo_hours=24.0)
    assert dr.rpo_breached is True
    assert dr.failed_jobs == 1
