"""Tests for CausalFaultCorrelator, ProxmoxCephAnalyzer, AuditBundleExporter, and /api/v2 endpoints."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.analytics.incident_correlation_matrix import (
    CausalFaultCorrelator,
    InfraLayer,
    SignalObservation,
)
from sentinelops.api.app import create_app
from sentinelops.cli.interactive_report_exporter import AuditBundleExporter
from sentinelops.config import Settings
from sentinelops.diagnostics.proxmox_ceph_deep import CephOsdMetric, ProxmoxCephAnalyzer


def test_causal_fault_correlator_pinpoints_ceph_root_over_downstream_503() -> None:
    correlator = CausalFaultCorrelator()
    observations = [
        SignalObservation(
            "sig-edge-503",
            InfraLayer.L6_EDGE_USER_SLO,
            "haproxy-edge",
            "edge-01",
            "http_502_503",
            severity_weight=0.95,
            z_score=6.2,
            summary="Edge 503 rate 12%",
        ),
        SignalObservation(
            "sig-api-crash",
            InfraLayer.L5_K8S_WORKLOADS,
            "orders-api",
            "k8s-w-01",
            "k8s_crashloop",
            severity_weight=0.85,
            summary="Pod readiness timeout",
        ),
        SignalObservation(
            "sig-pg-wal",
            InfraLayer.L4_DATA_ENGINES,
            "postgres-primary",
            "db-01",
            "postgres_wal_stall",
            severity_weight=0.90,
            summary="WAL fsync > 2.4s",
        ),
        SignalObservation(
            "sig-disk-wait",
            InfraLayer.L2_LINUX_KERNEL_OS,
            "vda-nvme",
            "db-01",
            "disk_io_stall",
            severity_weight=0.85,
            summary="iowait 68%",
        ),
        SignalObservation(
            "sig-ceph-osd",
            InfraLayer.L1_HARDWARE_STORAGE,
            "osd.4",
            "pve-01",
            "ceph_osd_slow",
            severity_weight=0.90,
            z_score=5.4,
            summary="OSD 4 commit latency 145ms",
        ),
    ]
    res = correlator.rank_root_causes(observations)
    assert res["observation_count"] == 5
    assert res["primary_root_cause"]["root_signal_id"] == "sig-ceph-osd"
    assert res["primary_root_cause"]["explained_effect_count"] >= 3
    assert res["noise_reduction_pct"] > 50.0


def test_proxmox_ceph_and_zfs_parsers() -> None:
    ceph_json = json.dumps(
        {
            "health": {"status": "HEALTH_WARN", "checks": {"OSD_SLOW_PING_TIME": {}}},
            "osdmap": {"osdmap": {"num_osds": 6, "num_up_osds": 5, "num_in_osds": 6}},
            "pgmap": {
                "num_pgs": 128,
                "degraded_objects": 1200,
                "degraded_total": 4800000000,
                "recovering_bytes_per_sec": 40000000,
                "bytes_used": 860000000000,
                "bytes_total": 1000000000000,
            },
        }
    )
    parsed_ceph = ProxmoxCephAnalyzer.parse_ceph_status_json(ceph_json)
    assert parsed_ceph["valid"] is True
    assert parsed_ceph["osds"]["up"] == 5
    assert parsed_ceph["capacity_used_pct"] == 86.0
    assert parsed_ceph["recovery_eta_minutes"] == 2.0
    assert len(parsed_ceph["findings"]) >= 3

    qm_out = """      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       101 k8s-cp-01            running    8192              64.00 11220
       102 k8s-w-01             running    16384             80.00 11890
       103 stopped-vm           stopped    4096              32.00 0
"""
    vms = ProxmoxCephAnalyzer.parse_qm_list(qm_out)
    assert len(vms) == 3

    zpool_out = """rpool   72%   18%   ONLINE
nvme-vm 89%   42%   DEGRADED
"""
    zpools = ProxmoxCephAnalyzer.parse_zpool_list_hp(zpool_out)
    assert len(zpools) == 2
    assert zpools[1].has_io_corruption is True

    osds = [CephOsdMetric(osd_id=4, apply_latency_ms=110.0, utilization_pct=88.0)]
    audit = ProxmoxCephAnalyzer.audit_host_overcommit(host_ram_mb=16384, vms=vms, osds=osds, zfs_pools=zpools)
    assert audit["risk_level"] == "critical"
    assert audit["memory_overcommit_ratio"] == 1.5
    assert len(audit["at_risk_osds"]) == 1


def test_audit_bundle_exporter_redacts_secrets(tmp_path: Path) -> None:
    exporter = AuditBundleExporter()
    out_file = exporter.write_html_bundle(
        str(tmp_path / "audit.html"),
        incidents=[
            {
                "id": "inc-12345678",
                "title": "Token leaked ghp_abcdefghijklmnopqrstuvwxyz1234567890",
                "target_host": "obs-01",
                "severity": "critical",
                "status": "resolved",
                "confidence": 0.91,
                "root_cause": "Secret scrubbed cleanly before LLM dispatch",
                "secrets_redacted": 1,
                "tokens_saved": 12000,
            }
        ],
        fstec_summary={"compliance_score_pct": 94.5, "tier": "PLATINUM_COMPLIANT"},
        sla_summary={"overall_slo_status": "healthy"},
    )
    html_text = out_file.read_text(encoding="utf-8")
    assert "ghp_abcdefghijklmnopqrstuvwxyz1234567890" not in html_text
    assert "SentinelOps Zero-Trust SRE Audit" in html_text
    assert "PLATINUM_COMPLIANT" in html_text


def test_api_v2_proxmox_causal_and_audit_html(tmp_path: Path) -> None:
    cfg = Settings(db_path=str(tmp_path / "v2_extra.db"), llm_provider="deterministic")
    client = TestClient(create_app(cfg))

    r1 = client.post(
        "/api/v2/diagnostics/proxmox-ceph",
        json={
            "ceph_status_json": '{"health":{"status":"HEALTH_OK"},"osdmap":{"num_osds":3,"num_up_osds":3,"num_in_osds":3},"pgmap":{"num_pgs":64,"bytes_used":100,"bytes_total":1000}}',
            "qm_list_raw": "101 vm-a running 4096 40 100\n",
            "zpool_list_raw": "rpool 20% 5% ONLINE\n",
            "host_ram_mb": 32768,
        },
    )
    assert r1.status_code == 200
    assert r1.json()["host_audit"]["risk_level"] == "healthy"

    r2 = client.post(
        "/api/v2/analytics/causal-rank",
        json={
            "observations": [
                {"signal_id": "s1", "layer": 2, "component": "kernel", "host": "h1", "category": "oom_kill", "severity_weight": 0.9},
                {"signal_id": "s2", "layer": 5, "component": "pod", "host": "h1", "category": "k8s_crashloop", "severity_weight": 0.8},
            ]
        },
    )
    assert r2.status_code == 200
    assert r2.json()["primary_root_cause"]["root_signal_id"] == "s1"

    r3 = client.get("/api/v2/reports/audit-html")
    assert r3.status_code == 200
    assert r3.json()["length_bytes"] > 500
