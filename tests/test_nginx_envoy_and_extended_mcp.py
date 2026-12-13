"""Tests for NginxEnvoyLogAnalyzer and Extended MCP Toolpack (all 8 analytical MCP tools)."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.diagnostics.nginx_envoy_access_analyzer import NginxEnvoyLogAnalyzer
from sentinelops.mcp.tools import build_mcp_registry


def test_nginx_envoy_json_and_combined_log_forensics() -> None:
    lines = [
        json.dumps(
            {
                "remote_addr": "203.0.113.45",
                "method": "POST",
                "path": "/api/checkout?cart=99",
                "status": 504,
                "request_time": 2.45,
                "upstream_response_time": 2.44,
                "upstream_addr": "10.244.1.12:8080",
                "bytes_sent": 512,
            }
        ),
        json.dumps(
            {
                "remote_addr": "203.0.113.88",
                "method": "GET",
                "path": "/healthz",
                "status": 200,
                "request_time": 0.015,
                "upstream_response_time": 0.010,
                "upstream_addr": "10.244.1.15:8080",
                "bytes_sent": 128,
            }
        ),
        '198.51.100.22 - - [13/Dec/2026:12:00:01 +0300] "GET /api/orders HTTP/2.0" 499 0 rt=3.100 urt=3.095 upstream=10.244.1.12:8080',
    ]
    errors = [
        "2026/12/13 12:00:01 [error] 12#12: *99 upstream timed out (110: Connection timed out) while reading response header from upstream",
        "2026/12/13 12:00:02 [error] 12#12: *100 no live upstreams while connecting to upstream",
    ]
    recs = NginxEnvoyLogAnalyzer.parse_access_lines(lines)
    assert len(recs) == 3
    assert recs[0].client_subnet == "203.0.113.0/24"  # Anonymized!
    assert recs[0].path == "/api/checkout"  # Query params stripped!
    assert recs[2].upstream_wait_ratio > 0.99

    rep = NginxEnvoyLogAnalyzer.synthesize_l7_forensics(recs, error_lines=errors)
    assert rep["status"] == "critical"
    assert rep["error_rate_5xx_pct"] == pytest.approx(33.33, abs=0.1)
    assert rep["error_classification"]["dominant_failure_mode"] in (
        "upstream_timeout_504",
        "no_live_upstreams_502_503",
    )
    assert rep["slowest_upstreams"][0]["upstream"] == "10.244.1.12:8080"


import pytest


def test_extended_mcp_registry_tools_execute_safely(tmp_path: Path) -> None:
    cfg = Settings(db_path=str(tmp_path / "mcp_ext.db"), llm_provider="deterministic")
    db = Database(cfg.db_path)
    reg = build_mcp_registry(cfg, db, ChaosLabState())

    for name in [
        "analyze_systemd_psi",
        "analyze_bareos_pg_dr",
        "analyze_vector_pipeline",
        "analyze_etcd_quorum",
        "analyze_l7_proxy_logs",
        "forecast_capacity_exhaustion",
        "rank_multi_layer_faults",
        "evaluate_fstec_posture",
    ]:
        assert name in reg.tools

    res_l7 = reg.call_tool(
        "analyze_l7_proxy_logs",
        {
            "access_lines": ['{"status":502,"request_time":0.5,"method":"GET","path":"/api"}'],
            "error_lines": ["Connection refused while connecting to upstream"],
        },
        actor="TestSuite",
    )
    assert res_l7["ok"] is True
    assert res_l7["data"]["status"] == "critical"

    res_etcd = reg.call_tool(
        "analyze_etcd_quorum",
        {"etcd_status_json": '[{"Endpoint":"127.0.0.1:2379","Status":{"header":{"member_id":"1","raft_term":5},"leader":"1","dbSize":1000,"dbSizeInUse":900}}]'},
        actor="TestSuite",
    )
    assert res_etcd["ok"] is True
    assert res_etcd["data"]["quorum_intact"] is True

    res_rank = reg.call_tool(
        "rank_multi_layer_faults",
        {
            "observations": [
                {"signal_id": "s1", "layer": 2, "category": "oom_kill", "severity_weight": 0.9},
                {"signal_id": "s2", "layer": 5, "category": "k8s_crashloop", "severity_weight": 0.8},
            ]
        },
        actor="TestSuite",
    )
    assert res_rank["ok"] is True
    assert res_rank["data"]["primary_root_cause"]["root_signal_id"] == "s1"


def test_api_v2_etcd_endpoint(tmp_path: Path) -> None:
    cfg = Settings(db_path=str(tmp_path / "etcd_api.db"), llm_provider="deterministic")
    client = TestClient(create_app(cfg))
    resp = client.post(
        "/api/v2/diagnostics/etcd",
        json={
            "etcd_status_json": '[{"Endpoint":"10.0.0.1:2379","Status":{"header":{"member_id":"1"},"leader":"1","dbSize":1024}}]',
            "apiserver_inflight_mutating": 10,
            "apiserver_5xx_rate": 0.0,
        },
    )
    assert resp.status_code == 200
    assert resp.json()["quorum_intact"] is True
