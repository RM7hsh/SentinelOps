"""MCP JSON-RPC 2.0 protocol conformance and new UI endpoint tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.mcp.tools import build_mcp_registry


def test_mcp_all_registered_tools_and_error_handling(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "mcp.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)

    tools = reg.list_tools()
    names = {t["name"] for t in tools}
    assert {
        "query_metrics",
        "query_logs",
        "get_active_alerts",
        "run_ssh_readonly",
        "check_tcp_port",
        "inspect_kubernetes",
        "search_runbooks",
        "correlate_alerts",
        "detect_anomalies",
        "evaluate_slo",
    }.issubset(names)

    # Unknown MCP method returns JSON-RPC -32601
    err = reg.handle_jsonrpc({"jsonrpc": "2.0", "id": 99, "method": "unknown/method"})
    assert err["error"]["code"] == -32601

    # Anomaly tool via JSON-RPC
    anom = reg.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {"name": "detect_anomalies", "arguments": {"values": [10, 10.5, 9.8, 10.2, 10.1, 10.3, 99.0]}},
        }
    )
    assert anom["result"]["isError"] is False
    assert "99.0" in anom["result"]["content"][0]["text"]


def test_extended_api_endpoints_topology_posture_runbooks_metrics(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "ext.db"))
    app = create_app(cfg)
    client = TestClient(app)

    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert "flowchart LR" in client.get("/api/topology").json()["mermaid"]
    assert len(client.get("/api/runbooks").json()["runbooks"]) >= 10
    assert client.get("/api/security/posture").json()["score_pct"] >= 60
    assert client.post("/api/benchmarks").json()["all_verified"] is True
    assert "sentinelops_incidents_total" in client.get("/metrics").text
