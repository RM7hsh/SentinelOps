"""End-to-end tests for the 4-agent SentinelOps pipeline, HITL approval, and MCP JSON-RPC."""

from pathlib import Path

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry


def _make_orchestrator(tmp_path: Path):
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "test.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    registry = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, registry)
    return orch, db, chaos, registry


def test_full_4_agent_oom_investigation_and_hitl_recovery(tmp_path: Path) -> None:
    orch, db, chaos, _ = _make_orchestrator(tmp_path)
    sc = chaos.inject("oom_leak")
    inc = db.create_incident(
        title=sc.title,
        description=sc.alert_summary,
        target_host=sc.target_host,
        severity=sc.severity,
        source="chaos-lab",
    )

    result = orch.run_investigation(inc["id"])
    assert result["status"] == "awaiting_approval"
    assert result["confidence"] >= 0.85
    assert result["tokens_saved"] > 50000
    assert len(result["approvals"]) == 1
    assert result["approvals"][0]["command"] == "systemctl restart telemetry-ingestor.service"
    step_agents = {s["agent_name"] for s in result["steps"]}
    assert "RootMetaOrchestrator" in step_agents
    assert "CausalCorrelatorAgent" in step_agents
    assert "ObservabilitySpecialist" in step_agents

    # Approve via HITL and confirm VerifierAgent clears fault and resolves incident
    appr_id = result["approvals"][0]["id"]
    outcome = orch.process_approval(appr_id, approved=True, decided_by="pytest-operator")
    assert outcome["approval"]["status"] == "approved"
    assert outcome["verification"]["verified"] is True
    assert outcome["incident"]["status"] == "resolved"
    assert sc.target_host not in chaos.active_faults


def test_mcp_jsonrpc_protocol_and_security_block(tmp_path: Path) -> None:
    _, _, _, registry = _make_orchestrator(tmp_path)
    init_resp = registry.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["name"] == "sentinelops-mcp"

    list_resp = registry.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(list_resp["result"]["tools"]) >= 6

    blocked_call = registry.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "run_ssh_readonly", "arguments": {"host": "obs-01", "command": "rm -rf /tmp/x"}},
        }
    )
    assert blocked_call["result"]["isError"] is True
    assert "SECURITY POLICY BLOCK" in blocked_call["result"]["content"][0]["text"]
