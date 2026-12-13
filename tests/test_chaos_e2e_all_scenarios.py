"""End-to-end tests across all Chaos scenarios, CLI sentinelctl, and Security Compliance Auditor."""

import json
from pathlib import Path

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import SCENARIOS, ChaosLabState
from sentinelops.cli.main import main as cli_main
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry
from sentinelops.security.compliance import ComplianceAuditor


def test_all_chaos_scenarios_end_to_end(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "all_chaos.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, reg)

    for key in SCENARIOS:
        sc = chaos.inject(key)
        inc = db.create_incident(sc.title, sc.alert_summary, target_host=sc.target_host, severity=sc.severity, domain=sc.domain)
        out = orch.run_investigation(inc["id"])
        assert out["tokens_saved"] > 50000
        assert out["confidence"] >= 0.8
        assert len(out["approvals"]) == 1, f"Expected HITL approval for scenario {key}"

        appr_id = out["approvals"][0]["id"]
        res = orch.process_approval(appr_id, approved=True, decided_by="e2e-suite")
        assert res["verification"]["verified"] is True
        assert res["incident"]["status"] == "resolved"


def test_compliance_auditor_blocks_all_fuzz_vectors() -> None:
    report = ComplianceAuditor.run_policy_self_audit()
    assert report["passed"] is True
    assert report["blocked_vectors"] == len(ComplianceAuditor.FUZZ_INJECTION_VECTORS)


def test_sentinelctl_cli_commands(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "replay")

    assert cli_main(["health"]) == 0
    out_health = json.loads(capsys.readouterr().out)
    assert out_health["read_only_strict"] is True

    assert cli_main(["chaos", "--scenario", "oom_leak", "--auto-approve"]) == 0
    out_chaos = json.loads(capsys.readouterr().out)
    assert out_chaos["status"] == "resolved"

    assert cli_main(["slo", "--service", "api", "--err-5m", "0.02", "--err-1h", "0.02"]) == 0
    out_slo = json.loads(capsys.readouterr().out)
    assert out_slo["alert_page"] is True

    assert cli_main(["benchmark"]) == 0
    out_bench = json.loads(capsys.readouterr().out)
    assert len(out_bench["chaos_runs"]) == 3
