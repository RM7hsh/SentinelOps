"""Tests for PlaybookExecutor, PostmortemBuilder, SystemLogClassifier, and ProxmoxReadOnlyConnector."""

from pathlib import Path
from unittest.mock import patch

from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.connectors.proxmox_ro import ProxmoxReadOnlyConnector
from sentinelops.connectors.systemd_journal import SystemLogClassifier
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry
from sentinelops.playbooks.engine import PlaybookExecutor
from sentinelops.reporting.postmortem import PostmortemBuilder


def test_playbook_matching_and_execution(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "pb.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    chaos.inject("oom_leak")
    reg = build_mcp_registry(cfg, db, chaos)

    pb = PlaybookExecutor.match_playbook("Host OOM Killer triggered for telemetry-ingestor")
    assert pb.playbook_id == "PB-OOM-TRIAGE"
    res = PlaybookExecutor.run_playbook(pb, reg, host="telemetry-worker-01", incident_id="inc-pb-1")
    assert res["steps_run"] == 4
    assert all(step["ok"] for step in res["results"])


def test_postmortem_and_log_classifier() -> None:
    cls_res = SystemLogClassifier.classify_lines(
        [
            "2026-12-14T00:50:11Z kernel: Out of memory: Killed process 18421 (python3)",
            "2026-12-14T00:50:12Z mysqld[100]: ERROR 1205 Lock wait timeout exceeded",
            "2026-12-14T00:50:13Z nginx[50]: 503 Service Temporarily Unavailable",
        ]
    )
    assert cls_res["total_lines"] == 3
    assert len(cls_res["highlights"]) == 3

    md = PostmortemBuilder.render_markdown(
        {
            "id": "inc-99",
            "title": "OOM on worker-01",
            "status": "resolved",
            "domain": "linux_host",
            "confidence": 0.94,
            "mttr_seconds": 12.4,
            "tokens_saved": 58000,
            "secrets_redacted": 2,
            "steps": [{"created_at": "2026-12-14T00:50:00Z", "agent_name": "TriagePlanner", "title": "Scoped"}],
            "approvals": [{"command": "systemctl restart app", "status": "approved", "decided_by": "telegram:@rm"}],
            "rca_markdown": "## RCA\nFixed.",
        }
    )
    assert "Анализ 5-Whys" in md
    assert "Blameless Postmortem" in md


def test_proxmox_ro_connector_summary() -> None:
    pve = ProxmoxReadOnlyConnector("https://192.168.77.5:8006", "user@pam!tok=secret")
    with patch.object(
        pve,
        "_get",
        side_effect=[
            {"cpu": 0.145, "memory": {"total": 64 * 1024**3, "used": 28 * 1024**3}},
            [{"vmid": 9108, "name": "sentinel-01", "status": "running", "cpu": 0.04}],
        ],
    ):
        rep = pve.get_node_summary("server5")
    assert rep["ok"] is True
    assert rep["running_vms_count"] == 1
    assert rep["running_vms"][0]["name"] == "sentinel-01"
