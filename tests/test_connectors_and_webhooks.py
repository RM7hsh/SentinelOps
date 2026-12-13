"""Tests for connectors, TF-IDF Runbook search, webhook normalizers, and Telegram HITL callback handling."""

from pathlib import Path
from unittest.mock import patch

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.connectors.extra import RunbookSearchEngine
from sentinelops.db import Database
from sentinelops.integrations.telegram_bot import TelegramHITLBot
from sentinelops.integrations.webhooks import (
    normalize_alertmanager_payload,
    normalize_grafana_payload,
    normalize_zabbix_payload,
)
from sentinelops.mcp.tools import BUILTIN_RUNBOOKS, build_mcp_registry


def test_tfidf_runbook_search_ranks_relevant_guides() -> None:
    engine = RunbookSearchEngine([{"id": k, **v} for k, v in BUILTIN_RUNBOOKS.items()])
    oom_hits = engine.search("OOM killer memory leak python3 RSS", top_k=2)
    assert oom_hits[0]["id"] == "RB-01-OOM"

    cilium_hits = engine.search("Cilium Hubble eBPF policy drop 5432", top_k=2)
    assert cilium_hits[0]["id"] == "RB-06-CILIUM-DROP"

    astra_hits = engine.search("Astra Linux Parsec MAC ALD Pro", top_k=2)
    assert astra_hits[0]["id"] == "RB-08-ASTRA-PARSEC"


def test_webhook_normalizers_handle_alertmanager_zabbix_grafana() -> None:
    am = normalize_alertmanager_payload(
        {
            "alerts": [
                {"status": "firing", "labels": {"alertname": "HighRAM", "instance": "obs-01:9100", "severity": "critical"}, "annotations": {"summary": "RAM > 95%"}},
                {"status": "resolved", "labels": {"alertname": "OldAlert"}},
            ]
        }
    )
    assert len(am) == 1
    assert am[0].target_host == "obs-01"

    zb = normalize_zabbix_payload({"trigger": "MySQL Pool Full", "host": "db-01", "severity": "5", "status": "PROBLEM"})
    assert len(zb) == 1
    assert zb[0].severity == "critical"

    gf = normalize_grafana_payload({"alerts": [{"status": "firing", "labels": {"alertname": "HTTP503", "node": "k8s-w-02"}, "annotations": {"description": "503 spike"}}]})
    assert len(gf) == 1
    assert gf[0].target_host == "k8s-w-02"


def test_telegram_hitl_callback_executes_approval_and_verifies(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "tg.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, reg)

    sc = chaos.inject("disk_log_storm")
    inc = db.create_incident(sc.title, sc.alert_summary, target_host=sc.target_host, severity=sc.severity)
    out = orch.run_investigation(inc["id"])
    appr_id = out["approvals"][0]["id"]

    bot = TelegramHITLBot(bot_token="12345:testtoken", chat_id="999", connect_ip="149.154.167.220")
    bot._decision_handler = lambda aid, ok, actor: orch.process_approval(aid, ok, decided_by=actor)

    with patch.object(bot, "_api", return_value={"ok": True}) as mock_api:
        bot._handle_callback(
            {
                "id": "cb-1",
                "data": f"approve:{appr_id}",
                "from": {"username": "rajabali"},
                "message": {"chat": {"id": 999}, "message_id": 42, "text": "Approve?"},
            }
        )
        assert mock_api.call_count >= 2

    updated = db.get_incident(inc["id"])
    assert updated["status"] == "resolved"
    assert updated["approvals"][0]["decided_by"] == "telegram:@rajabali"
