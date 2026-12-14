"""Comprehensive test suite for SentinelOps v3.0: Multi-Org Infra Map, Integrations Hub, and SRE Chat."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings
from sentinelops.core.infra_store import InfraAndChatStore
from sentinelops.db import Database


def _build_client(tmp_path) -> TestClient:
    cfg = Settings(
        llm_provider="replay",
        db_path=str(tmp_path / "v3_workspace.db"),
        zabbix_url="http://zabbix.lab.local/api_jsonrpc.php",
        zabbix_token="zbx-super-secret-token-998877",
        netbox_url="http://netbox.lab.local",
        netbox_token="nbx-secret-api-key-112233",
        telegram_bot_token="123456:AAFakeSecretTelegramTokenForMaskingTest",
        telegram_chat_id="999000111",
    )
    app = create_app(cfg)
    return TestClient(app)


def test_infra_organizations_and_vlan_topology_crud(tmp_path) -> None:
    client = _build_client(tmp_path)

    # Starter org & topology seeded automatically
    r_orgs = client.get("/api/v3/orgs")
    assert r_orgs.status_code == 200
    orgs = r_orgs.json()["organizations"]
    assert len(orgs) >= 1
    assert any(o["id"] == "org-default" for o in orgs)

    # Default assets include clusters, subnets/VLANs, servers, services
    r_assets = client.get("/api/v3/infra/assets", params={"org_id": "org-default"})
    assert r_assets.status_code == 200
    body = r_assets.json()
    assert body["count"] >= 10
    kinds = {a["kind"] for a in body["assets"]}
    assert {"subnet", "cluster", "server", "service"}.issubset(kinds)
    assert "VLAN 777" in body["agent_context_preview"]
    assert "k8s-prod-v1.37" in body["agent_context_preview"]

    # Create a second organization (multi-tenant support for any organization)
    r_new_org = client.post(
        "/api/v3/orgs",
        json={"name": "External Enterprise Corp", "description": "Multi-region Proxmox + Zabbix + Cisco"},
    )
    assert r_new_org.status_code == 200
    new_org_id = r_new_org.json()["organization"]["id"]

    # Add custom VLAN & server to the new organization
    r_add_vlan = client.post(
        "/api/v3/infra/assets",
        json={
            "org_id": new_org_id,
            "kind": "subnet",
            "name": "VLAN 410 — Banking Core",
            "address": "10.41.0.1",
            "cidr": "10.41.0.0/24",
            "vlan_id": "410",
            "parent_cluster": "corp-dc-01",
            "os_platform": "Cisco Nexus",
            "role": "Isolated PCI Segment",
        },
    )
    assert r_add_vlan.status_code == 200
    asset_id = r_add_vlan.json()["asset"]["id"]
    assert r_add_vlan.json()["asset"]["vlan_id"] == "410"

    r_list_new = client.get("/api/v3/infra/assets", params={"org_id": new_org_id})
    assert r_list_new.status_code == 200
    assert r_list_new.json()["count"] == 1
    assert "VLAN 410" in r_list_new.json()["agent_context_preview"]

    # Delete asset
    r_del = client.delete(f"/api/v3/infra/assets/{asset_id}")
    assert r_del.status_code == 200
    assert r_del.json()["deleted"] is True


def test_infra_auto_discovery_from_metrics_and_k8s(tmp_path) -> None:
    client = _build_client(tmp_path)
    r_org = client.post("/api/v3/orgs", json={"name": "AutoDisc Tenant", "description": "Discovery test"})
    org_id = r_org.json()["organization"]["id"]

    r_disc = client.post("/api/v3/infra/discover", params={"org_id": org_id})
    assert r_disc.status_code == 200
    data = r_disc.json()
    assert data["discovered"] >= 1
    assert len(data["assets"]) >= 1


def test_integrations_mask_secrets_and_hot_reload_settings(tmp_path) -> None:
    client = _build_client(tmp_path)

    # Secrets must be masked on GET and never exposed raw
    r_list = client.get("/api/v3/integrations")
    assert r_list.status_code == 200
    raw_text = r_list.text
    assert "zbx-super-secret-token-998877" not in raw_text
    assert "nbx-secret-api-key-112233" not in raw_text
    assert "AAFakeSecretTelegramTokenForMaskingTest" not in raw_text

    items = {i["key"]: i for i in r_list.json()["integrations"]}
    assert {"llm", "victoriametrics", "victorialogs", "alertmanager", "zabbix", "netbox", "kubernetes", "ssh_ro", "telegram"}.issubset(items.keys())
    assert items["zabbix"]["secret_configured"] is True
    assert items["zabbix"]["secret_preview"].startswith("••••••••")
    assert items["zabbix"]["secret_preview"].endswith("8877")

    # Update Zabbix integration via UI API -> updates DB & runtime settings
    r_upd = client.put(
        "/api/v3/integrations/zabbix",
        json={
            "endpoint_url": "https://zabbix-updated.example.local/api_jsonrpc.php",
            "username": "sentinel_ro",
            "secret_value": "new-zbx-key-4321",
            "enabled": True,
        },
    )
    assert r_upd.status_code == 200
    upd_item = r_upd.json()["integration"]
    assert upd_item["endpoint_url"] == "https://zabbix-updated.example.local/api_jsonrpc.php"
    assert "new-zbx-key-4321" not in r_upd.text
    assert upd_item["secret_preview"].endswith("4321")

    # Test integration probes execute cleanly
    for probe_key in ("llm", "zabbix", "netbox", "kubernetes", "ssh_ro"):
        r_probe = client.post(f"/api/v3/integrations/{probe_key}/test")
        assert r_probe.status_code == 200
        probe_body = r_probe.json()
        assert probe_body["key"] == probe_key
        assert "duration_ms" in probe_body
        assert "detail" in probe_body


def test_chatgpt_style_multiturn_chat_and_finalize(tmp_path) -> None:
    client = _build_client(tmp_path)

    # Create thread
    r_th = client.post(
        "/api/v3/chat/threads",
        json={
            "title": "Диагностика k8s-w-02",
            "org_id": "org-default",
            "target_host": "k8s-w-02",
            "selected_agents": ["ObsAgent", "K8sAgent"],
        },
    )
    assert r_th.status_code == 200
    tid = r_th.json()["thread"]["id"]

    # Synchronous send runs orchestrator and persists both user & assistant messages with org context
    r_send_sync = client.post(
        f"/api/v3/chat/threads/{tid}/send",
        json={
            "message": "Почему рост 502 на telemetry-api и деградация Ceph OSD?",
            "target_host": "k8s-w-02",
            "org_id": "org-default",
            "selected_agents": ["ObsAgent", "K8sAgent"],
            "stream_async": False,
        },
    )
    assert r_send_sync.status_code == 200
    sync_data = r_send_sync.json()
    assert sync_data["user_message"]["role"] == "user"
    assert sync_data["assistant_message"]["role"] == "assistant"
    assert sync_data["assistant_message"]["tokens_used"] > 0
    ag_tok = sync_data["assistant_message"]["agent_tokens"]
    assert "InvestigatorAgent" in ag_tok
    assert "RootMetaOrchestrator" in ag_tok
    assert ag_tok["TriagePlanner"]["llm_tokens"] == 0
    assert sync_data["thread"]["context_limit"] == 131072
    assert sync_data["thread"]["context_remaining"] == 131072 - sync_data["thread"]["tokens_used"]
    assert sync_data["incident"]["status"] in ("resolved", "completed", "awaiting_approval")
    # Verify org infrastructure context was automatically attached to incident description
    assert "Organization: RM Cloud Lab" in sync_data["incident"]["description"]
    assert "VLAN 777" in sync_data["incident"]["description"]

    # Streaming send returns stream_url and finalize saves assistant reply idempotently
    r_send_stream = client.post(
        f"/api/v3/chat/threads/{tid}/send",
        json={
            "message": "Проверь повторно Cilium и поды Ceph",
            "target_host": "k8s-w-02",
            "org_id": "org-default",
            "selected_agents": ["K8sAgent"],
            "stream_async": True,
        },
    )
    assert r_send_stream.status_code == 200
    stream_inc_id = r_send_stream.json()["incident"]["id"]
    assert r_send_stream.json()["stream_url"] == f"/api/incidents/{stream_inc_id}/stream"

    # Trigger orchestrator completion via SSE stream endpoint then finalize
    r_run = client.get(f"/api/incidents/{stream_inc_id}/stream")
    assert r_run.status_code == 200
    r_fin = client.post(f"/api/v3/chat/threads/{tid}/finalize", json={"incident_id": stream_inc_id})
    assert r_fin.status_code == 200
    assert r_fin.json()["message"]["incident_id"] == stream_inc_id

    # Idempotent second finalize call returns already_saved=True
    r_fin2 = client.post(f"/api/v3/chat/threads/{tid}/finalize", json={"incident_id": stream_inc_id})
    assert r_fin2.status_code == 200
    assert r_fin2.json()["already_saved"] is True

    # Delete thread
    r_del = client.delete(f"/api/v3/chat/threads/{tid}")
    assert r_del.status_code == 200
    assert client.get(f"/api/v3/chat/threads/{tid}").status_code == 404


def test_interactive_selected_agents_filter_in_orchestrator(tmp_path) -> None:
    client = _build_client(tmp_path)

    # Restrict execution strictly to ObservabilitySpecialist + K8sNetSpecialist
    r_inc = client.post(
        "/api/incidents",
        json={
            "title": "Filtered agent execution test",
            "description": "High CPU on core-01 with pod restarts",
            "target_host": "core-01",
            "severity": "high",
            "org_id": "org-default",
            "selected_agents": ["ObservabilitySpecialist", "K8sNetSpecialist"],
        },
    )
    assert r_inc.status_code == 200
    inc_id = r_inc.json()["incident"]["id"]

    r_run = client.get(f"/api/incidents/{inc_id}/stream")
    assert r_run.status_code == 200
    r_inc_done = client.get(f"/api/incidents/{inc_id}")
    assert r_inc_done.status_code == 200
    inc = r_inc_done.json()["incident"]
    ran_agents = {s["agent_name"] for s in inc["steps"]}
    assert "ObservabilitySpecialist" in ran_agents
    assert "K8sNetSpecialist" in ran_agents
    assert "LinuxKernelSpecialist" not in ran_agents


def test_infra_context_token_budget_stays_compact(tmp_path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "budget.db"))
    db = Database(cfg.db_path)
    store = InfraAndChatStore(db, cfg)
    summary = store.build_agent_context_summary(target_host="k8s-w-02", org_id="org-default")
    # Must stay compact (< 1500 chars ~ < 350 tokens) so prompt stays slim
    assert 80 < len(summary) < 1500
    assert "k8s-w-02" in summary
