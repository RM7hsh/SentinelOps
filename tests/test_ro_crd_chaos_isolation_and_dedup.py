"""Tests for SentinelOps Read-Only enforcement, Chaos isolation, K8s CRDs, Ceph toolbox exec, SSH resolution, and deduplication."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.analytics.benchmarks import run_full_benchmark
from sentinelops.api.app import create_app
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.core.infra_store import InfraAndChatStore
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry, resolve_lab_ssh_host
from sentinelops.security.policy import SecurityPolicyEngine


def test_chaos_never_hijacks_live_k8s_w02_when_inactive(tmp_path: Path) -> None:
    cfg = Settings(
        llm_provider="replay",
        db_path=str(tmp_path / "live_check.db"),
        ssh_allowed_hosts=["192.168.77.239", "192.168.77.246"],
        ssh_key_path="",  # Intentionally unset so real SSH path reports missing key rather than chaos-lab-ssh!
    )
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)

    # Without Chaos injection, run_ssh_readonly on k8s-w-02 MUST NOT return chaos-lab-ssh
    res_ssh = reg.call_tool("run_ssh_readonly", {"host": "k8s-w-02", "command": "free -m"}, actor="Test")
    assert res_ssh["data"].get("source") != "chaos-lab-ssh"
    assert res_ssh["ok"] is False
    assert "SENTINEL_SSH_KEY_PATH" in str(res_ssh["data"].get("error", ""))

    # Without Chaos injection, inspect_kubernetes with target_host=k8s-w-02 MUST NOT return chaos-lab-k8s
    res_k8s = reg.call_tool("inspect_kubernetes", {"args": ["get", "pods", "-A"], "target_host": "k8s-w-02"}, actor="Test")
    assert res_k8s["data"].get("source") != "chaos-lab-k8s"

    # Without Chaos injection, query_metrics / query_logs on telemetry-worker-01 / k8s-w-02 MUST NOT return chaos-lab
    res_m = reg.call_tool("query_metrics", {"query": "up", "target_host": "telemetry-worker-01"}, actor="Test")
    assert res_m["data"].get("source") != "chaos-lab-metrics"
    res_l = reg.call_tool("query_logs", {"query": "error", "target_host": "k8s-w-02"}, actor="Test")
    assert res_l["data"].get("source") != "chaos-lab-logs"


def test_ssh_hostname_resolver_and_extended_readonly_policies() -> None:
    ip, canon, ok = resolve_lab_ssh_host("obs-01.lab.rm.se", ["192.168.77.239", "192.168.77.246"])
    assert ip == "192.168.77.239"
    assert canon == "obs-01"
    assert ok is True

    ip2, canon2, ok2 = resolve_lab_ssh_host("k8s-w-02", ["192.168.77.239", "192.168.77.246"])
    assert ip2 == "192.168.77.246"
    assert canon2 == "k8s-w-02"
    assert ok2 is True

    _, _, denied = resolve_lab_ssh_host("db-unknown-09", ["192.168.77.239"])
    assert denied is False

    # Deep diagnostic RO commands must be permitted
    for cmd in [
        "ps -eo pid,ppid,user,%mem,%cpu,rss,comm --sort=-rss | head -n 15",
        'sudo -n dmesg -T | grep -i -E "oom|killed|out of memory" | tail -n 15',
        'sudo -n docker stats --no-stream --format "table {{.Name}}\\t{{.MemUsage}}\\t{{.MemPerc}}\\t{{.CPUPerc}}"',
        "sudo -n du -xh --max-depth=2 /var /opt 2>/dev/null | sort -rh | head -n 15",
    ]:
        dec = SecurityPolicyEngine.validate_ssh_command(cmd)
        assert dec.allowed, f"Valid RO command blocked: {cmd} -> {dec.reason}"

    # Malicious stderr/stdout redirect MUST remain blocked!
    assert not SecurityPolicyEngine.validate_ssh_command("du -xh /var 2>/tmp/evil").allowed
    assert not SecurityPolicyEngine.validate_ssh_command("du -xh /var > /tmp/evil").allowed


def test_kubectl_crd_policy_and_rook_ceph_exec_whitelist(tmp_path: Path) -> None:
    # Whitelisted Ceph read-only exec commands (both flag orders)
    assert SecurityPolicyEngine.validate_kubectl_args(
        ["-n", "rook-ceph", "exec", "deploy/rook-ceph-tools", "--", "ceph", "status"]
    ).allowed
    assert SecurityPolicyEngine.validate_kubectl_args(
        ["exec", "-n", "rook-ceph", "deploy/rook-ceph-tools", "--", "ceph", "health", "detail"]
    ).allowed
    assert SecurityPolicyEngine.validate_kubectl_args(
        ["-n", "rook-ceph", "exec", "deploy/rook-ceph-tools", "--", "ceph", "osd", "tree"]
    ).allowed

    # Unsafe exec targets or non-RO ceph subcommands MUST stay blocked
    assert not SecurityPolicyEngine.validate_kubectl_args(
        ["-n", "rook-ceph", "exec", "deploy/rook-ceph-tools", "--", "sh"]
    ).allowed
    assert not SecurityPolicyEngine.validate_kubectl_args(
        ["-n", "rook-ceph", "exec", "deploy/rook-ceph-tools", "--", "ceph", "osd", "purge", "0"]
    ).allowed
    assert not SecurityPolicyEngine.validate_kubectl_args(
        ["-n", "default", "exec", "deploy/api", "--", "ceph", "status"]
    ).allowed

    # Unknown resource must return explicit error (never silently fall back to pods!)
    tok_f = tmp_path / "k8s.tok"
    tok_f.write_text("fake-token", encoding="utf-8")
    cfg = Settings(
        llm_provider="replay",
        db_path=str(tmp_path / "k8s_crd.db"),
        k8s_api_url="https://127.0.0.1:6443",
        k8s_token_file=str(tok_f),
    )
    reg = build_mcp_registry(cfg, Database(cfg.db_path), ChaosLabState())
    res_bad = reg.call_tool("inspect_kubernetes", {"args": ["get", "nonexistentcustomresources"]}, actor="Test")
    assert res_bad["data"]["ok"] is False
    assert "Unsupported resource" in res_bad["data"]["error"]
    assert "cephclusters" in res_bad["data"]["supported_resources"]

    # Supported CRD maps cleanly to Rook/Gateway/Kyverno endpoints
    mock_resp = httpx.Response(
        200,
        json={
            "items": [
                {
                    "metadata": {"name": "rook-ceph", "namespace": "rook-ceph"},
                    "status": {"phase": "Ready", "ceph": {"health": "HEALTH_WARN", "details": {"BLUESTORE_SLOW_OP_ALERT": {"severity": "HEALTH_WARN"}}}},
                }
            ]
        },
    )
    with patch("httpx.Client.get", return_value=mock_resp) as mget:
        res_cc = reg.call_tool("inspect_kubernetes", {"args": ["get", "cephclusters", "-n", "rook-ceph"]}, actor="Test")
        assert res_cc["data"]["ok"] is True
        assert res_cc["data"]["resource"] == "cephclusters"
        assert res_cc["data"]["items"][0]["health"] == "HEALTH_WARN"
        assert "/apis/ceph.rook.io/v1/namespaces/rook-ceph/cephclusters" in str(mget.call_args[0][0])


def test_strict_readonly_agent_no_unwanted_hitl_or_guardrail_block(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "ro_mode.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, reg)

    # Normal diagnostic chat without remediation keywords must NOT queue HITL or log BLOCK
    inc = db.create_incident(
        title="Проверь состояние Ceph и потребление памяти на кластере",
        description="Найди причины CephHealthNotOK и топ процессов по RSS",
        target_host="",
        severity="medium",
        source="ai-chat",
    )
    out = orch.run_investigation(inc["id"])
    assert out["status"] == "resolved"
    assert len(out["approvals"]) == 0
    assert not any(s.get("step_type") == "security_block" for s in out["steps"])
    # Must NEVER invent fake Chaos 5.9 GiB / telemetry-ingestor story when non-Chaos live probe sees "oom" keyword!
    assert "5.9 GiB" not in (out.get("rca_markdown") or "")
    assert "telemetry-ingestor" not in (out.get("rca_markdown") or "")


def test_infra_dedup_and_no_empty_chat_threads(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "dedup.db"))
    app = create_app(cfg)
    client = TestClient(app)

    # Upserting same IP twice must deduplicate rather than duplicate rows
    r1 = client.post("/api/v3/infra/assets", json={"org_id": "org-default", "kind": "server", "name": "obs-01-dup", "address": "192.168.77.239"})
    assert r1.status_code == 200
    assert r1.json()["asset"]["id"] == "ast-srv-obs01"

    # Empty thread should be excluded from default sidebar thread listing
    r_empty = client.post("/api/v3/chat/threads", json={"title": "Empty draft", "org_id": "org-default"})
    empty_id = r_empty.json()["thread"]["id"]
    listed_ids = [t["id"] for t in client.get("/api/v3/chat/threads").json()["threads"]]
    assert empty_id not in listed_ids

    # Deterministic benchmark reports honest measured baseline_tokens
    bench = run_full_benchmark(str(tmp_path / "bench.db"), mode="replay")
    assert bench["mode"] == "replay"
    assert bench["baseline_tokens"] > 15000
    assert bench["all_verified"] is True
