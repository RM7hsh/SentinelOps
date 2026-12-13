"""FastAPI integration tests for SentinelOps Web Console API."""

from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings


def test_api_lifecycle_chaos_hitl_and_webhook(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "api.db"))
    app = create_app(cfg)
    client = TestClient(app)

    assert client.get("/").status_code == 200
    assert client.get("/api/health").json()["status"] == "ok"

    # Inject Chaos K8s 503 scenario
    chaos_res = client.post("/api/chaos/inject", json={"scenario": "k8s_crashloop_db"})
    assert chaos_res.status_code == 200
    inc_id = chaos_res.json()["incident"]["id"]

    # Run SSE stream investigation
    with client.stream("GET", f"/api/incidents/{inc_id}/stream") as stream_resp:
        assert stream_resp.status_code == 200
        body = "".join(stream_resp.iter_text())
        assert "approval_required" in body
        assert "completed" in body

    inc = client.get(f"/api/incidents/{inc_id}").json()["incident"]
    assert inc["status"] == "awaiting_approval"
    appr_id = inc["approvals"][0]["id"]

    # Reject first, or approve and verify
    dec = client.post(f"/api/approvals/{appr_id}/decide", json={"approved": True, "decided_by": "test-user"})
    assert dec.status_code == 200
    assert dec.json()["incident"]["status"] == "resolved"

    # Alertmanager webhook ingestion
    wh = client.post(
        "/api/webhooks/alertmanager",
        json={
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DiskSpaceCritical", "instance": "obs-01", "severity": "high"},
                    "annotations": {"summary": "/var/log at 97%"},
                }
            ]
        },
    )
    assert wh.status_code == 200
    assert wh.json()["ingested"] == 1

    audit = client.get("/api/audit").json()["audit"]
    assert len(audit) > 0
