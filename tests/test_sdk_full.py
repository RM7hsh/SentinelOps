"""Full SDK integration tests covering SentinelOpsClient against FastAPI ASGI transport."""

from pathlib import Path

from fastapi.testclient import TestClient

from sentinelops.api.app import create_app
from sentinelops.config import Settings
from sentinelops.sdk.client import SentinelOpsClient


def test_sentinelops_sdk_end_to_end_over_asgi(tmp_path: Path, monkeypatch) -> None:
    app = create_app(Settings(llm_provider="replay", db_path=str(tmp_path / "sdk.db")))
    tc = TestClient(app)

    sdk = SentinelOpsClient("http://testserver")

    def _asgi_request(method: str, path: str, json_body=None):
        r = tc.request(method, path, json=json_body)
        r.raise_for_status()
        return r.json()

    monkeypatch.setattr(sdk, "_request", _asgi_request)

    h = sdk.health()
    assert h["status"] == "ok"

    ch = sdk.inject_chaos("mysql_lock_storm")
    inc_id = ch["incident"]["id"]
    assert inc_id.startswith("inc-")

    created = sdk.create_incident("Manual SDK query", target_host="obs-01", description="Check disk", auto_investigate=True)
    inc = created["incident"]
    assert inc["status"] in ("resolved", "awaiting_approval")
    if inc["status"] == "awaiting_approval":
        dec = sdk.decide_approval(inc["approvals"][0]["id"], approved=True, decided_by="sdk-test")
        assert dec["incident"]["status"] == "resolved"

    fetched = sdk.get_incident(created["incident"]["id"])
    assert fetched["incident"]["id"] == created["incident"]["id"]

    posture = sdk.get_security_posture()
    assert posture["score_pct"] >= 60

    corr = sdk.correlate_alerts([{"alertname": "ValkeyDown", "host": "k8s-w-01", "service": "valkey"}])
    assert len(corr["clusters"]) == 1

    slo = sdk.evaluate_slo("telemetry-api", 0.02, 0.02)
    assert slo["alert_page"] is True
