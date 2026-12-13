"""Tests for EventBus, RBACPolicySimulator, i18n, and Standalone Mock Observability/Zabbix Server."""

from sentinelops.connectors.victorialogs import VictoriaLogsConnector
from sentinelops.connectors.victoriametrics import VictoriaMetricsConnector
from sentinelops.connectors.zabbix import ZabbixConnector
from sentinelops.core.event_bus import EventBus
from sentinelops.core.i18n import translate
from sentinelops.core.rbac_simulator import RBACPolicySimulator
from sentinelops.core.standalone_mocks import start_mock_server


def test_event_bus_and_rbac_simulator() -> None:
    bus = EventBus(history_limit=10)
    received = []
    bus.subscribe("incident.*", lambda e: received.append(e.topic))
    bus.subscribe("*", lambda e: received.append(f"wild:{e.topic}"))
    bus.publish("incident.created", {"id": "inc-1"})
    assert "wild:incident.created" in received
    assert len(bus.recent_events()) == 1

    sim = RBACPolicySimulator.evaluate_matrix()
    assert sim["passed"] is True
    assert sim["passed_count"] == sim["total_count"]
    assert translate("policy_blocked", "en") == "Blocked by Zero-Trust Policy"


def test_standalone_mock_connectors_roundtrip() -> None:
    srv, base_url = start_mock_server()
    try:
        vm = VictoriaMetricsConnector(base_url)
        assert vm.health() is True
        q = vm.instant_query("up")
        assert q["ok"] is True and q["count"] == 1

        vl = VictoriaLogsConnector(base_url)
        assert vl.health() is True
        lq = vl.query("error")
        assert lq["ok"] is True and lq["count"] == 1

        zb = ZabbixConnector(base_url, api_token="mock-token")
        probs = zb.get_active_problems()
        assert probs["ok"] is True and probs["count"] == 1
        hosts = zb.lookup_host("mock-db-01")
        assert hosts["ok"] is True and len(hosts["hosts"]) == 1
    finally:
        srv.shutdown()
        srv.server_close()
