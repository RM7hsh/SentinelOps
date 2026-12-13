"""Unit tests for KubernetesDeepAnalyzer and CiliumFlowAnalyzer."""

from sentinelops.connectors.cilium import CiliumFlowAnalyzer
from sentinelops.connectors.kubernetes_deep import KubernetesDeepAnalyzer


def test_k8s_deep_analyzer_detects_crashloop_and_node_pressure() -> None:
    pods = {
        "items": [
            {
                "metadata": {"namespace": "telemetry", "name": "api-1"},
                "spec": {"nodeName": "k8s-w-02", "containers": [{"name": "api"}]},
                "status": {
                    "phase": "Running",
                    "containerStatuses": [
                        {
                            "ready": False,
                            "restartCount": 14,
                            "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                            "lastState": {"terminated": {"reason": "OOMKilled"}},
                        }
                    ],
                },
            },
            {
                "metadata": {"namespace": "telemetry", "name": "valkey-0"},
                "spec": {"nodeName": "k8s-w-01", "containers": [{"name": "valkey"}]},
                "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0, "state": {"running": {}}}]},
            },
        ]
    }
    res = KubernetesDeepAnalyzer.analyze_pods(pods)
    assert res["total_pods"] == 2
    assert res["healthy_pods"] == 1
    assert res["unhealthy_pods"][0]["waiting_reason"] == "CrashLoopBackOff"
    assert res["unhealthy_pods"][0]["last_termination"] == "OOMKilled"

    nodes = {
        "items": [
            {
                "metadata": {"name": "k8s-w-02"},
                "status": {
                    "conditions": [
                        {"type": "Ready", "status": "True"},
                        {"type": "MemoryPressure", "status": "True"},
                    ],
                    "addresses": [{"type": "InternalIP", "address": "192.168.77.246"}],
                    "nodeInfo": {"kubeletVersion": "v1.37.3"},
                },
            }
        ]
    }
    nres = KubernetesDeepAnalyzer.analyze_nodes(nodes)
    assert nres["ready_nodes"] == 1
    assert "k8s-w-02" in nres["pressured_nodes"]

    events = {
        "items": [
            {
                "metadata": {"namespace": "telemetry"},
                "type": "Warning",
                "reason": "BackOff",
                "count": 14,
                "message": "Back-off restarting failed container",
                "involvedObject": {"kind": "Pod", "name": "api-1"},
            }
        ]
    }
    eres = KubernetesDeepAnalyzer.analyze_events(events)
    assert eres["warning_count"] == 1
    assert eres["top_warnings"][0]["reason"] == "BackOff"


def test_cilium_flow_analyzer_identifies_policy_drops_and_http_5xx() -> None:
    flows = [
        {
            "flow": {
                "verdict": "DROPPED",
                "drop_reason_desc": "POLICY_DENIED",
                "source": {"workload": "telemetry-api"},
                "destination": {"workload": "postgresql-cnpg"},
                "l4": {"TCP": {"destination_port": 5432}},
            }
        },
        {
            "flow": {
                "verdict": "FORWARDED",
                "source": {"workload": "rm-gateway"},
                "destination": {"workload": "telemetry-api"},
                "l4": {"TCP": {"destination_port": 8080}},
                "l7": {"http": {"code": 503}},
            }
        },
    ]
    res = CiliumFlowAnalyzer.analyze_flows(flows)
    assert res["dropped_count"] == 1
    assert res["http_5xx_count"] == 1
    assert res["healthy"] is False
    assert "POLICY_DENIED" in res["top_drop_reasons"]
