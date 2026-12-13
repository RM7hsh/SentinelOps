"""Cilium eBPF & Hubble L3/L4/L7 flow drop and network policy analyzer."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class HubbleFlowEvent:
    verdict: str  # FORWARDED | DROPPED | ERROR
    source_workload: str
    destination_workload: str
    destination_port: int
    protocol: str
    drop_reason: str
    http_status: int = 0


class CiliumFlowAnalyzer:
    """Summarizes Hubble eBPF flow logs to pinpoint NetworkPolicy drops and 5xx L7 faults."""

    @staticmethod
    def analyze_flows(flows: List[Dict[str, Any]]) -> Dict[str, Any]:
        drops: List[HubbleFlowEvent] = []
        http_errors: List[HubbleFlowEvent] = []
        reason_counts: Counter[str] = Counter()
        pair_counts: Counter[str] = Counter()

        for raw in flows:
            f = raw.get("flow") or raw
            verdict = str(f.get("verdict") or "FORWARDED").upper()
            src_ep = f.get("source") or {}
            dst_ep = f.get("destination") or {}
            src_name = str(src_ep.get("workload") or src_ep.get("pod_name") or src_ep.get("namespace") or "external")
            dst_name = str(dst_ep.get("workload") or dst_ep.get("pod_name") or dst_ep.get("namespace") or "external")

            l4 = f.get("l4") or {}
            tcp = l4.get("TCP") or {}
            udp = l4.get("UDP") or {}
            proto = "TCP" if tcp else ("UDP" if udp else "ICMP")
            dst_port = int(tcp.get("destination_port") or udp.get("destination_port") or 0)
            drop_reason = str(f.get("drop_reason_desc") or f.get("drop_reason") or "")

            l7 = f.get("l7") or {}
            http_info = l7.get("http") or {}
            http_code = int(http_info.get("code") or 0)

            ev = HubbleFlowEvent(
                verdict=verdict,
                source_workload=src_name,
                destination_workload=dst_name,
                destination_port=dst_port,
                protocol=proto,
                drop_reason=drop_reason,
                http_status=http_code,
            )

            if verdict in ("DROPPED", "ERROR"):
                drops.append(ev)
                reason_counts[drop_reason or "POLICY_DENIED"] += 1
                pair_counts[f"{src_name} -> {dst_name}:{dst_port}/{proto}"] += 1
            elif http_code >= 500:
                http_errors.append(ev)
                pair_counts[f"{src_name} -> {dst_name}:{dst_port} (HTTP {http_code})"] += 1

        return {
            "total_flows_inspected": len(flows),
            "dropped_count": len(drops),
            "http_5xx_count": len(http_errors),
            "top_drop_reasons": dict(reason_counts.most_common(5)),
            "top_failing_paths": dict(pair_counts.most_common(8)),
            "healthy": len(drops) == 0 and len(http_errors) == 0,
        }
