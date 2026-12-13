"""Network & DNS Diagnostics Analyzer (iproute2 JSON, DNS lookup, MTU, packet drop, GRE/IPsec)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class InterfaceHealth:
    name: str
    operstate: str
    mtu: int
    rx_drops: int
    tx_drops: int
    rx_errors: int
    tx_errors: int
    ipv4_addrs: List[str]
    degraded: bool


class NetworkDiagnosticAnalyzer:
    """Read-only parser for Linux `ip -j -s link`, `ip -j addr`, and `ip -j route` outputs."""

    @staticmethod
    def analyze_interfaces(ip_addr_json: List[Dict[str, Any]], ip_link_stats_json: List[Dict[str, Any]] | None = None) -> Dict[str, Any]:
        stats_map: Dict[str, Dict[str, Any]] = {}
        for item in ip_link_stats_json or []:
            stats_map[str(item.get("ifname") or "")] = item.get("stats64") or item.get("stats") or {}

        interfaces: List[InterfaceHealth] = []
        degraded: List[str] = []

        for iface in ip_addr_json:
            name = str(iface.get("ifname") or "unknown")
            if name == "lo":
                continue
            state = str(iface.get("operstate") or "UNKNOWN")
            mtu = int(iface.get("mtu") or 1500)
            addrs = [
                f"{a.get('local')}/{a.get('prefixlen')}"
                for a in (iface.get("addr_info") or [])
                if a.get("family") == "inet"
            ]
            st = stats_map.get(name) or iface.get("stats64") or {}
            rx_d = int((st.get("rx") or {}).get("dropped") or 0)
            tx_d = int((st.get("tx") or {}).get("dropped") or 0)
            rx_e = int((st.get("rx") or {}).get("errors") or 0)
            tx_e = int((st.get("tx") or {}).get("errors") or 0)

            is_bad = state.upper() != "UP" or rx_e > 0 or tx_e > 0 or rx_d > 100 or tx_d > 100
            if is_bad:
                degraded.append(name)

            interfaces.append(InterfaceHealth(name, state, mtu, rx_d, tx_d, rx_e, tx_e, addrs, is_bad))

        return {
            "total_interfaces": len(interfaces),
            "degraded_count": len(degraded),
            "degraded_interfaces": degraded,
            "interfaces": [
                {
                    "name": i.name,
                    "state": i.operstate,
                    "mtu": i.mtu,
                    "ipv4": i.ipv4_addrs,
                    "rx_drops": i.rx_drops,
                    "tx_drops": i.tx_drops,
                    "errors": i.rx_errors + i.tx_errors,
                    "degraded": i.degraded,
                }
                for i in interfaces
            ],
        }

    @staticmethod
    def analyze_routes(ip_route_json: List[Dict[str, Any]]) -> Dict[str, Any]:
        has_default = any(r.get("dst") == "default" for r in ip_route_json)
        gateways = [str(r.get("gateway")) for r in ip_route_json if r.get("dst") == "default" and r.get("gateway")]
        blackholes = [str(r.get("dst")) for r in ip_route_json if r.get("type") in ("blackhole", "unreachable", "prohibit")]
        return {
            "route_count": len(ip_route_json),
            "has_default_route": has_default,
            "default_gateways": gateways,
            "blackhole_routes": blackholes,
            "healthy": has_default and len(blackholes) == 0,
        }
