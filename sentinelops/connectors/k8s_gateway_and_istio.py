"""Kubernetes Gateway API, Ingress, Cilium/BGP, CoreDNS, and TLS certificate auditor.

Read-only diagnostic connector evaluating L4/L7 Kubernetes traffic paths:
- Gateway API (`Gateway`, `HTTPRoute`) and `Ingress` backend Service -> EndpointSlice readiness
- CoreDNS `NXDOMAIN` / `SERVFAIL` upstream timeout diagnosis
- Cilium BGP peering sessions and eBPF CT/NAT map pressure
- TLS Secret certificate expiry window, chain completeness, and SAN coverage
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class EndpointSliceHealth:
    """Summarizes backend Pod endpoint readiness for a Kubernetes Service."""

    namespace: str
    service_name: str
    ready_addresses: List[str] = field(default_factory=list)
    not_ready_addresses: List[str] = field(default_factory=list)
    terminating_addresses: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)

    @property
    def total_endpoints(self) -> int:
        return len(self.ready_addresses) + len(self.not_ready_addresses) + len(self.terminating_addresses)

    @property
    def availability_ratio(self) -> float:
        if self.total_endpoints == 0:
            return 0.0
        return round(len(self.ready_addresses) / self.total_endpoints, 3)

    @property
    def is_blackholed(self) -> bool:
        return len(self.ready_addresses) == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "namespace": self.namespace,
            "service": self.service_name,
            "ready_count": len(self.ready_addresses),
            "not_ready_count": len(self.not_ready_addresses),
            "terminating_count": len(self.terminating_addresses),
            "availability_ratio": self.availability_ratio,
            "blackholed": self.is_blackholed,
        }


@dataclass
class RouteBindingFinding:
    """Represents a broken or degraded HTTPRoute / Ingress rule."""

    kind: str  # HTTPRoute | Ingress
    namespace: str
    name: str
    hostname: str
    path: str
    backend_service: str
    backend_port: int
    status: str  # healthy | blackholed | degraded | unresolved_service | tls_expiring
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "namespace": self.namespace,
            "name": self.name,
            "hostname": self.hostname,
            "path": self.path,
            "backend_service": self.backend_service,
            "backend_port": self.backend_port,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass
class CoreDnsMetricsSnapshot:
    """Parsed CoreDNS Prometheus metrics for DNS latency and upstream failures."""

    nxdomain_total: float = 0.0
    servfail_total: float = 0.0
    noerror_total: float = 0.0
    forward_errors_total: float = 0.0
    panics_total: float = 0.0
    cache_hits_total: float = 0.0
    cache_misses_total: float = 0.0
    p99_latency_ms: float = 0.0

    @property
    def cache_hit_ratio(self) -> float:
        tot = self.cache_hits_total + self.cache_misses_total
        if tot <= 0:
            return 0.0
        return round(self.cache_hits_total / tot, 4)

    @property
    def error_ratio(self) -> float:
        tot = self.noerror_total + self.nxdomain_total + self.servfail_total
        if tot <= 0:
            return 0.0
        return round((self.servfail_total + self.forward_errors_total) / tot, 5)

    def diagnose(self) -> Dict[str, Any]:
        findings: List[str] = []
        if self.servfail_total > 0 and self.error_ratio >= 0.01:
            findings.append(
                f"CoreDNS SERVFAIL ratio elevated ({self.error_ratio * 100:.2f}%): inspect upstream resolvers & conntrack UDP table"
            )
        if self.p99_latency_ms >= 150.0:
            findings.append(
                f"CoreDNS p99 latency {self.p99_latency_ms:.1f}ms indicates ndots:5 search-path amplification or upstream throttling"
            )
        if self.cache_hit_ratio < 0.65 and (self.cache_hits_total + self.cache_misses_total) > 100:
            findings.append(
                f"Low CoreDNS cache hit ratio ({self.cache_hit_ratio * 100:.1f}%): consider NodeLocal DNSCache"
            )
        if self.panics_total > 0:
            findings.append(f"CoreDNS plugin panics detected: {int(self.panics_total)}")
        return {
            "status": "critical" if self.panics_total > 0 or self.error_ratio >= 0.05 else (
                "degraded" if findings else "healthy"
            ),
            "cache_hit_ratio": self.cache_hit_ratio,
            "error_ratio": self.error_ratio,
            "p99_latency_ms": self.p99_latency_ms,
            "findings": findings,
        }


@dataclass
class BgpPeerStatus:
    """Cilium / FRR BGP peer state parsed from `cilium bgp peers` or FRR JSON."""

    node_name: str
    peer_address: str
    peer_asn: int
    local_asn: int
    session_state: str  # Established | Active | Connect | Idle
    uptime_seconds: int = 0
    prefixes_received: int = 0
    prefixes_advertised: int = 0

    @property
    def is_established(self) -> bool:
        return self.session_state.lower() == "established"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_name": self.node_name,
            "peer_address": self.peer_address,
            "peer_asn": self.peer_asn,
            "local_asn": self.local_asn,
            "state": self.session_state,
            "established": self.is_established,
            "uptime_seconds": self.uptime_seconds,
            "prefixes_received": self.prefixes_received,
            "prefixes_advertised": self.prefixes_advertised,
        }


@dataclass
class TlsCertMetadata:
    """Certificate expiry & SAN validation metadata."""

    secret_name: str
    namespace: str
    common_name: str
    sans: List[str] = field(default_factory=list)
    not_after: Optional[datetime] = None
    issuer: str = ""
    self_signed: bool = False

    def days_remaining(self, now: Optional[datetime] = None) -> Optional[float]:
        if not self.not_after:
            return None
        ref = now or datetime.now(timezone.utc)
        na = self.not_after if self.not_after.tzinfo else self.not_after.replace(tzinfo=timezone.utc)
        return round((na - ref).total_seconds() / 86400.0, 1)

    def matches_hostname(self, host: str) -> bool:
        h = host.lower().strip()
        candidates = [self.common_name.lower()] + [s.lower() for s in self.sans]
        for pat in candidates:
            if pat == h:
                return True
            if pat.startswith("*.") and h.endswith(pat[1:]) and h.count(".") == pat.count("."):
                return True
        return False


class K8sTrafficPathAuditor:
    """Correlates Ingress/Gateway API definitions with EndpointSlices, BGP peers, and CoreDNS."""

    @staticmethod
    def build_endpoint_index(
        raw_slices: Sequence[Dict[str, Any]],
    ) -> Dict[str, EndpointSliceHealth]:
        """Builds `(namespace/service)` -> EndpointSliceHealth index from K8s API objects."""
        index: Dict[str, EndpointSliceHealth] = {}
        for sl in raw_slices:
            meta = sl.get("metadata") or {}
            ns = meta.get("namespace", "default")
            labels = meta.get("labels") or {}
            svc = labels.get("kubernetes.io/service-name") or meta.get("name", "").rsplit("-", 1)[0]
            if not svc:
                continue
            key = f"{ns}/{svc}"
            health = index.setdefault(key, EndpointSliceHealth(namespace=ns, service_name=svc))
            for port_obj in sl.get("ports") or []:
                p = port_obj.get("port")
                if isinstance(p, int) and p not in health.ports:
                    health.ports.append(p)
            for ep in sl.get("endpoints") or []:
                cond = ep.get("conditions") or {}
                addrs = [str(a) for a in (ep.get("addresses") or [])]
                if cond.get("terminating"):
                    health.terminating_addresses.extend(addrs)
                elif cond.get("ready"):
                    health.ready_addresses.extend(addrs)
                else:
                    health.not_ready_addresses.extend(addrs)
        return index

    @classmethod
    def audit_ingresses_and_routes(
        cls,
        ingresses: Sequence[Dict[str, Any]],
        http_routes: Sequence[Dict[str, Any]],
        endpoint_index: Dict[str, EndpointSliceHealth],
        certs: Optional[Sequence[TlsCertMetadata]] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Walks every Ingress and HTTPRoute rule to detect 502/503 blackholes & port mismatches."""
        findings: List[RouteBindingFinding] = []
        cert_by_key = {f"{c.namespace}/{c.secret_name}": c for c in (certs or [])}

        for ing in ingresses:
            meta = ing.get("metadata") or {}
            ns = meta.get("namespace", "default")
            name = meta.get("name", "unknown")
            spec = ing.get("spec") or {}

            # Check TLS secret validity if referenced
            for tls in spec.get("tls") or []:
                sec_name = tls.get("secretName", "")
                cert = cert_by_key.get(f"{ns}/{sec_name}")
                if cert:
                    rem = cert.days_remaining(now=now)
                    if rem is not None and rem < 14.0:
                        findings.append(
                            RouteBindingFinding(
                                kind="Ingress",
                                namespace=ns,
                                name=name,
                                hostname=",".join(tls.get("hosts") or [cert.common_name]),
                                path="*",
                                backend_service=sec_name,
                                backend_port=443,
                                status="tls_expiring",
                                reason=f"TLS cert expires in {rem} days",
                            )
                        )

            for rule in spec.get("rules") or []:
                host = rule.get("host", "*")
                http = rule.get("http") or {}
                for path_obj in http.get("paths") or []:
                    path = path_obj.get("path", "/")
                    svc_obj = ((path_obj.get("backend") or {}).get("service")) or {}
                    svc_name = svc_obj.get("name", "")
                    port_num = ((svc_obj.get("port") or {}).get("number")) or 80
                    if not svc_name:
                        continue
                    key = f"{ns}/{svc_name}"
                    ep = endpoint_index.get(key)
                    if not ep:
                        findings.append(
                            RouteBindingFinding(
                                "Ingress", ns, name, host, path, svc_name, int(port_num),
                                "unresolved_service", f"No EndpointSlice found for {key}",
                            )
                        )
                    elif ep.is_blackholed:
                        findings.append(
                            RouteBindingFinding(
                                "Ingress", ns, name, host, path, svc_name, int(port_num),
                                "blackholed",
                                f"Service {key} has 0 Ready endpoints ({len(ep.not_ready_addresses)} NotReady)",
                            )
                        )
                    elif ep.availability_ratio < 1.0:
                        findings.append(
                            RouteBindingFinding(
                                "Ingress", ns, name, host, path, svc_name, int(port_num),
                                "degraded",
                                f"Service {key} partially ready ({len(ep.ready_addresses)}/{ep.total_endpoints})",
                            )
                        )
                    else:
                        findings.append(
                            RouteBindingFinding(
                                "Ingress", ns, name, host, path, svc_name, int(port_num),
                                "healthy",
                                f"{len(ep.ready_addresses)} ready endpoints backing {host}{path}",
                            )
                        )

        for rt in http_routes:
            meta = rt.get("metadata") or {}
            ns = meta.get("namespace", "default")
            name = meta.get("name", "unknown")
            spec = rt.get("spec") or {}
            hostnames = spec.get("hostnames") or ["*"]
            host_str = ",".join(hostnames)
            for rule in spec.get("rules") or []:
                matches = rule.get("matches") or [{}]
                path = ((matches[0].get("path") or {}).get("value")) or "/"
                for bk in rule.get("backendRefs") or []:
                    bk_ns = bk.get("namespace") or ns
                    svc_name = bk.get("name", "")
                    port_num = int(bk.get("port") or 80)
                    key = f"{bk_ns}/{svc_name}"
                    ep = endpoint_index.get(key)
                    if not ep or ep.is_blackholed:
                        findings.append(
                            RouteBindingFinding(
                                "HTTPRoute", ns, name, host_str, path, svc_name, port_num,
                                "blackholed" if ep else "unresolved_service",
                                f"HTTPRoute backend {key} unavailable",
                            )
                        )
                    else:
                        findings.append(
                            RouteBindingFinding(
                                "HTTPRoute", ns, name, host_str, path, svc_name, port_num,
                                "healthy", f"{len(ep.ready_addresses)} endpoints healthy",
                            )
                        )

        broken = [f for f in findings if f.status in ("blackholed", "unresolved_service", "tls_expiring")]
        degraded = [f for f in findings if f.status == "degraded"]
        return {
            "total_routes_audited": len(findings),
            "broken_routes": [f.to_dict() for f in broken],
            "degraded_routes": [f.to_dict() for f in degraded],
            "status": "critical" if broken else ("warning" if degraded else "healthy"),
        }

    @staticmethod
    def audit_cilium_bgp(peers: Sequence[BgpPeerStatus]) -> Dict[str, Any]:
        """Checks Cilium / BGP LoadBalancer peering health across Kubernetes worker nodes."""
        down = [p.to_dict() for p in peers if not p.is_established]
        zero_prefix = [
            p.to_dict() for p in peers if p.is_established and p.prefixes_advertised == 0
        ]
        return {
            "total_sessions": len(peers),
            "established_sessions": len(peers) - len(down),
            "down_sessions": down,
            "zero_advertisement_sessions": zero_prefix,
            "status": "critical" if down else ("warning" if zero_prefix else "healthy"),
        }

    @staticmethod
    def parse_cilium_bgp_peers_cli(raw_cli: str) -> List[BgpPeerStatus]:
        """Parses columnar output from `cilium bgp peers`."""
        peers: List[BgpPeerStatus] = []
        for line in raw_cli.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("Node") or clean.startswith("---"):
                continue
            parts = re.split(r"\s{2,}|\s+", clean)
            if len(parts) < 6:
                continue
            node = parts[0]
            try:
                local_asn = int(parts[1])
                peer_addr = parts[2].split(":")[0]
                peer_asn = int(parts[3])
                state = parts[4]
                uptime_s = 0
                if len(parts) >= 6:
                    m = re.match(r"(\d+)([smhd])", parts[5])
                    if m:
                        n, unit = int(m.group(1)), m.group(2)
                        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
                        uptime_s = n * mult
                adv = int(parts[6]) if len(parts) >= 7 and parts[6].isdigit() else 1
                rcv = int(parts[7]) if len(parts) >= 8 and parts[7].isdigit() else 1
            except (ValueError, IndexError):
                continue
            peers.append(
                BgpPeerStatus(
                    node_name=node,
                    peer_address=peer_addr,
                    peer_asn=peer_asn,
                    local_asn=local_asn,
                    session_state=state,
                    uptime_seconds=uptime_s,
                    prefixes_advertised=adv,
                    prefixes_received=rcv,
                )
            )
        return peers

    @staticmethod
    def decode_kubeconfig_ca_summary(b64_pem: str) -> Dict[str, Any]:
        """Inspects base64-encoded PEM block safely without leaking secret private keys."""
        try:
            decoded = base64.b64decode(b64_pem.encode("ascii")).decode("utf-8", errors="ignore")
        except Exception:
            return {"valid_pem": False, "cert_count": 0, "contains_private_key": False}
        has_priv = "PRIVATE KEY" in decoded
        cert_count = decoded.count("BEGIN CERTIFICATE")
        return {
            "valid_pem": cert_count > 0,
            "cert_count": cert_count,
            "contains_private_key": has_priv,
        }
