"""Alert Storm Correlation & Topological Blast-Radius Engine.

Groups cascading alerts from Alertmanager, Zabbix, and Kubernetes into a single Root-Cause Incident cluster,
preventing alert fatigue (e.g., 1 DB failure triggering 25 HTTP 503 / CrashLoop / Upstream alerts).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Set, Tuple


@dataclass(frozen=True)
class TopologyEdge:
    source: str
    target: str
    relation: str  # runs_on | depends_on | routes_to | stores_in


@dataclass
class CorrelatedCluster:
    cluster_id: str
    root_candidate: str
    primary_host: str
    domain: str
    severity: str
    alerts: List[Dict[str, Any]] = field(default_factory=list)
    affected_nodes: List[str] = field(default_factory=list)
    blast_radius_score: int = 1
    noise_reduction_pct: int = 0


_SEVERITY_RANK = {"critical": 4, "disaster": 4, "high": 3, "warning": 2, "average": 2, "info": 1}


class TopologyGraph:
    """Directed dependency graph for blast-radius estimation and root-cause ordering."""

    def __init__(self, edges: List[TopologyEdge] | None = None) -> None:
        self.edges: List[TopologyEdge] = edges or self.default_cloud_topology()
        self.downstream: Dict[str, List[Tuple[str, str]]] = {}
        self.upstream: Dict[str, List[Tuple[str, str]]] = {}
        for edge in self.edges:
            self.downstream.setdefault(edge.target, []).append((edge.source, edge.relation))
            self.upstream.setdefault(edge.source, []).append((edge.target, edge.relation))

    @staticmethod
    def default_cloud_topology() -> List[TopologyEdge]:
        return [
            TopologyEdge("rm-gateway", "haproxy-vip", "routes_to"),
            TopologyEdge("telemetry-api", "valkey", "depends_on"),
            TopologyEdge("telemetry-api", "postgresql-cnpg", "depends_on"),
            TopologyEdge("telemetry-api", "k8s-w-02", "runs_on"),
            TopologyEdge("postgresql-cnpg", "rook-ceph", "stores_in"),
            TopologyEdge("valkey", "k8s-w-01", "runs_on"),
            TopologyEdge("victoriametrics", "obs-01", "runs_on"),
            TopologyEdge("victorialogs", "obs-01", "runs_on"),
            TopologyEdge("telemetry-ingestor", "telemetry-worker-01", "runs_on"),
        ]

    def impact_set(self, node: str) -> Set[str]:
        """Compute all components downstream of a failing node."""
        visited: Set[str] = set()
        stack = [node]
        while stack:
            cur = stack.pop()
            for child, _ in self.downstream.get(cur, []):
                if child not in visited:
                    visited.add(child)
                    stack.append(child)
        return visited

    def root_score(self, component: str) -> int:
        """Higher score means deeper infrastructure dependency (more likely root cause than symptom)."""
        return len(self.impact_set(component)) + (2 if component in self.downstream else 0)

    def to_mermaid(self, highlighted_nodes: Set[str] | None = None) -> str:
        lines = ["flowchart LR"]
        hi = highlighted_nodes or set()
        for e in self.edges:
            s_lbl = f"{e.source}[{e.source}]"
            t_lbl = f"{e.target}[{e.target}]"
            lines.append(f"  {s_lbl} -->|{e.relation}| {t_lbl}")
        for node in sorted(hi):
            lines.append(f"  style {node} fill:#7f1d1d,stroke:#f43f5e,color:#fff")
        return "\n".join(lines)


class AlertStormCorrelator:
    """Deduplicates and clusters cascading alerts into high-signal root-cause incidents."""

    def __init__(self, topology: TopologyGraph | None = None) -> None:
        self.topology = topology or TopologyGraph()

    @staticmethod
    def _extract_host(alert: Dict[str, Any]) -> str:
        labels = alert.get("labels") or {}
        return str(
            alert.get("host")
            or labels.get("host")
            or labels.get("node")
            or labels.get("instance")
            or labels.get("pod")
            or "cluster"
        ).split(":")[0]

    @staticmethod
    def _extract_service(alert: Dict[str, Any]) -> str:
        labels = alert.get("labels") or {}
        return str(
            alert.get("service")
            or labels.get("service")
            or labels.get("deployment")
            or labels.get("job")
            or alert.get("alertname")
            or "unknown"
        )

    def correlate(self, alerts: List[Dict[str, Any]]) -> List[CorrelatedCluster]:
        if not alerts:
            return []

        buckets: Dict[str, List[Dict[str, Any]]] = {}
        for al in alerts:
            host = self._extract_host(al)
            svc = self._extract_service(al)
            impacted_by = set()
            for comp in (host, svc):
                for dep, _ in self.topology.upstream.get(comp, []):
                    impacted_by.add(dep)
            group_key = sorted(impacted_by)[0] if impacted_by else host
            buckets.setdefault(group_key, []).append(al)

        clusters: List[CorrelatedCluster] = []
        for idx, (key, items) in enumerate(buckets.items(), start=1):
            hosts = sorted({self._extract_host(x) for x in items})
            services = sorted({self._extract_service(x) for x in items})
            candidates = sorted(set(hosts + services), key=lambda c: self.topology.root_score(c), reverse=True)
            root_cand = candidates[0] if candidates else key

            best_sev = max(
                items,
                key=lambda x: _SEVERITY_RANK.get(str(x.get("severity") or x.get("labels", {}).get("severity", "info")).lower(), 1),
            )
            sev_str = str(best_sev.get("severity") or best_sev.get("labels", {}).get("severity", "high")).lower()

            impacted = self.topology.impact_set(root_cand)
            blast = max(len(hosts), len(impacted) + 1)
            reduction = int(round(((len(items) - 1) / len(items)) * 100)) if len(items) > 1 else 0

            domain = "kubernetes" if any(k in str(items).lower() for k in ("kube", "pod", "cilium", "ingress")) else "linux_host"
            clusters.append(
                CorrelatedCluster(
                    cluster_id=f"storm-{idx:02d}",
                    root_candidate=root_cand,
                    primary_host=hosts[0],
                    domain=domain,
                    severity=sev_str,
                    alerts=items,
                    affected_nodes=hosts,
                    blast_radius_score=blast,
                    noise_reduction_pct=reduction,
                )
            )
        clusters.sort(key=lambda c: c.blast_radius_score, reverse=True)
        return clusters
