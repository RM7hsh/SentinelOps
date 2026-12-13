"""Multi-signal causal fault-tree correlation and Bayesian root-cause ranking engine.

Synthesizes evidence signals across 6 infrastructure layers:
  L1 Hardware/Hypervisor (NVMe SMART, Ceph OSD slow ops, ZFS pool degraded, Proxmox node)
  L2 Linux Kernel/OS (OOM killer, PSI stalls, systemd unit cascades, inode/disk exhaustion)
  L3 Network/Service Mesh (Cilium BGP down, CoreDNS SERVFAIL, TCP RST, conntrack exhaustion)
  L4 Data/Storage Tier (PostgreSQL WAL/locks, MySQL InnoDB deadlocks, Kafka ISR shrink, Valkey OOM)
  L5 Kubernetes Orchestration (CrashLoopBackOff, Readiness/Liveness fail, Evicted, EndpointSlice=0)
  L6 Ingress/User SLO (Gateway/Ingress 502/503, SLO burn rate 14.4x)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional, Sequence, Tuple


class InfraLayer(IntEnum):
    L1_HARDWARE_STORAGE = 1
    L2_LINUX_KERNEL_OS = 2
    L3_NETWORK_DNS_BGP = 3
    L4_DATA_ENGINES = 4
    L5_K8S_WORKLOADS = 5
    L6_EDGE_USER_SLO = 6


@dataclass(frozen=True)
class SignalObservation:
    """Normalized anomaly or failure observation captured by MCP Read-Only tools."""

    signal_id: str
    layer: InfraLayer
    component: str
    host: str
    category: str
    severity_weight: float  # 0.1 .. 1.0
    z_score: float = 0.0
    summary: str = ""
    tags: Tuple[str, ...] = ()


@dataclass(frozen=True)
class CausalRuleEdge:
    """Weighted causal link from lower/upstream cause category to downstream symptom category."""

    cause_category: str
    effect_category: str
    base_likelihood: float  # 0.0 .. 1.0
    rationale: str


DEFAULT_CAUSAL_GRAPH: List[CausalRuleEdge] = [
    CausalRuleEdge(
        "ceph_osd_slow", "disk_io_stall", 0.92,
        "Degraded Ceph OSDs or slow RBD writes block block-layer commits inside guest VMs.",
    ),
    CausalRuleEdge(
        "disk_io_stall", "postgres_wal_stall", 0.90,
        "High NVMe/RBD iowait stalls WAL fsync and checkpoint flushes.",
    ),
    CausalRuleEdge(
        "disk_full", "postgres_wal_stall", 0.96,
        "Filesystem exhaustion halts PostgreSQL pg_wal segment writes and crashes backend connections.",
    ),
    CausalRuleEdge(
        "postgres_wal_stall", "k8s_crashloop", 0.88,
        "Database readiness failures cause downstream API pods to fail startup probes and CrashLoopBackOff.",
    ),
    CausalRuleEdge(
        "oom_kill", "k8s_crashloop", 0.94,
        "Cgroup / kernel OOMKilled (Exit 137) forces kubelet restart loops.",
    ),
    CausalRuleEdge(
        "oom_kill", "endpoint_blackhole", 0.85,
        "Repeated container OOM terminations remove Pod IPs from Service EndpointSlices.",
    ),
    CausalRuleEdge(
        "coredns_servfail", "http_502_503", 0.89,
        "Upstream DNS timeouts prevent Envoy/Nginx backends from resolving service endpoints.",
    ),
    CausalRuleEdge(
        "bgp_peer_down", "http_502_503", 0.93,
        "Loss of Cilium/FRR BGP session withdraws LoadBalancer VIP routes causing edge 503.",
    ),
    CausalRuleEdge(
        "endpoint_blackhole", "http_502_503", 0.97,
        "Ingress/Gateway routes mapped to 0 Ready EndpointSlice backends immediately emit 502/503.",
    ),
    CausalRuleEdge(
        "http_502_503", "slo_fast_burn", 0.95,
        "Elevated edge 5xx rate triggers 14.4x multi-window SLO error budget consumption.",
    ),
    CausalRuleEdge(
        "memory_psi_critical", "oom_kill", 0.91,
        "Sustained full memory PSI thrashing precedes cgroup OOM kills.",
    ),
    CausalRuleEdge(
        "selinux_parsec_denial", "service_startup_fail", 0.87,
        "MAC/SELinux denial (EACCES) prevents unit binary or socket initialization.",
    ),
    CausalRuleEdge(
        "vector_sink_backpressure", "log_drop_storm", 0.91,
        "Slow VictoriaLogs/ClickHouse sink fills Vector memory/disk buffers causing source drops.",
    ),
    CausalRuleEdge(
        "cardinality_explosion", "tsdb_oom", 0.90,
        "Unbounded dynamic metric labels explode active series index memory.",
    ),
]


@dataclass
class RootCauseHypothesis:
    """Ranked root-cause hypothesis produced by causal propagation."""

    root_signal: SignalObservation
    posterior_probability: float
    explained_effects: List[str] = field(default_factory=list)
    causal_chain_paths: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root_signal_id": self.root_signal.signal_id,
            "layer": self.root_signal.layer.name,
            "component": self.root_signal.component,
            "host": self.root_signal.host,
            "category": self.root_signal.category,
            "posterior_probability": self.posterior_probability,
            "explained_effect_count": len(self.explained_effects),
            "explained_effects": self.explained_effects,
            "causal_chains": self.causal_chain_paths,
            "summary": self.root_signal.summary,
        }


class CausalFaultCorrelator:
    """Propagates multi-layer SRE observations across a weighted DAG to rank root causes."""

    def __init__(self, edges: Optional[Sequence[CausalRuleEdge]] = None) -> None:
        self.edges = list(edges or DEFAULT_CAUSAL_GRAPH)
        self._adj: Dict[str, List[CausalRuleEdge]] = {}
        for edge in self.edges:
            self._adj.setdefault(edge.cause_category, []).append(edge)

    def _find_causal_path(
        self, start_cat: str, target_cat: str, max_depth: int = 4
    ) -> Optional[Tuple[float, List[str]]]:
        if start_cat == target_cat:
            return None
        queue: List[Tuple[str, float, List[str]]] = [(start_cat, 1.0, [start_cat])]
        best: Optional[Tuple[float, List[str]]] = None

        while queue:
            curr, prob, path = queue.pop(0)
            if len(path) - 1 >= max_depth:
                continue
            for edge in self._adj.get(curr, []):
                if edge.effect_category in path:
                    continue
                next_prob = prob * edge.base_likelihood
                next_path = path + [edge.effect_category]
                if edge.effect_category == target_cat:
                    if not best or next_prob > best[0]:
                        best = (next_prob, next_path)
                else:
                    queue.append((edge.effect_category, next_prob, next_path))
        return best

    def rank_root_causes(
        self, observations: Sequence[SignalObservation]
    ) -> Dict[str, Any]:
        """Ranks candidate root causes by Bayesian explanatory power and topological layer depth."""
        if not observations:
            return {
                "observation_count": 0,
                "primary_root_cause": None,
                "hypotheses": [],
                "noise_reduction_ratio": 0.0,
            }

        raw_scores: List[Tuple[SignalObservation, float, List[str], List[str]]] = []

        for cand in observations:
            # Lower infra layers carry higher prior weight as structural causes
            layer_prior = 1.0 + (6 - int(cand.layer)) * 0.14
            z_boost = min(0.5, max(0.0, abs(cand.z_score) / 10.0))
            explanatory_gain = 0.0
            explained_ids: List[str] = []
            chains: List[str] = []

            for other in observations:
                if other.signal_id == cand.signal_id:
                    continue
                res = self._find_causal_path(cand.category, other.category)
                if res:
                    path_prob, path_cats = res
                    same_host_bonus = 1.25 if (cand.host and cand.host == other.host) else 1.0
                    explanatory_gain += path_prob * other.severity_weight * same_host_bonus
                    explained_ids.append(other.signal_id)
                    chains.append(" -> ".join(path_cats))

            raw_score = (cand.severity_weight * layer_prior + z_boost) + (1.35 * explanatory_gain)
            raw_scores.append((cand, raw_score, explained_ids, chains))

        # Softmax normalization into calibrated posterior probabilities
        max_s = max(item[1] for item in raw_scores)
        exps = [math.exp(item[1] - max_s) for item in raw_scores]
        sum_exp = max(1e-9, sum(exps))

        hypotheses: List[RootCauseHypothesis] = []
        for (cand, _, explained_ids, chains), exp_val in zip(raw_scores, exps):
            post = round(exp_val / sum_exp, 4)
            hypotheses.append(
                RootCauseHypothesis(
                    root_signal=cand,
                    posterior_probability=post,
                    explained_effects=explained_ids,
                    causal_chain_paths=chains,
                )
            )

        hypotheses.sort(key=lambda h: h.posterior_probability, reverse=True)
        top = hypotheses[0]
        compressed_count = max(1, len(observations) - len(top.explained_effects))
        noise_red = round((1.0 - compressed_count / len(observations)) * 100.0, 2)

        return {
            "observation_count": len(observations),
            "primary_root_cause": top.to_dict(),
            "hypotheses": [h.to_dict() for h in hypotheses],
            "noise_reduction_pct": noise_red,
        }
