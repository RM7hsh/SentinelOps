"""Observability pipeline diagnostics for Vector, VictoriaMetrics `vmagent`, and VictoriaLogs.

Identifies root causes inside monitoring pipelines themselves:
- Vector component buffer saturation, dropped events, sink retry backpressure, VRL transform errors
- VictoriaMetrics / Prometheus metric cardinality explosion (high-churn dynamic labels)
- `vmagent` remote_write persistent queue buildup and scrape target timeout cascades
- VictoriaLogs ingestion lag and log storm detection
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple


@dataclass
class VectorComponentMetrics:
    """Telemetry metrics for a single Vector source/transform/sink component."""

    component_id: str
    component_type: str  # source | transform | sink
    component_kind: str = ""
    received_events_total: float = 0.0
    sent_events_total: float = 0.0
    discarded_events_total: float = 0.0
    errors_total: float = 0.0
    buffer_byte_size: float = 0.0
    buffer_max_byte_size: float = 0.0
    utilization_ratio: float = 0.0

    @property
    def drop_rate_ratio(self) -> float:
        denom = max(1.0, self.received_events_total)
        return round(self.discarded_events_total / denom, 6)

    @property
    def buffer_fill_pct(self) -> float:
        if self.buffer_max_byte_size > 0:
            return round((self.buffer_byte_size / self.buffer_max_byte_size) * 100.0, 2)
        return round(self.utilization_ratio * 100.0, 2)

    @property
    def health(self) -> str:
        if self.discarded_events_total > 0 or self.buffer_fill_pct >= 90.0:
            return "critical"
        if self.errors_total > 0 or self.buffer_fill_pct >= 70.0:
            return "degraded"
        return "healthy"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "component_id": self.component_id,
            "component_type": self.component_type,
            "component_kind": self.component_kind,
            "received": self.received_events_total,
            "sent": self.sent_events_total,
            "discarded": self.discarded_events_total,
            "errors": self.errors_total,
            "buffer_fill_pct": self.buffer_fill_pct,
            "drop_rate_ratio": self.drop_rate_ratio,
            "health": self.health,
        }


@dataclass
class MetricCardinalitySample:
    """Represents a TSDB metric family's label-value fanout."""

    metric_name: str
    series_count: int
    top_labels: Dict[str, int] = field(default_factory=dict)
    ingestion_rate_samples_s: float = 0.0

    @property
    def unbounded_labels(self) -> List[Tuple[str, int]]:
        suspicious_names = {
            "request_id",
            "trace_id",
            "span_id",
            "user_id",
            "session_id",
            "pod_ip",
            "client_ip",
            "url",
            "path",
            "timestamp",
            "uuid",
            "container_id",
        }
        flagged: List[Tuple[str, int]] = []
        for label, card in self.top_labels.items():
            if card >= 500 or (label.lower() in suspicious_names and card >= 50):
                flagged.append((label, card))
        return sorted(flagged, key=lambda x: x[1], reverse=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric_name": self.metric_name,
            "series_count": self.series_count,
            "ingestion_rate_samples_s": self.ingestion_rate_samples_s,
            "unbounded_labels": [
                {"label": k, "distinct_values": v} for k, v in self.unbounded_labels
            ],
        }


@dataclass
class RemoteWriteQueueStatus:
    """VictoriaMetrics `vmagent` remote-write queue telemetry."""

    remote_url: str
    pending_inmemory_blocks: int = 0
    pending_disk_bytes: int = 0
    retry_requests_total: int = 0
    errors_total: int = 0
    requests_sent_total: int = 0
    rate_limit_drops: int = 0

    @property
    def backpressure_score(self) -> float:
        disk_mb = self.pending_disk_bytes / (1024 * 1024)
        score = min(
            100.0,
            disk_mb * 0.25
            + self.pending_inmemory_blocks * 0.05
            + self.retry_requests_total * 0.8
            + self.errors_total * 1.5,
        )
        return round(score, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "remote_url": self.remote_url,
            "pending_disk_mb": round(self.pending_disk_bytes / (1024 * 1024), 2),
            "pending_inmemory_blocks": self.pending_inmemory_blocks,
            "retries": self.retry_requests_total,
            "errors": self.errors_total,
            "backpressure_score": self.backpressure_score,
        }


class ObservabilityPipelineAnalyzer:
    """Parses Prometheus-format Vector / vmagent metrics and identifies observability bottlenecks."""

    _PROM_LINE = re.compile(
        r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|NaN|[+-]?Inf)"
    )
    _LABEL_KV = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')

    @classmethod
    def parse_vector_internal_metrics(cls, prometheus_text: str) -> List[VectorComponentMetrics]:
        """Parses Vector `/metrics` Prometheus exposition into per-component summaries."""
        by_comp: Dict[str, VectorComponentMetrics] = {}

        for raw in prometheus_text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = cls._PROM_LINE.match(line)
            if not m:
                continue
            metric_name, label_str, val_str = m.groups()
            try:
                val = float(val_str)
            except ValueError:
                continue
            labels = dict(cls._LABEL_KV.findall(label_str or ""))
            cid = labels.get("component_id")
            if not cid:
                continue

            comp = by_comp.get(cid)
            if not comp:
                comp = VectorComponentMetrics(
                    component_id=cid,
                    component_type=labels.get("component_type", "unknown"),
                    component_kind=labels.get("component_kind", ""),
                )
                by_comp[cid] = comp

            if metric_name == "vector_component_received_events_total":
                comp.received_events_total += val
            elif metric_name == "vector_component_sent_events_total":
                comp.sent_events_total += val
            elif metric_name in (
                "vector_component_discarded_events_total",
                "vector_buffer_discarded_events_total",
            ):
                comp.discarded_events_total += val
            elif metric_name == "vector_component_errors_total":
                comp.errors_total += val
            elif metric_name == "vector_buffer_byte_size":
                comp.buffer_byte_size = max(comp.buffer_byte_size, val)
            elif metric_name == "vector_buffer_max_byte_size":
                comp.buffer_max_byte_size = max(comp.buffer_max_byte_size, val)
            elif metric_name == "vector_utilization":
                comp.utilization_ratio = max(comp.utilization_ratio, val)

        return sorted(by_comp.values(), key=lambda c: c.component_id)

    @staticmethod
    def diagnose_vector_pipeline(
        components: Sequence[VectorComponentMetrics],
        topology_edges: Optional[Mapping[str, Sequence[str]]] = None,
    ) -> Dict[str, Any]:
        """Pinpoints whether upstream transforms drop logs or downstream sinks stall buffers."""
        sinks_failing = [c for c in components if c.component_type == "sink" and c.health != "healthy"]
        transforms_failing = [
            c for c in components if c.component_type == "transform" and c.health != "healthy"
        ]
        sources_dropping = [
            c for c in components if c.component_type == "source" and c.discarded_events_total > 0
        ]

        total_discarded = sum(c.discarded_events_total for c in components)
        total_received = sum(c.received_events_total for c in components if c.component_type == "source")

        root_cause = "healthy"
        recommendations: List[str] = []

        if sinks_failing and sources_dropping:
            root_cause = "downstream_sink_backpressure"
            sink_names = ", ".join(s.component_id for s in sinks_failing)
            recommendations.append(
                f"Sink(s) [{sink_names}] stalled/retried causing upstream buffer saturation. "
                "Inspect target VictoriaLogs/Elasticsearch ingestion latency & disk I/O."
            )
        elif transforms_failing:
            root_cause = "vrl_transform_error_drop"
            tx_names = ", ".join(t.component_id for t in transforms_failing)
            recommendations.append(
                f"Transform(s) [{tx_names}] dropping or failing events. Check VRL `parse_json!()` guards "
                "and add fallback `drop_on_error: false` / DLQ routing."
            )
        elif sinks_failing:
            root_cause = "sink_degraded"
            recommendations.append("Check sink endpoint TLS, DNS, or HTTP 429/503 responses.")

        upstream_impacts: List[Dict[str, str]] = []
        if topology_edges:
            bad_ids = {c.component_id for c in components if c.health == "critical"}
            for src_id, targets in topology_edges.items():
                for tgt in targets:
                    if tgt in bad_ids:
                        upstream_impacts.append({"upstream": src_id, "blocked_by_sink": tgt})

        return {
            "root_cause": root_cause,
            "total_events_ingested": total_received,
            "total_events_discarded": total_discarded,
            "loss_ratio_pct": round((total_discarded / max(1.0, total_received)) * 100.0, 4),
            "failing_sinks": [s.to_dict() for s in sinks_failing],
            "failing_transforms": [t.to_dict() for t in transforms_failing],
            "upstream_impacts": upstream_impacts,
            "recommendations": recommendations,
        }

    @staticmethod
    def analyze_cardinality_explosion(
        samples: Sequence[MetricCardinalitySample],
        series_budget: int = 250_000,
    ) -> Dict[str, Any]:
        """Detects TSDB cardinality explosions and generates VictoriaMetrics relabel mitigation advice."""
        total_series = sum(s.series_count for s in samples)
        ranked = sorted(samples, key=lambda s: s.series_count, reverse=True)
        culprits: List[Dict[str, Any]] = []

        for s in ranked:
            share_pct = round((s.series_count / max(1, total_series)) * 100.0, 2)
            bad_labels = s.unbounded_labels
            if share_pct >= 10.0 or bad_labels or s.series_count >= 50_000:
                culprits.append(
                    {
                        **s.to_dict(),
                        "cluster_share_pct": share_pct,
                        "recommended_relabel_action": (
                            f"Drop high-cardinality labels {[k for k, _ in bad_labels]} in vmagent `metric_relabel_configs`"
                            if bad_labels
                            else "Reduce histogram buckets or switch to VictoriaMetrics native histograms"
                        ),
                    }
                )

        budget_pct = round((total_series / max(1, series_budget)) * 100.0, 2)
        return {
            "total_active_series": total_series,
            "series_budget": series_budget,
            "budget_utilization_pct": budget_pct,
            "status": "critical" if budget_pct >= 90.0 else ("warning" if budget_pct >= 70.0 else "healthy"),
            "top_culprits": culprits[:10],
        }

    @staticmethod
    def evaluate_vmagent_queues(queues: Sequence[RemoteWriteQueueStatus]) -> Dict[str, Any]:
        """Assesses remote_write saturation across multiple VictoriaMetrics endpoints."""
        total_disk_mb = round(sum(q.pending_disk_bytes for q in queues) / (1024 * 1024), 2)
        saturated = [q.to_dict() for q in queues if q.backpressure_score >= 25.0]
        return {
            "remote_endpoints": len(queues),
            "total_persistent_queue_mb": total_disk_mb,
            "saturated_endpoints": saturated,
            "overall_health": "critical" if total_disk_mb > 1024 or len(saturated) == len(queues) and queues else (
                "degraded" if saturated else "healthy"
            ),
        }

    @staticmethod
    def detect_log_storm_patterns(log_lines: Sequence[str]) -> Dict[str, Any]:
        """Clusters noisy repetitive log templates (fingerprinted by stripping numbers/IPs/UUIDs)."""
        uuid_re = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
        ip_re = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
        hex_re = re.compile(r"\b0x[0-9a-fA-F]+\b")
        num_re = re.compile(r"\b\d+\b")

        clusters: Dict[str, int] = {}
        for line in log_lines:
            norm = uuid_re.sub("<UUID>", line)
            norm = ip_re.sub("<IP>", norm)
            norm = hex_re.sub("<HEX>", norm)
            norm = num_re.sub("<N>", norm)
            norm = " ".join(norm.split())[:160]
            if norm:
                clusters[norm] = clusters.get(norm, 0) + 1

        total = max(1, len(log_lines))
        sorted_clusters = sorted(clusters.items(), key=lambda x: x[1], reverse=True)
        top = [
            {
                "template": tpl,
                "count": cnt,
                "share_pct": round((cnt / total) * 100.0, 2),
            }
            for tpl, cnt in sorted_clusters[:10]
        ]
        dominant_share = top[0]["share_pct"] if top else 0.0
        return {
            "total_lines": len(log_lines),
            "unique_templates": len(clusters),
            "log_storm_detected": dominant_share >= 35.0 and len(log_lines) >= 20,
            "top_templates": top,
        }
