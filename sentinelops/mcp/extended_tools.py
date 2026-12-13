"""Extended Read-Only MCP Toolpack registering deep Linux, Storage, Proxy, Control Plane, and Governance tools."""

from __future__ import annotations

from typing import Any, Dict, List

from sentinelops.analytics.capacity_forecast_engine import CapacityForecastEngine
from sentinelops.analytics.incident_correlation_matrix import (
    CausalFaultCorrelator,
    InfraLayer,
    SignalObservation,
)
from sentinelops.config import Settings
from sentinelops.diagnostics.bareos_catalog_parser import BareosDRAnalyzer, PgWalArchiverStatus
from sentinelops.diagnostics.etcd_controlplane_analyzer import EtcdControlPlaneAnalyzer
from sentinelops.diagnostics.nginx_envoy_access_analyzer import NginxEnvoyLogAnalyzer
from sentinelops.diagnostics.systemd_deep_units import SystemdDeepAnalyzer
from sentinelops.diagnostics.vector_pipeline_analyzer import ObservabilityPipelineAnalyzer
from sentinelops.mcp.protocol import MCPRegistry, MCPTool
from sentinelops.security.fstec_compliance_matrix import FSTECComplianceEvaluator


def register_extended_tools(registry: MCPRegistry, settings: Settings) -> None:
    """Registers deep diagnostic & governance analytical MCP tools into `registry`."""

    def analyze_systemd_psi(args: Dict[str, Any]) -> Dict[str, Any]:
        raw_units: List[str] = list(args.get("units_raw") or [])
        reports = [SystemdDeepAnalyzer.parse_show_output(u) for u in raw_units]
        psi = []
        if args.get("psi_memory_raw"):
            psi.append(SystemdDeepAnalyzer.parse_psi_file("memory", str(args["psi_memory_raw"])))
        if args.get("psi_cpu_raw"):
            psi.append(SystemdDeepAnalyzer.parse_psi_file("cpu", str(args["psi_cpu_raw"])))
        return {
            "ok": True,
            "fleet_summary": SystemdDeepAnalyzer.evaluate_fleet_systemd(reports, psi),
            "units": [r.to_dict() for r in reports],
        }

    def analyze_bareos_pg_dr(args: Dict[str, Any]) -> Dict[str, Any]:
        jobs = BareosDRAnalyzer.parse_list_jobs(str(args.get("list_jobs_raw", "")))
        vols = BareosDRAnalyzer.parse_list_volumes(str(args.get("list_volumes_raw", "")))
        pg = PgWalArchiverStatus(
            cluster_name=str(args.get("cluster_name", "pg-primary")),
            archived_count=int(args.get("archived_count", 0)),
            failed_count=int(args.get("failed_count", 0)),
            replication_lag_bytes=int(args.get("replication_lag_bytes", 0)),
        )
        return {
            "ok": True,
            **BareosDRAnalyzer.audit_postgres_wal_dr(
                pg=pg,
                jobs=jobs,
                volumes=vols,
                rpo_max_seconds=float(args.get("rpo_max_seconds", 300.0)),
            ),
        }

    def analyze_vector_pipeline(args: Dict[str, Any]) -> Dict[str, Any]:
        comps = ObservabilityPipelineAnalyzer.parse_vector_internal_metrics(
            str(args.get("prometheus_metrics_text", ""))
        )
        res = ObservabilityPipelineAnalyzer.diagnose_vector_pipeline(comps)
        return {"ok": True, **res}

    def analyze_etcd_quorum(args: Dict[str, Any]) -> Dict[str, Any]:
        members = EtcdControlPlaneAnalyzer.parse_etcdctl_status_json(
            str(args.get("etcd_status_json", "[]"))
        )
        return {
            "ok": True,
            **EtcdControlPlaneAnalyzer.audit_cluster(
                members,
                apiserver_inflight_mutating=int(args.get("apiserver_inflight_mutating", 0)),
                apiserver_5xx_rate=float(args.get("apiserver_5xx_rate", 0.0)),
            ),
        }

    def analyze_l7_proxy_logs(args: Dict[str, Any]) -> Dict[str, Any]:
        access_lines: List[str] = list(args.get("access_lines") or [])
        error_lines: List[str] = list(args.get("error_lines") or [])
        records = NginxEnvoyLogAnalyzer.parse_access_lines(access_lines)
        return {
            "ok": True,
            **NginxEnvoyLogAnalyzer.synthesize_l7_forensics(records, error_lines=error_lines),
        }

    def forecast_capacity_exhaustion(args: Dict[str, Any]) -> Dict[str, Any]:
        raw_pts = args.get("points") or []
        pts = [(float(p[0]), float(p[1])) for p in raw_pts if isinstance(p, (list, tuple)) and len(p) >= 2]
        res = CapacityForecastEngine.forecast_exhaustion(
            str(args.get("resource_name", "disk")),
            pts,
            limit_value=float(args.get("limit_value", 100.0)),
        )
        return {"ok": True, **res.to_dict()}

    def rank_multi_layer_faults(args: Dict[str, Any]) -> Dict[str, Any]:
        correlator = CausalFaultCorrelator()
        obs = [
            SignalObservation(
                signal_id=str(o.get("signal_id", f"s-{i}")),
                layer=InfraLayer(max(1, min(6, int(o.get("layer", 2))))),
                component=str(o.get("component", "unknown")),
                host=str(o.get("host", "cluster")),
                category=str(o.get("category", "unknown")),
                severity_weight=float(o.get("severity_weight", 0.5)),
                z_score=float(o.get("z_score", 0.0)),
                summary=str(o.get("summary", "")),
            )
            for i, o in enumerate(args.get("observations") or [])
        ]
        return {"ok": True, **correlator.rank_root_causes(obs)}

    def evaluate_fstec_posture(args: Dict[str, Any]) -> Dict[str, Any]:
        ev = FSTECComplianceEvaluator()
        defaults = {
            "dedicated_non_root_user": bool(settings.ssh_key_path),
            "scoped_sudoers_no_wildcard": settings.read_only_strict,
            "ssh_key_only_no_root": bool(settings.ssh_key_path),
            "k8s_no_secrets_no_exec": bool(settings.k8s_token_file or settings.kubeconfig),
            "llm_pii_redaction_active": True,
            "hitl_write_gate_enabled": True,
            "container_non_root": True,
        }
        facts = {**defaults, **dict(args.get("facts") or {})}
        return {"ok": True, **ev.evaluate(facts, frameworks=args.get("frameworks"))}

    registry.register(
        MCPTool(
            name="analyze_systemd_psi",
            domain="linux_host",
            description="Analyze systemctl show properties, cgroup v2 OOM/CPU limits, PSI stalls, and dependency cascades.",
            input_schema={"type": "object", "properties": {"units_raw": {"type": "array"}, "psi_memory_raw": {"type": "string"}}},
            handler=analyze_systemd_psi,
        )
    )
    registry.register(
        MCPTool(
            name="analyze_bareos_pg_dr",
            domain="linux_host",
            description="Audit Bareos backup catalog chains and PostgreSQL WAL archiver RPO/RTO compliance.",
            input_schema={"type": "object", "properties": {"list_jobs_raw": {"type": "string"}}},
            handler=analyze_bareos_pg_dr,
        )
    )
    registry.register(
        MCPTool(
            name="analyze_vector_pipeline",
            domain="observability",
            description="Diagnose Vector log pipeline buffer saturation, sink backpressure, and VRL transform drops.",
            input_schema={"type": "object", "properties": {"prometheus_metrics_text": {"type": "string"}}},
            handler=analyze_vector_pipeline,
        )
    )
    registry.register(
        MCPTool(
            name="analyze_etcd_quorum",
            domain="kubernetes",
            description="Evaluate etcd Raft quorum tolerance, WAL fsync p99 latency, and BoltDB DB quota headroom.",
            input_schema={"type": "object", "properties": {"etcd_status_json": {"type": "string"}}},
            handler=analyze_etcd_quorum,
        )
    )
    registry.register(
        MCPTool(
            name="analyze_l7_proxy_logs",
            domain="observability",
            description="Summarize Nginx/Envoy/HAProxy HTTP 5xx/499 error patterns and anonymized upstream latencies.",
            input_schema={"type": "object", "properties": {"access_lines": {"type": "array"}, "error_lines": {"type": "array"}}},
            handler=analyze_l7_proxy_logs,
        )
    )
    registry.register(
        MCPTool(
            name="forecast_capacity_exhaustion",
            domain="observability",
            description="Forecast time-to-exhaustion in hours for disk, PVC, memory leak, or TSDB series growth.",
            input_schema={"type": "object", "properties": {"resource_name": {"type": "string"}, "points": {"type": "array"}, "limit_value": {"type": "number"}}},
            handler=forecast_capacity_exhaustion,
        )
    )
    registry.register(
        MCPTool(
            name="rank_multi_layer_faults",
            domain="observability",
            description="Perform Bayesian causal graph correlation across L1-L6 infrastructure alerts.",
            input_schema={"type": "object", "properties": {"observations": {"type": "array"}}},
            handler=rank_multi_layer_faults,
        )
    )
    registry.register(
        MCPTool(
            name="evaluate_fstec_posture",
            domain="security",
            description="Score host and Kubernetes controls against FSTEC-239, CIS Linux/K8s, and Zero-Trust matrices.",
            input_schema={"type": "object", "properties": {"facts": {"type": "object"}, "frameworks": {"type": "array"}}},
            handler=evaluate_fstec_posture,
        )
    )
