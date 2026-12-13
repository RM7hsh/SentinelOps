"""Modular FastAPI router exposing deep SRE diagnostics, SLA burn-rate, FSTEC matrix, and digest endpoints."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from pydantic import BaseModel, Field

from sentinelops.analytics.capacity_forecast_engine import CapacityForecastEngine
from sentinelops.analytics.incident_correlation_matrix import (
    CausalFaultCorrelator,
    InfraLayer,
    SignalObservation,
)
from sentinelops.analytics.sla_tracker import (
    ComponentAvailabilityNode,
    SLACompositorAndTracker,
    SLIServiceDefinition,
)
from sentinelops.cli.interactive_report_exporter import AuditBundleExporter
from sentinelops.config import Settings
from sentinelops.connectors.k8s_gateway_and_istio import (
    BgpPeerStatus,
    CoreDnsMetricsSnapshot,
    K8sTrafficPathAuditor,
)
from sentinelops.db import Database
from sentinelops.diagnostics.bareos_catalog_parser import BareosDRAnalyzer, PgWalArchiverStatus
from sentinelops.diagnostics.etcd_controlplane_analyzer import EtcdControlPlaneAnalyzer
from sentinelops.diagnostics.kafka_opensearch_deep import KafkaOpenSearchAnalyzer
from sentinelops.diagnostics.proxmox_ceph_deep import CephOsdMetric, ProxmoxCephAnalyzer
from sentinelops.diagnostics.systemd_deep_units import SystemdDeepAnalyzer
from sentinelops.diagnostics.vector_pipeline_analyzer import (
    MetricCardinalitySample,
    ObservabilityPipelineAnalyzer,
    RemoteWriteQueueStatus,
)
from sentinelops.playbooks.enterprise_catalog import ENTERPRISE_PLAYBOOKS
from sentinelops.reporting.executive_digest import ExecutiveDigestGenerator
from sentinelops.security.fstec_compliance_matrix import FSTECComplianceEvaluator


class SystemdShowBatchRequest(BaseModel):
    units_raw: List[str] = Field(default_factory=list)
    psi_memory_raw: str = ""
    psi_cpu_raw: str = ""


class BareosAuditRequest(BaseModel):
    list_jobs_raw: str
    list_volumes_raw: str = ""
    cluster_name: str = "pg-primary"
    archived_count: int = 100
    failed_count: int = 0
    replication_lag_bytes: int = 0
    rpo_max_seconds: float = 300.0


class VectorAnalyzeRequest(BaseModel):
    prometheus_metrics_text: str
    cardinality_samples: List[Dict[str, Any]] = Field(default_factory=list)
    remote_write_queues: List[Dict[str, Any]] = Field(default_factory=list)
    log_lines: List[str] = Field(default_factory=list)


class K8sTrafficAuditRequest(BaseModel):
    ingresses: List[Dict[str, Any]] = Field(default_factory=list)
    http_routes: List[Dict[str, Any]] = Field(default_factory=list)
    endpoint_slices: List[Dict[str, Any]] = Field(default_factory=list)
    cilium_bgp_peers_raw: str = ""
    coredns_servfail: float = 0.0
    coredns_noerror: float = 1000.0
    coredns_p99_ms: float = 12.0


class SLABurnRequest(BaseModel):
    services: List[Dict[str, Any]] = Field(default_factory=list)
    mttr_samples_s: List[float] = Field(default_factory=list)
    total_raw_alerts: int = 0
    deduplicated_incidents: int = 0


class FSTECMatrixRequest(BaseModel):
    facts: Dict[str, Any] = Field(default_factory=dict)
    frameworks: Optional[List[str]] = None


class PlaybookMatchRequest(BaseModel):
    symptom_text: str
    domain: str = ""


class ProxmoxCephAuditRequest(BaseModel):
    ceph_status_json: str = ""
    qm_list_raw: str = ""
    zpool_list_raw: str = ""
    host_ram_mb: int = 65536


class CausalRankRequest(BaseModel):
    observations: List[Dict[str, Any]] = Field(default_factory=list)


class KafkaOpenSearchRequest(BaseModel):
    kafka_topics_raw: str = ""
    opensearch_health_json: str = ""


class CapacityForecastRequest(BaseModel):
    resource_name: str
    points: List[List[float]] = Field(default_factory=list)
    limit_value: float = 100.0


class EtcdAuditRequest(BaseModel):
    etcd_status_json: str = "[]"
    apiserver_inflight_mutating: int = 0
    apiserver_5xx_rate: float = 0.0


def build_diagnostics_router(settings: Settings, db: Database) -> APIRouter:
    """Builds the `/api/v2` deep diagnostics & governance router."""
    router = APIRouter(prefix="/api/v2", tags=["Deep Diagnostics & Governance"])
    fstec = FSTECComplianceEvaluator()

    @router.post("/diagnostics/systemd")
    def analyze_systemd_batch(req: SystemdShowBatchRequest) -> Dict[str, Any]:
        reports = [SystemdDeepAnalyzer.parse_show_output(raw) for raw in req.units_raw]
        psi_samples = []
        if req.psi_memory_raw:
            psi_samples.append(SystemdDeepAnalyzer.parse_psi_file("memory", req.psi_memory_raw))
        if req.psi_cpu_raw:
            psi_samples.append(SystemdDeepAnalyzer.parse_psi_file("cpu", req.psi_cpu_raw))
        fleet = SystemdDeepAnalyzer.evaluate_fleet_systemd(reports, psi_samples)
        return {
            "fleet_summary": fleet,
            "units": [r.to_dict() for r in reports],
        }

    @router.post("/diagnostics/bareos")
    def analyze_bareos_dr(req: BareosAuditRequest) -> Dict[str, Any]:
        jobs = BareosDRAnalyzer.parse_list_jobs(req.list_jobs_raw)
        vols = BareosDRAnalyzer.parse_list_volumes(req.list_volumes_raw) if req.list_volumes_raw else []
        pg = PgWalArchiverStatus(
            cluster_name=req.cluster_name,
            archived_count=req.archived_count,
            failed_count=req.failed_count,
            replication_lag_bytes=req.replication_lag_bytes,
        )
        return BareosDRAnalyzer.audit_postgres_wal_dr(
            pg=pg,
            jobs=jobs,
            volumes=vols,
            rpo_max_seconds=req.rpo_max_seconds,
        )

    @router.post("/diagnostics/vector")
    def analyze_vector_pipeline(req: VectorAnalyzeRequest) -> Dict[str, Any]:
        comps = ObservabilityPipelineAnalyzer.parse_vector_internal_metrics(req.prometheus_metrics_text)
        diag = ObservabilityPipelineAnalyzer.diagnose_vector_pipeline(comps)
        card = None
        if req.cardinality_samples:
            samples = [
                MetricCardinalitySample(
                    metric_name=str(s.get("metric_name", "unknown")),
                    series_count=int(s.get("series_count", 0)),
                    top_labels=dict(s.get("top_labels") or {}),
                    ingestion_rate_samples_s=float(s.get("ingestion_rate_samples_s", 0.0)),
                )
                for s in req.cardinality_samples
            ]
            card = ObservabilityPipelineAnalyzer.analyze_cardinality_explosion(samples)
        rw = None
        if req.remote_write_queues:
            queues = [
                RemoteWriteQueueStatus(
                    remote_url=str(q.get("remote_url", "")),
                    pending_inmemory_blocks=int(q.get("pending_inmemory_blocks", 0)),
                    pending_disk_bytes=int(q.get("pending_disk_bytes", 0)),
                    retry_requests_total=int(q.get("retry_requests_total", 0)),
                    errors_total=int(q.get("errors_total", 0)),
                )
                for q in req.remote_write_queues
            ]
            rw = ObservabilityPipelineAnalyzer.evaluate_vmagent_queues(queues)
        log_storm = (
            ObservabilityPipelineAnalyzer.detect_log_storm_patterns(req.log_lines)
            if req.log_lines
            else None
        )
        return {
            "vector_pipeline": diag,
            "cardinality": card,
            "vmagent_queues": rw,
            "log_storm": log_storm,
        }

    @router.post("/diagnostics/k8s-traffic")
    def analyze_k8s_traffic(req: K8sTrafficAuditRequest) -> Dict[str, Any]:
        ep_index = K8sTrafficPathAuditor.build_endpoint_index(req.endpoint_slices)
        routes = K8sTrafficPathAuditor.audit_ingresses_and_routes(
            ingresses=req.ingresses,
            http_routes=req.http_routes,
            endpoint_index=ep_index,
        )
        bgp = None
        if req.cilium_bgp_peers_raw:
            peers = K8sTrafficPathAuditor.parse_cilium_bgp_peers_cli(req.cilium_bgp_peers_raw)
            bgp = K8sTrafficPathAuditor.audit_cilium_bgp(peers)
        dns = CoreDnsMetricsSnapshot(
            servfail_total=req.coredns_servfail,
            noerror_total=req.coredns_noerror,
            p99_latency_ms=req.coredns_p99_ms,
        ).diagnose()
        return {"routes": routes, "bgp": bgp, "coredns": dns}

    @router.post("/analytics/sla-report")
    def generate_sla_report(req: SLABurnRequest) -> Dict[str, Any]:
        sli_defs = [
            SLIServiceDefinition(
                service_name=str(s.get("service_name", "service")),
                slo_target=float(s.get("slo_target", 0.999)),
                good_events_long=float(s.get("good_events_long", 999.0)),
                total_events_long=float(s.get("total_events_long", 1000.0)),
                good_events_short=float(s.get("good_events_short", 999.0)),
                total_events_short=float(s.get("total_events_short", 1000.0)),
                good_events_month=float(s.get("good_events_month", 99990.0)),
                total_events_month=float(s.get("total_events_month", 100000.0)),
            )
            for s in req.services
        ]
        incs = db.list_incidents(limit=200)
        tokens_saved = sum(int(i.get("tokens_saved") or 0) for i in incs)
        return SLACompositorAndTracker.build_sla_report(
            services=sli_defs,
            mttr_samples_s=req.mttr_samples_s,
            total_raw_alerts=req.total_raw_alerts,
            deduplicated_incidents=req.deduplicated_incidents or len(incs),
            tokens_saved=tokens_saved,
        )

    @router.post("/analytics/composite-sla")
    def calculate_composite_sla(nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
        comp_nodes = [
            ComponentAvailabilityNode(
                name=str(n.get("name", "node")),
                unit_availability=float(n.get("unit_availability", 0.999)),
                replicas=int(n.get("replicas", 1)),
                min_required=int(n.get("min_required", 1)),
            )
            for n in nodes
        ]
        return SLACompositorAndTracker.serial_composite_sla(comp_nodes)

    @router.post("/security/fstec-matrix")
    def evaluate_fstec_matrix(req: FSTECMatrixRequest) -> Dict[str, Any]:
        default_facts = {
            "dedicated_non_root_user": bool(settings.ssh_key_path),
            "scoped_sudoers_no_wildcard": settings.read_only_strict,
            "ssh_key_only_no_root": bool(settings.ssh_key_path),
            "k8s_no_secrets_no_exec": bool(settings.k8s_token_file or settings.kubeconfig),
            "llm_pii_redaction_active": True,
            "hitl_write_gate_enabled": True,
            "container_non_root": True,
        }
        merged = {**default_facts, **req.facts}
        return fstec.evaluate(merged, frameworks=req.frameworks)

    @router.post("/playbooks/match")
    def match_enterprise_playbook(req: PlaybookMatchRequest) -> Dict[str, Any]:
        low = req.symptom_text.lower()
        scored = []
        for pb_id, pb in ENTERPRISE_PLAYBOOKS.items():
            hits = [kw for kw in pb.triggers if kw.lower() in low]
            score = len(hits) + (1 if req.domain and pb.domain == req.domain else 0)
            if hits:
                scored.append(
                    {
                        "playbook_id": pb_id,
                        "title": pb.title,
                        "domain": pb.domain,
                        "matched_triggers": hits,
                        "score": score,
                        "step_count": len(pb.steps),
                    }
                )
        scored.sort(key=lambda x: x["score"], reverse=True)
        return {"matches": scored, "count": len(scored)}

    @router.get("/reports/executive-digest")
    def get_executive_digest() -> Dict[str, Any]:
        incs = db.list_incidents(limit=100)
        return {
            "summary": ExecutiveDigestGenerator.summarize_shift(incs),
            "markdown": ExecutiveDigestGenerator.render_markdown_digest(incs),
        }

    @router.post("/diagnostics/proxmox-ceph")
    def analyze_proxmox_ceph(req: ProxmoxCephAuditRequest) -> Dict[str, Any]:
        ceph = ProxmoxCephAnalyzer.parse_ceph_status_json(req.ceph_status_json) if req.ceph_status_json else None
        vms = ProxmoxCephAnalyzer.parse_qm_list(req.qm_list_raw) if req.qm_list_raw else []
        zpools = ProxmoxCephAnalyzer.parse_zpool_list_hp(req.zpool_list_raw) if req.zpool_list_raw else []
        host_audit = ProxmoxCephAnalyzer.audit_host_overcommit(
            host_ram_mb=req.host_ram_mb,
            vms=vms,
            zfs_pools=zpools,
        )
        return {"ceph": ceph, "host_audit": host_audit, "vms": [v.to_dict() for v in vms]}

    @router.post("/analytics/causal-rank")
    def rank_causal_root(req: CausalRankRequest) -> Dict[str, Any]:
        correlator = CausalFaultCorrelator()
        obs: List[SignalObservation] = []
        for idx, item in enumerate(req.observations):
            layer_num = int(item.get("layer", 2))
            layer = InfraLayer(max(1, min(6, layer_num)))
            obs.append(
                SignalObservation(
                    signal_id=str(item.get("signal_id", f"sig-{idx}")),
                    layer=layer,
                    component=str(item.get("component", "unknown")),
                    host=str(item.get("host", "cluster")),
                    category=str(item.get("category", "unknown")),
                    severity_weight=float(item.get("severity_weight", 0.5)),
                    z_score=float(item.get("z_score", 0.0)),
                    summary=str(item.get("summary", "")),
                )
            )
        return correlator.rank_root_causes(obs)

    @router.get("/reports/audit-html")
    def get_audit_html_bundle() -> Dict[str, Any]:
        incs = db.list_incidents(limit=50)
        exporter = AuditBundleExporter()
        html_doc = exporter.build_html_report(incs)
        return {"length_bytes": len(html_doc.encode("utf-8")), "html": html_doc}

    @router.post("/diagnostics/kafka-opensearch")
    def analyze_kafka_and_opensearch(req: KafkaOpenSearchRequest) -> Dict[str, Any]:
        kafka_res = None
        if req.kafka_topics_raw:
            parts = KafkaOpenSearchAnalyzer.parse_kafka_topics_describe(req.kafka_topics_raw)
            kafka_res = KafkaOpenSearchAnalyzer.audit_kafka_cluster(parts)
        os_res = None
        if req.opensearch_health_json:
            os_res = KafkaOpenSearchAnalyzer.analyze_opensearch_health(req.opensearch_health_json)
        return {"kafka": kafka_res, "opensearch": os_res}

    @router.post("/analytics/capacity-forecast")
    def forecast_capacity(req: CapacityForecastRequest) -> Dict[str, Any]:
        pts = [(float(p[0]), float(p[1])) for p in req.points if len(p) >= 2]
        res = CapacityForecastEngine.forecast_exhaustion(
            req.resource_name, pts, limit_value=req.limit_value
        )
        return res.to_dict()

    @router.post("/diagnostics/etcd")
    def analyze_etcd_cluster(req: EtcdAuditRequest) -> Dict[str, Any]:
        members = EtcdControlPlaneAnalyzer.parse_etcdctl_status_json(req.etcd_status_json)
        return EtcdControlPlaneAnalyzer.audit_cluster(
            members,
            apiserver_inflight_mutating=req.apiserver_inflight_mutating,
            apiserver_5xx_rate=req.apiserver_5xx_rate,
        )

    return router
