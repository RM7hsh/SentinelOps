"""SentinelOps FastAPI application: SSE multi-agent stream, Chaos injection, Alertmanager webhooks, and HITL API."""

from __future__ import annotations

import asyncio
import json
import queue
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from sentinelops.analytics.anomaly import AnomalyDetector
from sentinelops.analytics.benchmarks import run_full_benchmark
from sentinelops.analytics.correlator import AlertStormCorrelator, TopologyGraph
from sentinelops.analytics.slo import SLOBurnRateCalculator
from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import SCENARIOS, ChaosLabState
from sentinelops.config import Settings
from sentinelops.core.infra_store import InfraAndChatStore
from sentinelops.db import Database
from sentinelops.integrations.nextcloud_talk import NextcloudTalkNotifier
from sentinelops.integrations.telegram_bot import TelegramHITLBot
from sentinelops.integrations.webhooks import (
    normalize_alertmanager_payload,
    normalize_grafana_payload,
    normalize_zabbix_payload,
)
from sentinelops.mcp.tools import BUILTIN_RUNBOOKS, build_mcp_registry
from sentinelops.api.diagnostics_router import build_diagnostics_router
from sentinelops.api.workspace_router import build_workspace_router
from sentinelops.security.audit_report import SecurityPostureReporter

STATIC_DIR = Path(__file__).resolve().parent / "static"


class CreateIncidentRequest(BaseModel):
    title: str
    description: str = ""
    target_host: str = ""
    severity: str = "high"
    auto_investigate: bool = True
    org_id: str = "org-default"
    selected_agents: List[str] = []


class ChaosInjectRequest(BaseModel):
    scenario: str


class ApprovalDecisionRequest(BaseModel):
    approved: bool
    decided_by: str = "web-operator"


class TelemetryQueryRequest(BaseModel):
    query: str
    target_host: str = ""
    limit: int = 25


def _probe_http(url: str) -> bool:
    if not url:
        return False
    try:
        with httpx.Client(timeout=2.0, verify=False) as client:
            resp = client.get(url)
            return resp.status_code < 500
    except Exception:
        return False


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or Settings()
    db = Database(cfg.db_path)
    store = InfraAndChatStore(db, cfg)
    chaos = ChaosLabState()
    registry = build_mcp_registry(cfg, db, chaos)
    tg_bot = TelegramHITLBot(
        cfg.telegram_bot_token,
        cfg.telegram_chat_id,
        api_base=cfg.telegram_api_base,
        proxy_url=cfg.telegram_proxy,
        connect_ip=cfg.telegram_connect_ip,
    )
    nc_talk = NextcloudTalkNotifier(cfg.nextcloud_talk_webhook)
    topology = TopologyGraph()
    correlator = AlertStormCorrelator(topology)
    orchestrator = SentinelOrchestrator(cfg, db, chaos, registry, notifier=tg_bot)

    def _tg_command_handler(cmd_text: str, _chat_id: str) -> str:
        low = cmd_text.strip()
        if low.startswith("/health"):
            return f"🛡️ *SentinelOps Health*\n`{json.dumps(cfg.as_safe_summary(), ensure_ascii=False)}`"
        if low.startswith("/alerts"):
            al = registry.call_tool("get_active_alerts", {}, actor="TelegramBot")
            return f"📡 *Активные алерты:*\n`{json.dumps(al['data'], ensure_ascii=False)[:1800]}`"
        if low.startswith("/investigate "):
            title = low[len("/investigate ") :].strip()
            inc = db.create_incident(title=title, source="telegram")
            out = orchestrator.run_investigation(inc["id"])
            return f"🔍 *RCA ({int(out['confidence']*100)}%):*\n{out.get('rca_markdown', '')[:1800]}"
        return "Доступные команды: `/health`, `/alerts`, `/investigate <описание>`"

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if tg_bot.enabled:
            tg_bot.start_polling(
                lambda appr_id, ok, actor: orchestrator.process_approval(appr_id, ok, decided_by=actor),
                command_handler=_tg_command_handler,
            )
        try:
            yield
        finally:
            tg_bot.stop()

    app = FastAPI(title="SentinelOps Multi-Agent SRE Platform", version="1.0.0", lifespan=lifespan)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.state.settings = cfg
    app.state.db = db
    app.state.chaos = chaos
    app.state.registry = registry
    app.state.orchestrator = orchestrator
    app.state.tg_bot = tg_bot

    @app.get("/", response_class=HTMLResponse)
    def serve_ui() -> HTMLResponse:
        index_file = STATIC_DIR / "index.html"
        return HTMLResponse(index_file.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "config": cfg.as_safe_summary(),
            "probes": {
                "victoriametrics": _probe_http(f"{cfg.vm_url}/health") if cfg.vm_url else False,
                "victorialogs": _probe_http(f"{cfg.vlogs_url}/health") if cfg.vlogs_url else False,
                "alertmanager": _probe_http(f"{cfg.alertmanager_url}/-/ready") if cfg.alertmanager_url else False,
                "telegram_hitl": tg_bot.enabled,
            },
            "active_chaos_faults": chaos.active_faults,
            "available_scenarios": [
                {"key": k, "title": s.title, "target_host": s.target_host, "severity": s.severity}
                for k, s in SCENARIOS.items()
            ],
        }

    @app.get("/api/incidents")
    def list_incidents() -> Dict[str, Any]:
        return {"incidents": db.list_incidents(), "pending_approvals": db.list_pending_approvals()}

    @app.post("/api/incidents")
    def create_incident(req: CreateIncidentRequest) -> Dict[str, Any]:
        infra_ctx = store.build_agent_context_summary(target_host=req.target_host, org_id=req.org_id)
        desc = f"{req.description}\n\n[Org Infrastructure Context]\n{infra_ctx}".strip() if infra_ctx else req.description
        inc = db.create_incident(
            title=req.title,
            description=desc,
            target_host=req.target_host,
            severity=req.severity,
            source="manual",
            org_id=req.org_id,
            selected_agents=req.selected_agents,
        )
        if req.auto_investigate:
            inc = orchestrator.run_investigation(inc["id"])
        return {"incident": inc}

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str) -> Dict[str, Any]:
        inc = db.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"incident": inc}

    @app.delete("/api/incidents/{incident_id}")
    def delete_incident(incident_id: str) -> Dict[str, Any]:
        deleted = db.delete_incident(incident_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {"deleted": True, "id": incident_id}

    @app.get("/api/incidents/{incident_id}/stream")
    async def stream_investigation(incident_id: str) -> StreamingResponse:
        inc = db.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")

        q: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue()

        def listener(event_name: str, payload: Dict[str, Any]) -> None:
            q.put({"event": event_name, "data": payload})

        def worker() -> None:
            try:
                orchestrator.run_investigation(incident_id, listener=listener)
            except Exception as exc:
                q.put({"event": "error", "data": {"message": str(exc)}})
            finally:
                q.put(None)

        threading.Thread(target=worker, daemon=True).start()

        async def event_gen():
            yield f"event: init\ndata: {json.dumps({'incident_id': incident_id})}\n\n"
            while True:
                try:
                    item = q.get_nowait()
                except queue.Empty:
                    await asyncio.sleep(0.1)
                    continue
                if item is None:
                    break
                yield f"event: {item['event']}\ndata: {json.dumps(item['data'], ensure_ascii=False)}\n\n"

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    @app.post("/api/chaos/inject")
    def inject_chaos(req: ChaosInjectRequest) -> Dict[str, Any]:
        try:
            sc = chaos.inject(req.scenario)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        inc = db.create_incident(
            title=sc.title,
            description=sc.alert_summary,
            target_host=sc.target_host,
            severity=sc.severity,
            domain=sc.domain,
            source="chaos-lab",
        )
        return {"scenario": sc.key, "incident": inc}

    @app.post("/api/approvals/{approval_id}/decide")
    def decide_approval(approval_id: str, req: ApprovalDecisionRequest) -> Dict[str, Any]:
        try:
            return orchestrator.process_approval(approval_id, req.approved, decided_by=req.decided_by)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post("/api/webhooks/alertmanager")
    async def alertmanager_webhook(request: Request) -> Dict[str, Any]:
        payload = await request.json()
        normalized = normalize_alertmanager_payload(payload)
        created: List[str] = []
        for al in normalized[:5]:
            inc = db.create_incident(
                title=al.title,
                description=al.description,
                target_host=al.target_host,
                severity=al.severity,
                source=al.source,
            )
            out = orchestrator.run_investigation(inc["id"])
            if nc_talk.enabled:
                nc_talk.send_alert_summary(out, out.get("rca_markdown", "")[:400], float(out.get("confidence", 0.8)))
            created.append(inc["id"])
        return {"ingested": len(created), "incident_ids": created}

    @app.post("/api/webhooks/zabbix")
    async def zabbix_webhook(request: Request) -> Dict[str, Any]:
        payload = await request.json()
        normalized = normalize_zabbix_payload(payload)
        created: List[str] = []
        for al in normalized[:5]:
            inc = db.create_incident(al.title, al.description, target_host=al.target_host, severity=al.severity, source="zabbix")
            orchestrator.run_investigation(inc["id"])
            created.append(inc["id"])
        return {"ingested": len(created), "incident_ids": created}

    @app.post("/api/webhooks/grafana")
    async def grafana_webhook(request: Request) -> Dict[str, Any]:
        payload = await request.json()
        normalized = normalize_grafana_payload(payload)
        created: List[str] = []
        for al in normalized[:5]:
            inc = db.create_incident(al.title, al.description, target_host=al.target_host, severity=al.severity, source="grafana")
            orchestrator.run_investigation(inc["id"])
            created.append(inc["id"])
        return {"ingested": len(created), "incident_ids": created}

    @app.get("/api/topology")
    def get_topology() -> Dict[str, Any]:
        fault_hosts = set(chaos.active_faults.keys())
        return {
            "edges": [{"source": e.source, "target": e.target, "relation": e.relation} for e in topology.edges],
            "mermaid": topology.to_mermaid(fault_hosts),
            "active_fault_hosts": sorted(fault_hosts),
        }

    @app.post("/api/analytics/correlate")
    async def correlate_endpoint(request: Request) -> Dict[str, Any]:
        body = await request.json()
        alerts = body.get("alerts") or []
        clusters = correlator.correlate(alerts)
        return {
            "clusters": [
                {
                    "cluster_id": c.cluster_id,
                    "root_candidate": c.root_candidate,
                    "primary_host": c.primary_host,
                    "blast_radius_score": c.blast_radius_score,
                    "noise_reduction_pct": c.noise_reduction_pct,
                    "alert_count": len(c.alerts),
                }
                for c in clusters
            ]
        }

    @app.post("/api/analytics/slo")
    async def slo_endpoint(request: Request) -> Dict[str, Any]:
        body = await request.json()
        rep = SLOBurnRateCalculator.evaluate(
            service=str(body.get("service", "telemetry-api")),
            error_rate_5m=float(body.get("error_rate_5m", 0.0)),
            error_rate_1h=float(body.get("error_rate_1h", 0.0)),
            slo_target=float(body.get("slo_target", 0.999)),
        )
        return SLOBurnRateCalculator.to_dict(rep)

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> PlainTextResponse:
        incs = db.list_incidents(limit=500)
        resolved = sum(1 for i in incs if i["status"] == "resolved")
        awaiting = sum(1 for i in incs if i["status"] == "awaiting_approval")
        saved_tok = sum(int(i.get("tokens_saved") or 0) for i in incs)
        redacted = sum(int(i.get("secrets_redacted") or 0) for i in incs)
        lines = [
            "# HELP sentinelops_incidents_total Total incidents processed by status",
            "# TYPE sentinelops_incidents_total gauge",
            f'sentinelops_incidents_total{{status="resolved"}} {resolved}',
            f'sentinelops_incidents_total{{status="awaiting_approval"}} {awaiting}',
            f'sentinelops_incidents_total{{status="all"}} {len(incs)}',
            "# HELP sentinelops_tokens_saved_total Cumulative LLM prompt tokens saved via domain scoping",
            "# TYPE sentinelops_tokens_saved_total counter",
            f"sentinelops_tokens_saved_total {saved_tok}",
            "# HELP sentinelops_secrets_redacted_total Total secrets scrubbed prior to LLM context",
            "# TYPE sentinelops_secrets_redacted_total counter",
            f"sentinelops_secrets_redacted_total {redacted}",
            f"sentinelops_active_chaos_faults {len(chaos.active_faults)}",
        ]
        return PlainTextResponse("\n".join(lines) + "\n")

    @app.post("/api/telemetry/promql")
    def run_promql(req: TelemetryQueryRequest) -> Dict[str, Any]:
        return registry.call_tool(
            "query_metrics",
            {"query": req.query, "target_host": req.target_host},
            actor="WebConsole",
        )

    @app.post("/api/telemetry/logsql")
    def run_logsql(req: TelemetryQueryRequest) -> Dict[str, Any]:
        return registry.call_tool(
            "query_logs",
            {"query": req.query, "target_host": req.target_host, "limit": req.limit},
            actor="WebConsole",
        )

    @app.get("/api/runbooks")
    def list_runbooks() -> Dict[str, Any]:
        return {"runbooks": [{"id": k, **v} for k, v in BUILTIN_RUNBOOKS.items()]}

    @app.get("/api/security/posture")
    def security_posture() -> Dict[str, Any]:
        return SecurityPostureReporter.build_posture_report(
            ssh_hardened=bool(cfg.ssh_key_path),
            k8s_rbac_scoped=bool(cfg.k8s_token_file or cfg.kubeconfig),
            read_only_strict=cfg.read_only_strict,
        )

    @app.post("/api/analytics/anomaly")
    async def anomaly_endpoint(request: Request) -> Dict[str, Any]:
        body = await request.json()
        values = body.get("values") or [22.0, 22.5, 21.9, 23.1, 22.8, 95.2]
        det = AnomalyDetector()
        pts = [(float(i * 60), float(v)) for i, v in enumerate(values)]
        res = det.detect_series(pts)
        return {
            "samples": len(res),
            "points": [{"index": p.index, "value": p.value, "ewma": p.ewma, "z_score": p.z_score, "is_anomaly": p.is_anomaly, "severity": p.severity} for p in res],
        }

    @app.post("/api/benchmarks")
    async def benchmarks_endpoint(request: Request) -> Dict[str, Any]:
        mode = "replay"
        try:
            body = await request.json()
            if isinstance(body, dict) and body.get("mode") in ("replay", "opencode"):
                mode = str(body["mode"])
        except Exception:
            pass
        return run_full_benchmark("/tmp/sentinel_web_bench.db", mode=mode, llm_model=cfg.llm_model)

    @app.get("/api/audit")
    def get_audit() -> Dict[str, Any]:
        return {"audit": db.list_audit(limit=80)}

    @app.post("/api/mcp/rpc")
    async def mcp_rpc(request: Request) -> Dict[str, Any]:
        body = await request.json()
        res = registry.handle_jsonrpc(body)
        return res or {"ok": True}

    app.include_router(build_diagnostics_router(cfg, db))
    app.include_router(build_workspace_router(cfg, db, store, registry, orchestrator, tg_bot))

    return app


app = create_app()


def main() -> None:
    import uvicorn

    cfg = Settings()
    uvicorn.run(app, host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    main()
