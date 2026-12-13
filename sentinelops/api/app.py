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
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import SCENARIOS, ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.integrations.telegram_bot import TelegramHITLBot
from sentinelops.mcp.tools import build_mcp_registry

STATIC_DIR = Path(__file__).resolve().parent / "static"


class CreateIncidentRequest(BaseModel):
    title: str
    description: str = ""
    target_host: str = ""
    severity: str = "high"
    auto_investigate: bool = True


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
    chaos = ChaosLabState()
    registry = build_mcp_registry(cfg, db, chaos)
    tg_bot = TelegramHITLBot(cfg.telegram_bot_token, cfg.telegram_chat_id)
    orchestrator = SentinelOrchestrator(cfg, db, chaos, registry, notifier=tg_bot)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if tg_bot.enabled:
            tg_bot.start_polling(
                lambda appr_id, ok, actor: orchestrator.process_approval(appr_id, ok, decided_by=actor)
            )
        try:
            yield
        finally:
            tg_bot.stop()

    app = FastAPI(title="SentinelOps Multi-Agent SRE Platform", version="1.0.0", lifespan=lifespan)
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
        inc = db.create_incident(
            title=req.title,
            description=req.description,
            target_host=req.target_host,
            severity=req.severity,
            source="manual",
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
        alerts: List[Dict[str, Any]] = payload.get("alerts") or []
        created: List[str] = []
        for al in alerts[:5]:
            if al.get("status") == "resolved":
                continue
            labels = al.get("labels") or {}
            ann = al.get("annotations") or {}
            title = labels.get("alertname", "Alertmanager Firing Alert")
            host = labels.get("instance") or labels.get("node") or labels.get("pod") or ""
            severity = labels.get("severity", "high")
            desc = ann.get("summary") or ann.get("description") or json.dumps(labels, ensure_ascii=False)
            inc = db.create_incident(
                title=title,
                description=desc,
                target_host=host,
                severity=severity,
                source="alertmanager",
            )
            orchestrator.run_investigation(inc["id"])
            created.append(inc["id"])
        return {"ingested": len(created), "incident_ids": created}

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

    @app.get("/api/audit")
    def get_audit() -> Dict[str, Any]:
        return {"audit": db.list_audit(limit=80)}

    @app.post("/api/mcp/rpc")
    async def mcp_rpc(request: Request) -> Dict[str, Any]:
        body = await request.json()
        res = registry.handle_jsonrpc(body)
        return res or {"ok": True}

    return app


app = create_app()


def main() -> None:
    import uvicorn

    cfg = Settings()
    uvicorn.run(app, host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    main()
