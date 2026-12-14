"""FastAPI v3 Workspace Router: Multi-Org Infra CMDB/VLANs, Integrations & Keys Manager, and ChatGPT-style SRE Chat."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.config import Settings
from sentinelops.core.infra_store import InfraAndChatStore
from sentinelops.db import Database
from sentinelops.integrations.telegram_bot import TelegramHITLBot
from sentinelops.mcp.protocol import MCPRegistry


class CreateOrgRequest(BaseModel):
    name: str
    description: str = ""


class UpsertAssetRequest(BaseModel):
    id: Optional[str] = None
    org_id: str = "org-default"
    kind: str = "server"  # cluster | server | subnet | service | network_device
    name: str
    address: str = ""
    cidr: str = ""
    vlan_id: str = ""
    parent_cluster: str = ""
    os_platform: str = ""
    role: str = ""
    status: str = "active"
    dependencies: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class UpdateIntegrationRequest(BaseModel):
    endpoint_url: Optional[str] = None
    username: Optional[str] = None
    secret_value: Optional[str] = None
    enabled: Optional[bool] = None
    extra: Optional[Dict[str, Any]] = None


class CreateThreadRequest(BaseModel):
    title: str = "Новый SRE-чат"
    org_id: str = "org-default"
    target_host: str = ""
    selected_agents: List[str] = Field(default_factory=list)


class SendChatRequest(BaseModel):
    message: str
    target_host: str = ""
    org_id: str = "org-default"
    selected_agents: List[str] = Field(default_factory=list)
    stream_async: bool = True


def build_workspace_router(
    settings: Settings,
    db: Database,
    store: InfraAndChatStore,
    registry: MCPRegistry,
    orchestrator: SentinelOrchestrator,
    tg_bot: TelegramHITLBot,
) -> APIRouter:
    """Builds `/api/v3` workspace routes for Infra CMDB, Integrations Manager, and Multi-Turn Chat."""
    router = APIRouter(prefix="/api/v3", tags=["Workspace v3 (Chat, Infra Map, Integrations)"])

    # === Organizations & Infrastructure Knowledge Graph ===

    @router.get("/orgs")
    def list_orgs() -> Dict[str, Any]:
        return {"organizations": store.list_organizations()}

    @router.post("/orgs")
    def create_org(req: CreateOrgRequest) -> Dict[str, Any]:
        if not req.name.strip():
            raise HTTPException(status_code=400, detail="Organization name required")
        org = store.create_organization(req.name.strip(), req.description.strip())
        db.log_audit("WebConsole", f"org:create:{org['name']}", "ALLOW", f"Created org {org['id']}")
        return {"organization": org}

    @router.get("/infra/assets")
    def list_infra_assets(org_id: str = "org-default", kind: Optional[str] = None) -> Dict[str, Any]:
        store.deduplicate_assets(org_id=org_id)
        assets = store.list_assets(org_id=org_id, kind=kind)
        return {
            "org_id": org_id,
            "count": len(assets),
            "assets": assets,
            "agent_context_preview": store.build_agent_context_summary(org_id=org_id),
        }

    @router.post("/infra/assets")
    def upsert_infra_asset(req: UpsertAssetRequest) -> Dict[str, Any]:
        if not req.name.strip():
            raise HTTPException(status_code=400, detail="Asset name required")
        saved = store.upsert_asset(req.model_dump())
        db.log_audit("WebConsole", f"infra:upsert:{saved['kind']}:{saved['name']}", "ALLOW", f"CIDR={saved['cidr']} VLAN={saved['vlan_id']}")
        return {"asset": saved}

    @router.delete("/infra/assets/{asset_id}")
    def delete_infra_asset(asset_id: str) -> Dict[str, Any]:
        ok = store.delete_asset(asset_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Asset not found")
        return {"deleted": True, "id": asset_id}

    @router.post("/infra/discover")
    def discover_live_assets(org_id: str = "org-default") -> Dict[str, Any]:
        """Auto-discovers hosts/nodes from live VictoriaMetrics `up` targets and Kubernetes API into CMDB (deduplicated)."""
        from sentinelops.mcp.tools import resolve_lab_ssh_host

        store.deduplicate_assets(org_id=org_id)
        discovered = 0
        seen_ips = set()
        # 1. Discover Prometheus/VictoriaMetrics targets
        vm_res = registry.call_tool("query_metrics", {"query": "up"}, actor="InfraDiscovery")
        for row in (vm_res.get("data") or {}).get("results") or []:
            metric = row.get("metric") or {}
            inst = str(metric.get("instance", ""))
            raw_host = str(metric.get("instance_host") or inst.split(":")[0] or "").strip()
            job = str(metric.get("job") or "exporter")
            role = str(metric.get("role") or job)
            if not raw_host or raw_host in ("localhost", "127.0.0.1"):
                continue
            ip_guess = inst.split(":")[0] if ":" in inst else raw_host
            resolved_ip, canon_name, _ = resolve_lab_ssh_host(ip_guess, [])
            if resolved_ip in seen_ips:
                continue
            seen_ips.add(resolved_ip)
            cidr = ".".join(resolved_ip.split(".")[:3]) + ".0/24" if resolved_ip.count(".") == 3 else ""
            store.upsert_asset(
                {
                    "id": f"ast-disc-{canon_name.replace('.', '-')}",
                    "org_id": org_id,
                    "kind": "server",
                    "name": f"{canon_name}.lab.rm.se" if cidr == "192.168.77.0/24" and not canon_name.endswith(".se") else canon_name,
                    "address": resolved_ip,
                    "cidr": cidr,
                    "vlan_id": "777" if cidr.startswith("192.168.77") else "auto",
                    "parent_cluster": "Observability Core" if "obs" in canon_name else "Discovered Targets",
                    "os_platform": "Linux / Exporter",
                    "role": f"Auto-discovered ({role}, job={job})",
                    "status": "active",
                }
            )
            discovered += 1

        # 2. Discover Kubernetes cluster nodes if reachable
        k8s_res = registry.call_tool("inspect_kubernetes", {"args": ["get", "nodes"]}, actor="InfraDiscovery")
        for it in (k8s_res.get("data") or {}).get("items") or []:
            node_name = str(it.get("name") or "").strip()
            if not node_name:
                continue
            resolved_ip, canon_name, _ = resolve_lab_ssh_host(node_name, [])
            if resolved_ip in seen_ips:
                continue
            seen_ips.add(resolved_ip)
            store.upsert_asset(
                {
                    "id": f"ast-k8s-{canon_name.replace('.', '-')}",
                    "org_id": org_id,
                    "kind": "server",
                    "name": f"{canon_name}.lab.rm.se" if not canon_name.endswith(".se") else canon_name,
                    "address": resolved_ip,
                    "cidr": "192.168.77.0/24",
                    "vlan_id": "777",
                    "parent_cluster": "k8s-prod-v1.37",
                    "os_platform": "Kubernetes Node",
                    "role": f"K8s Status: {it.get('phase') or 'Ready'}",
                    "status": "active" if str(it.get("phase", "")).lower() in ("ready", "active", "") else "degraded",
                }
            )
            discovered += 1

        store.deduplicate_assets(org_id=org_id)
        return {"discovered": discovered, "assets": store.list_assets(org_id=org_id)}

    # === Integrations & Runtime Credentials Hub ===

    @router.get("/integrations")
    def get_integrations() -> Dict[str, Any]:
        return {"integrations": store.list_integrations_safe()}

    @router.put("/integrations/{key}")
    def save_integration(key: str, req: UpdateIntegrationRequest) -> Dict[str, Any]:
        updated = store.update_integration(
            key=key,
            endpoint_url=req.endpoint_url,
            username=req.username,
            secret_value=req.secret_value,
            enabled=req.enabled,
            extra=req.extra,
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"Integration '{key}' not found")
        # Hot-sync Telegram runtime object when telegram config updated
        if key == "telegram":
            tg_bot.bot_token = settings.telegram_bot_token
            tg_bot.chat_id = settings.telegram_chat_id
            tg_bot.connect_ip = settings.telegram_connect_ip
            tg_bot.api_base = settings.telegram_api_base
        db.log_audit("WebConsole", f"integration:update:{key}", "ALLOW", f"url={updated['endpoint_url']} enabled={updated['enabled']}")
        return {"integration": updated}

    @router.post("/integrations/{key}/test")
    def test_integration(key: str) -> Dict[str, Any]:
        items = {i["key"]: i for i in store.list_integrations_safe()}
        if key not in items:
            raise HTTPException(status_code=404, detail="Integration not found")
        t0 = time.perf_counter()
        ok = False
        detail = "Not configured"
        try:
            if key == "victoriametrics" and settings.vm_url:
                with httpx.Client(timeout=3.0, verify=False) as c:
                    r = c.get(f"{settings.vm_url}/api/v1/query", params={"query": "up"})
                    ok = r.status_code == 200
                    detail = f"HTTP {r.status_code} (metrics reachable)"
            elif key == "victorialogs" and settings.vlogs_url:
                with httpx.Client(timeout=3.0, verify=False) as c:
                    r = c.get(f"{settings.vlogs_url}/health")
                    ok = r.status_code < 400
                    detail = f"HTTP {r.status_code} (logs reachable)"
            elif key == "alertmanager" and settings.alertmanager_url:
                with httpx.Client(timeout=3.0, verify=False) as c:
                    r = c.get(f"{settings.alertmanager_url}/api/v2/alerts")
                    ok = r.status_code == 200
                    detail = f"HTTP {r.status_code}, active_alerts={len(r.json()) if ok else 0}"
            elif key == "zabbix" and settings.zabbix_url:
                res = registry.call_tool("query_zabbix_problems", {"limit": 5}, actor="IntegrationProbe")
                ok = bool(res.get("ok"))
                detail = f"Zabbix probe via {settings.zabbix_url}: {res.get('data', {}).get('source', 'checked')}"
            elif key == "netbox" and settings.netbox_url:
                res = registry.call_tool("lookup_netbox", {"query": "k8s"}, actor="IntegrationProbe")
                ok = bool(res.get("ok"))
                detail = f"NetBox API queried ({settings.netbox_url})"
            elif key == "kubernetes":
                res = registry.call_tool("inspect_kubernetes", {"args": ["get", "nodes"]}, actor="IntegrationProbe")
                ok = bool(res.get("ok"))
                detail = "Kubernetes Read-Only API OK" if ok else "Kube API unreachable"
            elif key == "ssh_ro":
                host = settings.ssh_allowed_hosts[0] if settings.ssh_allowed_hosts else "obs-01"
                res = registry.call_tool("run_ssh_readonly", {"host": host, "command": "uptime"}, actor="IntegrationProbe")
                ok = bool(res.get("ok"))
                detail = f"SSH sentinel-ro@{host} checked ({res.get('data', {}).get('source', 'ro')})"
            elif key == "telegram":
                me = tg_bot.get_me()
                ok = bool(me)
                detail = f"Connected @{me.get('username')}" if me else "Telegram Bot API unreachable"
            elif key == "llm":
                ok = bool(settings.llm_model)
                detail = f"Provider={settings.llm_provider}, Model={settings.llm_model}"
        except Exception as exc:
            ok = False
            detail = str(exc)[:180]
        dur_ms = int((time.perf_counter() - t0) * 1000)
        store.record_probe_result(key, ok, f"{detail} ({dur_ms} ms)")
        return {"key": key, "ok": ok, "duration_ms": dur_ms, "detail": detail}

    # === Multi-Turn ChatGPT/Claude SRE Conversation API ===

    @router.get("/chat/threads")
    def list_chat_threads() -> Dict[str, Any]:
        return {"threads": store.list_chat_threads()}

    @router.post("/chat/threads")
    def create_chat_thread(req: CreateThreadRequest) -> Dict[str, Any]:
        th = store.create_chat_thread(
            title=req.title,
            org_id=req.org_id,
            target_host=req.target_host,
            selected_agents=req.selected_agents,
        )
        return {"thread": th}

    @router.get("/chat/threads/{thread_id}")
    def get_chat_thread(thread_id: str) -> Dict[str, Any]:
        th = store.get_chat_thread(thread_id)
        if not th:
            raise HTTPException(status_code=404, detail="Chat thread not found")
        return {"thread": th}

    @router.delete("/chat/threads/{thread_id}")
    def delete_chat_thread(thread_id: str) -> Dict[str, Any]:
        if not store.delete_chat_thread(thread_id):
            raise HTTPException(status_code=404, detail="Chat thread not found")
        return {"deleted": True, "id": thread_id}

    @router.post("/chat/threads/{thread_id}/send")
    def send_chat_message(thread_id: str, req: SendChatRequest) -> Dict[str, Any]:
        th = store.get_chat_thread(thread_id)
        if not th:
            raise HTTPException(status_code=404, detail="Chat thread not found")
        msg_text = req.message.strip()
        if not msg_text:
            raise HTTPException(status_code=400, detail="Empty message")

        user_msg = store.add_chat_message(
            thread_id=thread_id,
            role="user",
            content=msg_text,
            selected_agents=req.selected_agents,
        )
        infra_ctx = store.build_agent_context_summary(target_host=req.target_host, org_id=req.org_id)
        full_desc = f"{msg_text}\n\n[Org Infrastructure Context]\n{infra_ctx}" if infra_ctx else msg_text

        inc = db.create_incident(
            title=msg_text[:120],
            description=full_desc,
            target_host=req.target_host,
            severity="medium",
            source="ai-chat",
            org_id=req.org_id,
            selected_agents=req.selected_agents,
        )
        # Update thread title if this was the first message
        if len(th.get("messages") or []) == 0:
            with db.connect() as conn:
                conn.execute("UPDATE chat_threads SET title = ? WHERE id = ?", (msg_text[:80], thread_id))

        if req.stream_async:
            return {
                "thread_id": thread_id,
                "user_message": user_msg,
                "incident": inc,
                "stream_url": f"/api/incidents/{inc['id']}/stream",
            }

        completed_inc = orchestrator.run_investigation(inc["id"])
        meta_detail: Dict[str, Any] = {}
        for s in (completed_inc.get("steps") or []):
            if s.get("agent_name") == "CausalCorrelatorAgent" and isinstance(s.get("detail"), dict):
                meta_detail = s["detail"]
        assistant_msg = store.add_chat_message(
            thread_id=thread_id,
            role="assistant",
            content=completed_inc.get("rca_markdown") or "Расследование завершено.",
            incident_id=inc["id"],
            selected_agents=req.selected_agents,
            next_actions=meta_detail.get("next_actions") or [],
            tokens_saved=int(completed_inc.get("tokens_saved") or 0),
            tokens_used=int(completed_inc.get("tokens_used") or 0),
            agent_tokens=meta_detail.get("agent_tokens") or {},
        )
        return {
            "thread_id": thread_id,
            "user_message": user_msg,
            "assistant_message": assistant_msg,
            "incident": completed_inc,
            "thread": store.get_chat_thread(thread_id),
        }

    @router.post("/chat/threads/{thread_id}/finalize")
    def finalize_chat_message(thread_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        inc_id = str(payload.get("incident_id") or "")
        inc = db.get_incident(inc_id)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        th = store.get_chat_thread(thread_id)
        if not th:
            raise HTTPException(status_code=404, detail="Chat thread not found")
        if any(m.get("incident_id") == inc_id and m.get("role") == "assistant" for m in th.get("messages") or []):
            return {"thread": th, "already_saved": True}

        tool_calls = [
            {"agent": s.get("agent_name"), "title": s.get("title"), "type": s.get("step_type"), "duration_ms": s.get("duration_ms", 0)}
            for s in (inc.get("steps") or [])
        ]
        next_actions: List[Dict[str, Any]] = []
        agent_tokens: Dict[str, Any] = {}
        for s in (inc.get("steps") or []):
            if s.get("agent_name") == "CausalCorrelatorAgent" and isinstance(s.get("detail"), dict):
                if isinstance(s["detail"].get("next_actions"), list):
                    next_actions = s["detail"]["next_actions"]
                if isinstance(s["detail"].get("agent_tokens"), dict):
                    agent_tokens = s["detail"]["agent_tokens"]
        msg = store.add_chat_message(
            thread_id=thread_id,
            role="assistant",
            content=inc.get("rca_markdown") or "Расследование завершено.",
            incident_id=inc_id,
            tool_calls=tool_calls,
            next_actions=next_actions,
            tokens_saved=int(inc.get("tokens_saved") or 0),
            tokens_used=int(inc.get("tokens_used") or 0),
            agent_tokens=agent_tokens,
        )
        return {"message": msg, "thread": store.get_chat_thread(thread_id)}

    return router
