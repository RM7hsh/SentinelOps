"""Multi-Organization Infrastructure Knowledge Base, Integrations Store, and SRE Chat Persistence."""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional

from sentinelops.config import Settings
from sentinelops.db import Database, utc_now_iso


class InfraAndChatStore:
    """Manages multi-tenant infra CMDB (Clusters/Servers/VLANs/Subnets), Integrations, and Chat Threads."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.seed_defaults_if_empty()
        self.sync_env_integrations_into_db()

    def seed_defaults_if_empty(self) -> None:
        """Seeds a clean starter infrastructure topology & organization if empty (multi-org ready)."""
        with self.db.connect() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM infra_organizations").fetchone()[0]
            if cnt == 0:
                now = utc_now_iso()
                conn.execute(
                    "INSERT INTO infra_organizations (id, name, slug, description, created_at) VALUES (?, ?, ?, ?, ?)",
                    (
                        "org-default",
                        "RM Cloud Lab (lab.rm.se)",
                        "rm-cloud-lab",
                        "Эталонный гибридный контур: Kubernetes v1.37.3 (Cilium + Ceph), VictoriaMetrics, Zabbix и Linux ВМ",
                        now,
                    ),
                )
                seed_assets = [
                    # Subnets & VLANs
                    ("ast-vlan-777", "org-default", "subnet", "VLAN 777 — Cloud & K8s Production", "192.168.77.1", "192.168.77.0/24", "777", "lab-core", "Cisco/MikroTik L3", "Основной сегмент K8s, VictoriaMetrics, Edge HAProxy", "active", ["ast-cl-k8s"], {"gateway": "192.168.77.1", "dns": "192.168.77.236"}),
                    ("ast-vlan-26", "org-default", "subnet", "VLAN 26 — Infrastructure Services", "192.168.26.1", "192.168.26.0/24", "26", "lab-core", "Switch L2/L3", "Служебные сервисы, Wiki, SMB и администрирование", "active", [], {"gateway": "192.168.26.1"}),
                    ("ast-cidr-pod", "org-default", "subnet", "Cilium eBPF Pod Overlay", "10.244.0.1", "10.244.0.0/16", "ebpf", "k8s-prod-v1.37", "Cilium CNI", "Внутренняя сеть подов Kubernetes без kube-proxy", "active", [], {"mtu": 1500}),
                    # Clusters
                    ("ast-cl-k8s", "org-default", "cluster", "k8s-prod-v1.37", "192.168.77.232:6443", "192.168.77.0/24", "777", "", "Kubernetes v1.37.3 + Cilium", "6-нодовый HA кластер + Rook-Ceph + CNPG PostgreSQL", "active", ["ast-srv-obs01", "ast-srv-core01"], {"cp_nodes": 3, "worker_nodes": 3}),
                    ("ast-cl-obs", "org-default", "cluster", "Observability Core", "192.168.77.239", "192.168.77.0/24", "777", "", "Docker Compose + VictoriaStack", "Ядро телеметрии: VictoriaMetrics, VictoriaLogs, Alertmanager, Grafana", "active", [], {"targets": 55}),
                    # Servers & Nodes
                    ("ast-srv-sentinel01", "org-default", "server", "sentinel-01", "192.168.77.248", "192.168.77.0/24", "777", "Observability Core", "Ubuntu 24.04 (4 vCPU / 8 GB)", "Control Plane AI-агентов SentinelOps (:8088)", "active", ["ast-srv-obs01", "ast-cl-k8s"], {"vmid": 9108}),
                    ("ast-srv-obs01", "org-default", "server", "obs-01.lab.rm.se", "192.168.77.239", "192.168.77.0/24", "777", "Observability Core", "Ubuntu 24.04 LTS", "VictoriaMetrics :8428, VictoriaLogs :9428, Grafana :3000, AM :9093", "active", [], {"ssh_user": "sentinel-ro"}),
                    ("ast-srv-core01", "org-default", "server", "core-01.lab.rm.se", "192.168.77.236", "192.168.77.0/24", "777", "k8s-prod-v1.37", "Ubuntu 24.04 LTS", "CoreDNS :53, OpenBao PKI :8200, etcd :2379", "active", [], {"ssh_user": "sentinel-ro"}),
                    ("ast-srv-kw01", "org-default", "server", "k8s-w-01.lab.rm.se", "192.168.77.245", "192.168.77.0/24", "777", "k8s-prod-v1.37", "Ubuntu 24.04 LTS", "K8s Worker 1 + Rook-Ceph OSD + Valkey", "active", ["ast-cl-k8s"], {"ssh_user": "sentinel-ro"}),
                    ("ast-srv-kw02", "org-default", "server", "k8s-w-02.lab.rm.se", "192.168.77.246", "192.168.77.0/24", "777", "k8s-prod-v1.37", "Ubuntu 24.04 LTS", "K8s Worker 2 + Rook-Ceph OSD + telemetry-api", "active", ["ast-cl-k8s"], {"ssh_user": "sentinel-ro"}),
                    ("ast-srv-kw03", "org-default", "server", "k8s-w-03.lab.rm.se", "192.168.77.247", "192.168.77.0/24", "777", "k8s-prod-v1.37", "Ubuntu 24.04 LTS", "K8s Worker 3 + Rook-Ceph OSD", "active", ["ast-cl-k8s"], {"ssh_user": "sentinel-ro"}),
                    # Services
                    ("ast-svc-vm", "org-default", "service", "VictoriaMetrics + AM", "192.168.77.239:8428", "192.168.77.0/24", "777", "Observability Core", "MetricsQL / PromQL", "Хранилище метрик и маршрутизация алертов", "active", ["ast-srv-obs01"], {}),
                    ("ast-svc-ceph", "org-default", "service", "Rook-Ceph Storage", "rook-ceph.svc", "10.244.0.0/16", "ebpf", "k8s-prod-v1.37", "Ceph Reef", "Распределённое блочное и S3-хранилище PV", "degraded", ["ast-srv-kw01", "ast-srv-kw02", "ast-srv-kw03"], {}),
                    ("ast-svc-valkey", "org-default", "service", "Valkey Cache & CNPG PG", "valkey-master.telemetry.svc:6379", "10.244.0.0/16", "ebpf", "k8s-prod-v1.37", "Valkey 8 / PG 16", "Кэш состояний и основная реляционная БД", "active", ["ast-srv-kw01", "ast-svc-ceph"], {}),
                ]
                for item in seed_assets:
                    conn.execute(
                        """
                        INSERT INTO infra_assets (
                            id, org_id, kind, name, address, cidr, vlan_id, parent_cluster,
                            os_platform, role, status, dependencies_json, metadata_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (*item[:11], json.dumps(item[11]), json.dumps(item[12]), now),
                    )

    def sync_env_integrations_into_db(self) -> None:
        """Initializes UI-managed integration catalog from environment defaults without overwriting user edits."""
        s = self.settings
        defaults = [
            ("llm", "LLM Движок (DeepSeek / Ollama / vLLM)", "ai", s.llm_base_url or "http://127.0.0.1:11434/v1", s.llm_provider, s.llm_api_key, 1, {"model": s.llm_model, "provider": s.llm_provider}),
            ("victoriametrics", "VictoriaMetrics (PromQL)", "monitoring", s.vm_url, "", "", int(bool(s.vm_url)), {}),
            ("victorialogs", "VictoriaLogs (LogsQL)", "logging", s.vlogs_url, "", "", int(bool(s.vlogs_url)), {}),
            ("alertmanager", "Alertmanager Webhook & API", "alerting", s.alertmanager_url, "", "", int(bool(s.alertmanager_url)), {}),
            ("zabbix", "Zabbix 6.4 / 7.0 JSON-RPC", "monitoring", s.zabbix_url, "Admin", s.zabbix_token, int(bool(s.zabbix_url)), {}),
            ("netbox", "NetBox IPAM / DCIM", "cmdb", s.netbox_url, "api-token", s.netbox_token, int(bool(s.netbox_url)), {}),
            ("kubernetes", "Kubernetes API (Read-Only RBAC)", "orchestrator", s.k8s_api_url, "serviceaccount:sentinel-ro", "", int(bool(s.k8s_api_url or s.kubeconfig)), {"token_file": s.k8s_token_file, "ca_file": s.k8s_ca_file}),
            ("ssh_ro", "Zero-Trust SSH (sentinel-ro)", "os", ",".join(s.ssh_allowed_hosts), s.ssh_user, "", int(bool(s.ssh_key_path)), {"key_path": s.ssh_key_path, "timeout": s.ssh_timeout}),
            ("telegram", "Telegram HITL Бот", "notifications", s.telegram_api_base, s.telegram_chat_id, s.telegram_bot_token, int(bool(s.telegram_bot_token)), {"connect_ip": s.telegram_connect_ip}),
        ]
        now = utc_now_iso()
        with self.db.connect() as conn:
            for key, label, cat, url, user, sec, en, extra in defaults:
                exists = conn.execute("SELECT 1 FROM integration_configs WHERE key = ?", (key,)).fetchone()
                if not exists:
                    conn.execute(
                        """
                        INSERT INTO integration_configs (
                            key, label, category, endpoint_url, username, secret_value,
                            enabled, extra_json, last_probe_ok, last_probe_detail, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?)
                        """,
                        (key, label, cat, url, user, sec, en, json.dumps(extra), now),
                    )
                else:
                    # Keep saved user URLs, hydrate runtime Settings from DB if user customized via UI
                    row = dict(conn.execute("SELECT * FROM integration_configs WHERE key = ?", (key,)).fetchone())
                    self._apply_row_to_settings(row)

    def _apply_row_to_settings(self, row: Dict[str, Any]) -> None:
        key = row["key"]
        url = (row.get("endpoint_url") or "").strip().rstrip("/")
        sec = (row.get("secret_value") or "").strip()
        user = (row.get("username") or "").strip()
        extra = json.loads(row.get("extra_json") or "{}")
        if key == "llm":
            if extra.get("provider"):
                self.settings.llm_provider = str(extra["provider"])
            if extra.get("model"):
                self.settings.llm_model = str(extra["model"])
            if url:
                self.settings.llm_base_url = url
            if sec:
                self.settings.llm_api_key = sec
        elif key == "victoriametrics" and url:
            self.settings.vm_url = url
        elif key == "victorialogs" and url:
            self.settings.vlogs_url = url
        elif key == "alertmanager" and url:
            self.settings.alertmanager_url = url
        elif key == "zabbix":
            self.settings.zabbix_url = url
            if sec:
                self.settings.zabbix_token = sec
        elif key == "netbox":
            self.settings.netbox_url = url
            if sec:
                self.settings.netbox_token = sec
        elif key == "kubernetes":
            if url:
                self.settings.k8s_api_url = url
            if extra.get("token_file"):
                self.settings.k8s_token_file = str(extra["token_file"])
            if extra.get("ca_file"):
                self.settings.k8s_ca_file = str(extra["ca_file"])
        elif key == "ssh_ro":
            if user:
                self.settings.ssh_user = user
            if url:
                self.settings.ssh_allowed_hosts = [h.strip() for h in url.split(",") if h.strip()]
            if extra.get("key_path"):
                self.settings.ssh_key_path = str(extra["key_path"])
        elif key == "telegram":
            if sec:
                self.settings.telegram_bot_token = sec
            if user:
                self.settings.telegram_chat_id = user
            if extra.get("connect_ip"):
                self.settings.telegram_connect_ip = str(extra["connect_ip"])

    # === Organizations & Infra CMDB CRUD ===

    def list_organizations(self) -> List[Dict[str, Any]]:
        with self.db.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM infra_organizations ORDER BY created_at ASC").fetchall()]

    def create_organization(self, name: str, description: str = "") -> Dict[str, Any]:
        oid = f"org-{uuid.uuid4().hex[:8]}"
        slug = "-".join(name.lower().split())[:32] or oid
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO infra_organizations (id, name, slug, description, created_at) VALUES (?, ?, ?, ?, ?)",
                (oid, name, slug, description, now),
            )
            return dict(conn.execute("SELECT * FROM infra_organizations WHERE id = ?", (oid,)).fetchone())

    def list_assets(self, org_id: str = "org-default", kind: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db.connect() as conn:
            if kind:
                rows = conn.execute(
                    "SELECT * FROM infra_assets WHERE org_id = ? AND kind = ? ORDER BY kind, name",
                    (org_id, kind),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM infra_assets WHERE org_id = ? ORDER BY kind, name",
                    (org_id,),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["dependencies"] = json.loads(d.pop("dependencies_json", "[]") or "[]")
            d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
            out.append(d)
        return out

    def upsert_asset(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        aid = str(payload.get("id") or "")
        org_id = str(payload.get("org_id", "org-default"))
        kind = str(payload.get("kind", "server"))
        address = str(payload.get("address", "")).strip()
        addr_ip = address.split(":")[0] if ":" in address and not address.startswith("http") else address
        now = utc_now_iso()
        with self.db.connect() as conn:
            # Deduplicate by (org_id, kind, IP/address) so auto-discovery updates existing assets cleanly
            if addr_ip:
                existing_rows = conn.execute(
                    "SELECT id, address FROM infra_assets WHERE org_id = ? AND kind = ?",
                    (org_id, kind),
                ).fetchall()
                for er in existing_rows:
                    e_addr = str(er["address"] or "").strip()
                    e_ip = e_addr.split(":")[0] if ":" in e_addr and not e_addr.startswith("http") else e_addr
                    if e_ip and e_ip == addr_ip:
                        if aid and aid != er["id"] and er["id"].startswith("ast-disc-"):
                            continue
                        aid = er["id"]
                        break
            if not aid:
                aid = f"ast-{uuid.uuid4().hex[:8]}"
            conn.execute(
                """
                INSERT INTO infra_assets (
                    id, org_id, kind, name, address, cidr, vlan_id, parent_cluster,
                    os_platform, role, status, dependencies_json, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    kind=excluded.kind, name=excluded.name, address=excluded.address,
                    cidr=excluded.cidr, vlan_id=excluded.vlan_id, parent_cluster=excluded.parent_cluster,
                    os_platform=excluded.os_platform, role=excluded.role, status=excluded.status,
                    dependencies_json=excluded.dependencies_json, metadata_json=excluded.metadata_json,
                    updated_at=excluded.updated_at
                """,
                (
                    aid,
                    str(payload.get("org_id", "org-default")),
                    str(payload.get("kind", "server")),
                    str(payload["name"]),
                    str(payload.get("address", "")),
                    str(payload.get("cidr", "")),
                    str(payload.get("vlan_id", "")),
                    str(payload.get("parent_cluster", "")),
                    str(payload.get("os_platform", "")),
                    str(payload.get("role", "")),
                    str(payload.get("status", "active")),
                    json.dumps(payload.get("dependencies") or [], ensure_ascii=False),
                    json.dumps(payload.get("metadata") or {}, ensure_ascii=False),
                    now,
                ),
            )
            row = dict(conn.execute("SELECT * FROM infra_assets WHERE id = ?", (aid,)).fetchone())
        row["dependencies"] = json.loads(row.pop("dependencies_json", "[]") or "[]")
        row["metadata"] = json.loads(row.pop("metadata_json", "{}") or "{}")
        return row

    def deduplicate_assets(self, org_id: str = "org-default") -> int:
        """Removes legacy duplicate auto-discovered server/asset entries sharing the same IP."""
        removed = 0
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT id, kind, address FROM infra_assets WHERE org_id = ? ORDER BY CASE WHEN id LIKE 'ast-disc-%' THEN 1 ELSE 0 END, id ASC",
                (org_id,),
            ).fetchall()
            seen = set()
            for r in rows:
                addr = str(r["address"] or "").strip()
                ip = addr.split(":")[0] if ":" in addr and not addr.startswith("http") else addr
                key = (r["kind"], ip) if ip else None
                if key and key in seen:
                    conn.execute("DELETE FROM infra_assets WHERE id = ?", (r["id"],))
                    removed += 1
                elif key:
                    seen.add(key)
        return removed

    def delete_asset(self, asset_id: str) -> bool:
        with self.db.connect() as conn:
            cur = conn.execute("DELETE FROM infra_assets WHERE id = ?", (asset_id,))
            return cur.rowcount > 0

    def build_agent_context_summary(self, target_host: str = "", org_id: str = "org-default") -> str:
        """Synthesizes a concise (<350 token) org infrastructure & VLAN brief for AI agents."""
        orgs = [o for o in self.list_organizations() if o["id"] == org_id]
        org_name = orgs[0]["name"] if orgs else org_id
        assets = self.list_assets(org_id=org_id)
        if not assets:
            return ""
        subnets = [f"{a['name']} ({a['cidr']}, VLAN {a['vlan_id']})" for a in assets if a["kind"] == "subnet"]
        clusters = [f"{a['name']} [{a['address']}]" for a in assets if a["kind"] == "cluster"]
        matched = [
            a for a in assets
            if target_host and (target_host.lower() in a["name"].lower() or target_host in a["address"])
        ]
        sample_servers = matched or [a for a in assets if a["kind"] in ("server", "service")][:6]
        srv_lines = [
            f"- {a['name']} ({a['address']} | VLAN {a['vlan_id']} | Cluster: {a['parent_cluster'] or '-'} | {a['role']})"
            for a in sample_servers[:6]
        ]
        return (
            f"Organization: {org_name}\n"
            f"Clusters: {', '.join(clusters[:4])}\n"
            f"Subnets/VLANs: {'; '.join(subnets[:5])}\n"
            f"Relevant Topology Assets:\n" + "\n".join(srv_lines)
        )

    # === Integrations Config (Secrets Masked) ===

    @staticmethod
    def _mask_secret(sec: str) -> str:
        if not sec:
            return ""
        if len(sec) <= 6:
            return "••••••"
        return "••••••••" + sec[-4:]

    def list_integrations_safe(self) -> List[Dict[str, Any]]:
        with self.db.connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM integration_configs ORDER BY category, key").fetchall()]
        out = []
        for r in rows:
            sec = r.pop("secret_value", "") or ""
            r["secret_configured"] = bool(sec)
            r["secret_preview"] = self._mask_secret(sec)
            r["extra"] = json.loads(r.pop("extra_json", "{}") or "{}")
            r["enabled"] = bool(r["enabled"])
            r["last_probe_ok"] = bool(r["last_probe_ok"])
            out.append(r)
        return out

    def update_integration(
        self,
        key: str,
        endpoint_url: Optional[str] = None,
        username: Optional[str] = None,
        secret_value: Optional[str] = None,
        enabled: Optional[bool] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM integration_configs WHERE key = ?", (key,)).fetchone()
            if not row:
                return None
            cur = dict(row)
            new_url = cur["endpoint_url"] if endpoint_url is None else endpoint_url.strip()
            new_user = cur["username"] if username is None else username.strip()
            new_sec = cur["secret_value"] if (secret_value is None or not secret_value.strip()) else secret_value.strip()
            new_en = cur["enabled"] if enabled is None else int(bool(enabled))
            cur_extra = json.loads(cur["extra_json"] or "{}")
            if extra:
                cur_extra.update(extra)
            now = utc_now_iso()
            conn.execute(
                """
                UPDATE integration_configs
                SET endpoint_url = ?, username = ?, secret_value = ?, enabled = ?, extra_json = ?, updated_at = ?
                WHERE key = ?
                """,
                (new_url, new_user, new_sec, new_en, json.dumps(cur_extra), now, key),
            )
            updated = dict(conn.execute("SELECT * FROM integration_configs WHERE key = ?", (key,)).fetchone())
        self._apply_row_to_settings(updated)
        return [i for i in self.list_integrations_safe() if i["key"] == key][0]

    def record_probe_result(self, key: str, ok: bool, detail: str) -> None:
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE integration_configs SET last_probe_ok = ?, last_probe_detail = ?, updated_at = ? WHERE key = ?",
                (int(ok), detail[:200], utc_now_iso(), key),
            )

    # === Multi-Turn Chat Threads ===

    def create_chat_thread(
        self,
        title: str = "Новый SRE-чат",
        org_id: str = "org-default",
        target_host: str = "",
        selected_agents: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        tid = f"cht-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO chat_threads (id, org_id, title, target_host, selected_agents_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (tid, org_id, title[:120], target_host, json.dumps(selected_agents or []), now, now),
            )
        return self.get_chat_thread(tid)  # type: ignore[return-value]

    def list_chat_threads(self, limit: int = 30, include_empty: bool = False) -> List[Dict[str, Any]]:
        with self.db.connect() as conn:
            if include_empty:
                rows = conn.execute("SELECT * FROM chat_threads ORDER BY updated_at DESC, rowid DESC LIMIT ?", (limit,)).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT t.* FROM chat_threads t
                    WHERE EXISTS (SELECT 1 FROM chat_messages m WHERE m.thread_id = t.id)
                    ORDER BY t.updated_at DESC, t.rowid DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["selected_agents"] = json.loads(d.pop("selected_agents_json", "[]") or "[]")
            out.append(d)
        return out

    def get_chat_thread(self, thread_id: str) -> Optional[Dict[str, Any]]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM chat_threads WHERE id = ?", (thread_id,)).fetchone()
            if not row:
                return None
            thread = dict(row)
            thread["selected_agents"] = json.loads(thread.pop("selected_agents_json", "[]") or "[]")
            msgs = conn.execute(
                "SELECT * FROM chat_messages WHERE thread_id = ? ORDER BY created_at ASC, rowid ASC",
                (thread_id,),
            ).fetchall()
        parsed_msgs = []
        total_used = 0
        with self.db.connect() as conn:
            inc_tokens_map = {}
            for m in msgs:
                d = dict(m)
                d["selected_agents"] = json.loads(d.pop("selected_agents_json", "[]") or "[]")
                d["tool_calls"] = json.loads(d.pop("tool_calls_json", "[]") or "[]")
                d["next_actions"] = json.loads(d.pop("next_actions_json", "[]") or "[]")
                d["agent_tokens"] = json.loads(d.pop("agent_tokens_json", "{}") or "{}")
                t_used = int(d.get("tokens_used") or 0)
                if t_used == 0 and d.get("role") == "assistant" and d.get("incident_id"):
                    if d["incident_id"] not in inc_tokens_map:
                        ir = conn.execute("SELECT tokens_used FROM incidents WHERE id = ?", (d["incident_id"],)).fetchone()
                        inc_tokens_map[d["incident_id"]] = int(ir[0] or 0) if ir else 0
                    t_used = inc_tokens_map[d["incident_id"]]
                d["tokens_used"] = t_used
                total_used += t_used
                parsed_msgs.append(d)
        limit = int(self.settings.session_context_limit or 131072)
        thread["messages"] = parsed_msgs
        thread["tokens_used"] = total_used
        thread["context_limit"] = limit
        thread["context_remaining"] = max(0, limit - total_used)
        return thread

    def add_chat_message(
        self,
        thread_id: str,
        role: str,
        content: str,
        incident_id: str = "",
        selected_agents: Optional[List[str]] = None,
        tool_calls: Optional[List[Dict[str, Any]]] = None,
        next_actions: Optional[List[Dict[str, Any]]] = None,
        tokens_saved: int = 0,
        tokens_used: int = 0,
        agent_tokens: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        mid = f"msg-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO chat_messages (
                    id, thread_id, role, content, incident_id, selected_agents_json,
                    tool_calls_json, next_actions_json, tokens_saved, tokens_used, agent_tokens_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    thread_id,
                    role,
                    content,
                    incident_id,
                    json.dumps(selected_agents or [], ensure_ascii=False),
                    json.dumps(tool_calls or [], ensure_ascii=False),
                    json.dumps(next_actions or [], ensure_ascii=False),
                    tokens_saved,
                    int(tokens_used or 0),
                    json.dumps(agent_tokens or {}, ensure_ascii=False),
                    now,
                ),
            )
            conn.execute("UPDATE chat_threads SET updated_at = ? WHERE id = ?", (now, thread_id))
        return {
            "id": mid,
            "thread_id": thread_id,
            "role": role,
            "content": content,
            "incident_id": incident_id,
            "tokens_used": int(tokens_used or 0),
            "tokens_saved": tokens_saved,
            "agent_tokens": agent_tokens or {},
            "created_at": now,
        }

    def delete_chat_thread(self, thread_id: str) -> bool:
        with self.db.connect() as conn:
            cur = conn.execute("DELETE FROM chat_threads WHERE id = ?", (thread_id,))
            return cur.rowcount > 0
