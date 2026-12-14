"""SQLite WAL persistence layer for SentinelOps incidents, agent traces, HITL approvals, and security audit."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Database:
    """Thread-safe SQLite WAL repository."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    source TEXT DEFAULT 'manual',
                    severity TEXT DEFAULT 'high',
                    target_host TEXT DEFAULT '',
                    domain TEXT DEFAULT 'general',
                    status TEXT DEFAULT 'open',
                    confidence REAL DEFAULT 0.0,
                    mttr_seconds REAL DEFAULT 0.0,
                    tokens_used INTEGER DEFAULT 0,
                    tokens_saved INTEGER DEFAULT 0,
                    secrets_redacted INTEGER DEFAULT 0,
                    rca_markdown TEXT DEFAULT '',
                    suggestions_json TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_steps (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    step_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail_json TEXT DEFAULT '{}',
                    duration_ms INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS pending_approvals (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    command TEXT NOT NULL,
                    target_host TEXT DEFAULT '',
                    reason TEXT NOT NULL,
                    risk_level TEXT DEFAULT 'medium',
                    status TEXT DEFAULT 'pending',
                    telegram_message_id INTEGER,
                    decided_by TEXT DEFAULT '',
                    result_output TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    decided_at TEXT DEFAULT '',
                    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS security_audit (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT DEFAULT '',
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    detail TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_steps_inc ON agent_steps(incident_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_appr_inc ON pending_approvals(incident_id, status);
                CREATE INDEX IF NOT EXISTS idx_audit_inc ON security_audit(incident_id, created_at);

                CREATE TABLE IF NOT EXISTS infra_organizations (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    slug TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS infra_assets (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    address TEXT DEFAULT '',
                    cidr TEXT DEFAULT '',
                    vlan_id TEXT DEFAULT '',
                    parent_cluster TEXT DEFAULT '',
                    os_platform TEXT DEFAULT '',
                    role TEXT DEFAULT '',
                    status TEXT DEFAULT 'active',
                    dependencies_json TEXT DEFAULT '[]',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS integration_configs (
                    key TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    category TEXT NOT NULL,
                    endpoint_url TEXT DEFAULT '',
                    username TEXT DEFAULT '',
                    secret_value TEXT DEFAULT '',
                    enabled INTEGER DEFAULT 0,
                    extra_json TEXT DEFAULT '{}',
                    last_probe_ok INTEGER DEFAULT 0,
                    last_probe_detail TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chat_threads (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL DEFAULT 'org-default',
                    title TEXT NOT NULL,
                    target_host TEXT DEFAULT '',
                    selected_agents_json TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chat_messages (
                    id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    incident_id TEXT DEFAULT '',
                    selected_agents_json TEXT DEFAULT '[]',
                    tool_calls_json TEXT DEFAULT '[]',
                    next_actions_json TEXT DEFAULT '[]',
                    tokens_saved INTEGER DEFAULT 0,
                    tokens_used INTEGER DEFAULT 0,
                    agent_tokens_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (thread_id) REFERENCES chat_threads(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_assets_org ON infra_assets(org_id, kind);
                CREATE INDEX IF NOT EXISTS idx_chat_msg ON chat_messages(thread_id, created_at);
                """
            )
            # Safe additive migrations for incidents table
            cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)").fetchall()}
            if "org_id" not in cols:
                conn.execute("ALTER TABLE incidents ADD COLUMN org_id TEXT DEFAULT 'org-default'")
            if "selected_agents_json" not in cols:
                conn.execute("ALTER TABLE incidents ADD COLUMN selected_agents_json TEXT DEFAULT '[]'")
            msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(chat_messages)").fetchall()}
            if "tokens_used" not in msg_cols:
                conn.execute("ALTER TABLE chat_messages ADD COLUMN tokens_used INTEGER DEFAULT 0")
            if "agent_tokens_json" not in msg_cols:
                conn.execute("ALTER TABLE chat_messages ADD COLUMN agent_tokens_json TEXT DEFAULT '{}'")

    def create_incident(
        self,
        title: str,
        description: str = "",
        source: str = "manual",
        severity: str = "high",
        target_host: str = "",
        domain: str = "general",
        org_id: str = "org-default",
        selected_agents: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        inc_id = f"inc-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        sel_json = json.dumps(selected_agents or [], ensure_ascii=False)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, description, source, severity, target_host, domain,
                    org_id, selected_agents_json, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                """,
                (inc_id, title, description, source, severity, target_host, domain, org_id, sel_json, now, now),
            )
        return self.get_incident(inc_id)  # type: ignore[return-value]

    def update_incident(self, incident_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
        if not fields:
            return self.get_incident(incident_id)
        allowed = {
            "title",
            "description",
            "severity",
            "target_host",
            "domain",
            "status",
            "confidence",
            "mttr_seconds",
            "tokens_used",
            "tokens_saved",
            "secrets_redacted",
            "rca_markdown",
            "suggestions_json",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return self.get_incident(incident_id)
        updates["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [incident_id]
        with self.connect() as conn:
            conn.execute(f"UPDATE incidents SET {assignments} WHERE id = ?", values)
        return self.get_incident(incident_id)

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            inc = dict(row)
            inc["suggestions"] = json.loads(inc.pop("suggestions_json", "[]") or "[]")
            steps = conn.execute(
                "SELECT * FROM agent_steps WHERE incident_id = ? ORDER BY created_at ASC, rowid ASC",
                (incident_id,),
            ).fetchall()
            inc["steps"] = [
                {**dict(s), "detail": json.loads(dict(s).get("detail_json") or "{}")} for s in steps
            ]
            approvals = conn.execute(
                "SELECT * FROM pending_approvals WHERE incident_id = ? ORDER BY created_at ASC, rowid ASC",
                (incident_id,),
            ).fetchall()
            inc["approvals"] = [dict(a) for a in approvals]
            return inc

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY updated_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            result = []
            for r in rows:
                item = dict(r)
                item["suggestions"] = json.loads(item.pop("suggestions_json", "[]") or "[]")
                result.append(item)
            return result

    def delete_incident(self, incident_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
            return cur.rowcount > 0

    def add_step(
        self,
        incident_id: str,
        agent_name: str,
        step_type: str,
        title: str,
        detail: Optional[Dict[str, Any]] = None,
        duration_ms: int = 0,
    ) -> Dict[str, Any]:
        step_id = f"stp-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        detail_json = json.dumps(detail or {}, ensure_ascii=False)
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO agent_steps (id, incident_id, agent_name, step_type, title, detail_json, duration_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (step_id, incident_id, agent_name, step_type, title, detail_json, duration_ms, now),
            )
            conn.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (now, incident_id))
        return {
            "id": step_id,
            "incident_id": incident_id,
            "agent_name": agent_name,
            "step_type": step_type,
            "title": title,
            "detail": detail or {},
            "duration_ms": duration_ms,
            "created_at": now,
        }

    def create_approval(
        self,
        incident_id: str,
        action_type: str,
        command: str,
        target_host: str,
        reason: str,
        risk_level: str = "medium",
    ) -> Dict[str, Any]:
        appr_id = f"apr-{uuid.uuid4().hex[:8]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO pending_approvals (
                    id, incident_id, action_type, command, target_host, reason, risk_level, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (appr_id, incident_id, action_type, command, target_host, reason, risk_level, now),
            )
            conn.execute(
                "UPDATE incidents SET status = 'awaiting_approval', updated_at = ? WHERE id = ?",
                (now, incident_id),
            )
        return self.get_approval(appr_id)  # type: ignore[return-value]

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM pending_approvals WHERE id = ?", (approval_id,)).fetchone()
            return dict(row) if row else None

    def set_approval_telegram_msg(self, approval_id: str, message_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE pending_approvals SET telegram_message_id = ? WHERE id = ?",
                (message_id, approval_id),
            )

    def decide_approval(
        self,
        approval_id: str,
        approved: bool,
        decided_by: str = "web-operator",
        result_output: str = "",
    ) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        status = "approved" if approved else "rejected"
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE pending_approvals
                SET status = ?, decided_by = ?, result_output = ?, decided_at = ?
                WHERE id = ?
                """,
                (status, decided_by, result_output, now, approval_id),
            )
        return self.get_approval(approval_id)

    def list_pending_approvals(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pending_approvals WHERE status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def log_audit(
        self,
        actor: str,
        action: str,
        decision: str,
        detail: str = "",
        incident_id: str = "",
    ) -> None:
        audit_id = f"aud-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO security_audit (id, incident_id, actor, action, decision, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (audit_id, incident_id, actor, action, decision, detail, now),
            )

    def list_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_audit ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
