"""VictoriaLogs LogsQL connector with structured JSON parsing and severity grouping."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List

import httpx


class VictoriaLogsConnector:
    """Read-only HTTP client for VictoriaLogs LogsQL endpoint."""

    def __init__(self, base_url: str, timeout: float = 6.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def health(self) -> bool:
        if not self.configured:
            return False
        try:
            with httpx.Client(timeout=2.5, verify=False) as client:
                return client.get(f"{self.base_url}/health").status_code == 200
        except Exception:
            return False

    def query(self, logsql: str, limit: int = 30) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "VictoriaLogs URL is not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(
                    f"{self.base_url}/select/logsql/query",
                    params={"query": logsql, "limit": min(max(1, limit), 100)},
                )
                r.raise_for_status()
            lines: List[Dict[str, Any]] = []
            level_counts: Counter[str] = Counter()
            for raw in r.text.splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                    msg = str(obj.get("_msg", raw))
                    lvl = str(obj.get("level") or obj.get("severity") or "info").lower()
                    level_counts[lvl] += 1
                    lines.append({"time": obj.get("_time", ""), "stream": obj.get("_stream", ""), "msg": msg[:350]})
                except json.JSONDecodeError:
                    lines.append({"time": "", "stream": "", "msg": raw[:350]})
            return {
                "ok": True,
                "query": logsql,
                "count": len(lines),
                "levels": dict(level_counts),
                "entries": lines,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
