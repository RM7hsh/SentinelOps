"""Zabbix 6.4 / 7.0 JSON-RPC 2.0 Read-Only connector."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx


class ZabbixConnector:
    """Read-only Zabbix JSON-RPC client (problem.get, host.get, trigger.get, history.get)."""

    def __init__(self, url: str, api_token: str = "", timeout: float = 6.0) -> None:
        self.url = (url or "").rstrip("/")
        self.api_token = (api_token or "").strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.url and self.api_token)

    def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        if not self.configured:
            raise RuntimeError("Zabbix URL or token not configured")
        payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {self.api_token}"}
        with httpx.Client(timeout=self.timeout, verify=False) as client:
            r = client.post(self.url, headers=headers, json=payload)
            r.raise_for_status()
            data = r.json()
        if "error" in data:
            raise RuntimeError(str(data["error"]))
        return data.get("result")

    def get_active_problems(self, min_severity: int = 2, limit: int = 20) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Zabbix is not configured"}
        try:
            problems = self._rpc(
                "problem.get",
                {
                    "output": ["eventid", "objectid", "name", "severity", "clock", "r_eventid", "acknowledged"],
                    "severities": list(range(min_severity, 6)),
                    "recent": True,
                    "sortfield": ["eventid"],
                    "sortorder": "DESC",
                    "limit": limit,
                },
            )
            return {"ok": True, "count": len(problems or []), "problems": problems or []}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def lookup_host(self, host_or_ip: str) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Zabbix is not configured"}
        try:
            hosts = self._rpc(
                "host.get",
                {
                    "output": ["hostid", "host", "name", "status"],
                    "selectInterfaces": ["ip", "dns", "port", "available"],
                    "search": {"host": host_or_ip, "name": host_or_ip},
                    "searchByAny": True,
                    "limit": 10,
                },
            )
            return {"ok": True, "hosts": hosts or []}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
