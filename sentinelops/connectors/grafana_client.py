"""Read-Only Grafana API client for dashboard discovery, datasource audit, and health checks."""

from __future__ import annotations

from typing import Any, Dict, List

import httpx


class GrafanaClient:
    """Inspects Grafana health, datasources, and dashboards in read-only mode."""

    def __init__(self, base_url: str, api_token: str = "", timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_token = (api_token or "").strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.api_token}"} if self.api_token else {}

    def health(self) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Grafana URL not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/api/health")
                r.raise_for_status()
                return {"ok": True, **r.json()}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def search_dashboards(self, query: str = "", limit: int = 20) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Grafana URL not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(
                    f"{self.base_url}/api/search",
                    params={"type": "dash-db", "query": query, "limit": limit},
                    headers=self._headers(),
                )
                r.raise_for_status()
                items: List[Dict[str, Any]] = r.json()
            return {
                "ok": True,
                "count": len(items),
                "dashboards": [{"uid": d.get("uid"), "title": d.get("title"), "folder": d.get("folderTitle", "")} for d in items],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
