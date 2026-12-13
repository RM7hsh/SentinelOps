"""Read-Only Grafana Loki & OpenSearch Log Query Connectors."""

from __future__ import annotations

from typing import Any, Dict, List

import httpx


class LokiConnector:
    """Read-only LogQL client for Grafana Loki."""

    def __init__(self, base_url: str = "", timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def query_range(self, logql: str, limit: int = 30) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Loki URL not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/loki/api/v1/query_range", params={"query": logql, "limit": limit})
                r.raise_for_status()
                streams = r.json().get("data", {}).get("result", [])
            lines: List[str] = []
            for st in streams:
                for _, msg in st.get("values") or []:
                    lines.append(str(msg)[:320])
            return {"ok": True, "count": len(lines), "lines": lines[:limit]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


class OpenSearchReadOnlyConnector:
    """Read-only search connector for OpenSearch / Elasticsearch _search API."""

    def __init__(self, base_url: str = "", auth_header: str = "", timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.auth_header = (auth_header or "").strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def search_errors(self, index_pattern: str, query_string: str, size: int = 25) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "OpenSearch URL not configured"}
        headers = {"Content-Type": "application/json"}
        if self.auth_header:
            headers["Authorization"] = self.auth_header
        body = {
            "size": min(max(1, size), 100),
            "query": {"query_string": {"query": query_string}},
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.post(f"{self.base_url}/{index_pattern}/_search", headers=headers, json=body)
                r.raise_for_status()
                hits = (r.json().get("hits") or {}).get("hits") or []
            return {"ok": True, "count": len(hits), "hits": [h.get("_source", {}) for h in hits]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
