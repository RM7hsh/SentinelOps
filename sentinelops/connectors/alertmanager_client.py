"""Read-Only Alertmanager v2 API client (active alerts, silences inspection, receiver status)."""

from __future__ import annotations

from typing import Any, Dict, List

import httpx


class AlertmanagerClient:
    """Queries Alertmanager v2 HTTP API without modifying silences or configs."""

    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def ready(self) -> bool:
        if not self.configured:
            return False
        try:
            with httpx.Client(timeout=2.5, verify=False) as client:
                return client.get(f"{self.base_url}/-/ready").status_code == 200
        except Exception:
            return False

    def list_alerts(self, active_only: bool = True, silenced: bool = False) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Alertmanager URL not configured"}
        params = {
            "active": "true" if active_only else "false",
            "silenced": "true" if silenced else "false",
            "inhibited": "false",
        }
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/api/v2/alerts", params=params)
                r.raise_for_status()
                raw = r.json()
            alerts: List[Dict[str, Any]] = []
            for a in raw[:50]:
                labels = a.get("labels") or {}
                ann = a.get("annotations") or {}
                alerts.append(
                    {
                        "alertname": labels.get("alertname", "unknown"),
                        "severity": labels.get("severity", "info"),
                        "instance": labels.get("instance") or labels.get("node") or "",
                        "summary": ann.get("summary") or ann.get("description") or "",
                        "starts_at": a.get("startsAt", ""),
                    }
                )
            return {"ok": True, "count": len(alerts), "alerts": alerts}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def list_silences(self) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "Alertmanager URL not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/api/v2/silences")
                r.raise_for_status()
                raw = r.json()
            active = [
                {
                    "id": s.get("id"),
                    "created_by": s.get("createdBy"),
                    "comment": s.get("comment"),
                    "ends_at": s.get("endsAt"),
                }
                for s in raw
                if (s.get("status") or {}).get("state") == "active"
            ]
            return {"ok": True, "active_silences": len(active), "silences": active}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
