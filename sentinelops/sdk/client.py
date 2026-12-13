"""Official Python Client SDK for SentinelOps SRE Platform."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx


class SentinelOpsClient:
    """Lightweight synchronous client for SentinelOps REST API."""

    def __init__(self, base_url: str, timeout: float = 15.0, verify_tls: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_tls = verify_tls

    def _request(self, method: str, path: str, json_body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with httpx.Client(timeout=self.timeout, verify=self.verify_tls) as client:
            r = client.request(method, f"{self.base_url}{path}", json=json_body)
            r.raise_for_status()
            return r.json()

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/api/health")

    def list_incidents(self) -> Dict[str, Any]:
        return self._request("GET", "/api/incidents")

    def create_incident(
        self,
        title: str,
        target_host: str = "",
        description: str = "",
        severity: str = "high",
        auto_investigate: bool = True,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/incidents",
            {
                "title": title,
                "target_host": target_host,
                "description": description,
                "severity": severity,
                "auto_investigate": auto_investigate,
            },
        )

    def get_incident(self, incident_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/api/incidents/{incident_id}")

    def decide_approval(self, approval_id: str, approved: bool, decided_by: str = "sdk-operator") -> Dict[str, Any]:
        return self._request("POST", f"/api/approvals/{approval_id}/decide", {"approved": approved, "decided_by": decided_by})

    def inject_chaos(self, scenario: str) -> Dict[str, Any]:
        return self._request("POST", "/api/chaos/inject", {"scenario": scenario})

    def get_security_posture(self) -> Dict[str, Any]:
        return self._request("GET", "/api/security/posture")

    def correlate_alerts(self, alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        return self._request("POST", "/api/analytics/correlate", {"alerts": alerts})

    def evaluate_slo(self, service: str, error_rate_5m: float, error_rate_1h: float, slo_target: float = 0.999) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/analytics/slo",
            {"service": service, "error_rate_5m": error_rate_5m, "error_rate_1h": error_rate_1h, "slo_target": slo_target},
        )
