"""VictoriaMetrics / Prometheus MetricsQL connector with range sampling and anomaly detection."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from sentinelops.analytics.anomaly import AnomalyDetector


class VictoriaMetricsConnector:
    """Read-only HTTP client for VictoriaMetrics / Prometheus API."""

    def __init__(self, base_url: str, timeout: float = 6.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout
        self.detector = AnomalyDetector()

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

    def instant_query(self, query: str) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "VictoriaMetrics URL is not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/api/v1/query", params={"query": query})
                r.raise_for_status()
                payload = r.json()
            results = payload.get("data", {}).get("result", [])
            return {"ok": True, "query": query, "count": len(results), "results": results[:25]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def range_query(
        self,
        query: str,
        lookback_minutes: int = 60,
        step_seconds: int = 60,
    ) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "VictoriaMetrics URL is not configured"}
        end = int(time.time())
        start = end - max(5, lookback_minutes) * 60
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(
                    f"{self.base_url}/api/v1/query_range",
                    params={"query": query, "start": start, "end": end, "step": f"{step_seconds}s"},
                )
                r.raise_for_status()
                payload = r.json()
            series = payload.get("data", {}).get("result", [])
            analyzed = []
            for s in series[:5]:
                pts: List[Tuple[float, float]] = []
                for ts, val in s.get("values", []):
                    try:
                        pts.append((float(ts), float(val)))
                    except (TypeError, ValueError):
                        continue
                anoms = [p for p in self.detector.detect_series(pts) if p.is_anomaly]
                analyzed.append(
                    {
                        "metric": s.get("metric", {}),
                        "samples": len(pts),
                        "latest": pts[-1][1] if pts else None,
                        "anomaly_count": len(anoms),
                        "max_z_score": max((abs(a.z_score) for a in anoms), default=0.0),
                    }
                )
            return {"ok": True, "query": query, "series_count": len(series), "analyzed": analyzed}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def targets_summary(self) -> Dict[str, Any]:
        if not self.configured:
            return {"ok": False, "error": "VictoriaMetrics URL is not configured"}
        try:
            with httpx.Client(timeout=self.timeout, verify=False) as client:
                r = client.get(f"{self.base_url}/api/v1/targets")
                r.raise_for_status()
                active = r.json().get("data", {}).get("activeTargets", [])
            up = sum(1 for t in active if t.get("health") == "up")
            down = [
                {"job": t.get("labels", {}).get("job"), "instance": t.get("labels", {}).get("instance"), "err": t.get("lastError")}
                for t in active
                if t.get("health") != "up"
            ]
            return {"ok": True, "total": len(active), "up": up, "down": down[:15]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
