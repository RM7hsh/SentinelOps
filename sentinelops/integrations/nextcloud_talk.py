"""Nextcloud Talk webhook integration for self-hosted lab notifications."""

from __future__ import annotations

import logging
from typing import Any, Dict

import httpx

logger = logging.getLogger("sentinelops.nextcloud_talk")


class NextcloudTalkNotifier:
    """Sends RCA and HITL alert summaries to Nextcloud Talk webhook bridge."""

    def __init__(self, webhook_url: str = "") -> None:
        self.webhook_url = (webhook_url or "").strip()

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    def send_alert_summary(self, incident: Dict[str, Any], root_cause: str, confidence: float) -> bool:
        if not self.enabled:
            return False
        pct = int(round(confidence * 100))
        payload = {
            "alerts": [
                {
                    "status": "firing" if incident.get("status") != "resolved" else "resolved",
                    "labels": {
                        "alertname": f"SentinelOps: {incident.get('title', 'Incident')}",
                        "severity": incident.get("severity", "high"),
                        "instance": incident.get("target_host", "cluster"),
                        "confidence": f"{pct}%",
                    },
                    "annotations": {
                        "summary": root_cause[:500],
                    },
                }
            ]
        }
        try:
            with httpx.Client(timeout=4.0, verify=False) as client:
                r = client.post(self.webhook_url, json=payload)
                return r.status_code < 400
        except Exception as exc:
            logger.warning("Nextcloud Talk notify error: %s", exc)
            return False
