"""On-Call Alert Routing Engine with Escalation Policies, Maintenance Windows, and Deduplication Keys."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence


@dataclass(frozen=True)
class MaintenanceWindow:
    """Active scheduled maintenance suppression window."""

    window_id: str
    target_hosts: List[str]
    services: List[str]
    starts_at: datetime
    ends_at: datetime
    reason: str = ""

    def matches(self, host: str, service: str, at_time: Optional[datetime] = None) -> bool:
        now = at_time or datetime.now(timezone.utc)
        if not (self.starts_at <= now <= self.ends_at):
            return False
        host_ok = "*" in self.target_hosts or host in self.target_hosts
        svc_ok = "*" in self.services or service in self.services
        return host_ok and svc_ok


@dataclass(frozen=True)
class RoutingRule:
    """Matches alert labels/severity to on-call teams and notification channels."""

    rule_id: str
    domain: str  # kubernetes | linux_host | network | database | *
    min_severity: str  # critical | high | medium | low
    team_name: str
    channels: List[str]  # ["telegram_hitl", "nextcloud_talk", "pager"]
    auto_investigate: bool = True
    escalation_minutes: int = 15


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class OnCallAlertRouter:
    """Routes inbound alerts deterministically with fingerprint deduplication & maintenance silencing."""

    def __init__(
        self,
        rules: Optional[Sequence[RoutingRule]] = None,
        maintenance_windows: Optional[Sequence[MaintenanceWindow]] = None,
    ) -> None:
        self.rules = list(
            rules
            or [
                RoutingRule("R-DB-CRIT", "database", "high", "DBA-OnCall", ["telegram_hitl", "pager"], True, 10),
                RoutingRule("R-K8S-HIGH", "kubernetes", "medium", "Platform-K8s", ["telegram_hitl", "nextcloud_talk"], True, 15),
                RoutingRule("R-NET-CRIT", "network", "high", "NetOps-Core", ["telegram_hitl", "pager"], True, 10),
                RoutingRule("R-DEFAULT", "*", "low", "SRE-Primary", ["telegram_hitl"], True, 30),
            ]
        )
        self.maintenance_windows = list(maintenance_windows or [])

    @staticmethod
    def fingerprint(alert_name: str, host: str, service: str, domain: str) -> str:
        raw = f"{alert_name.strip().lower()}|{host.strip().lower()}|{service.strip().lower()}|{domain.strip().lower()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def route_alert(
        self,
        alert_name: str,
        severity: str,
        host: str = "",
        service: str = "",
        domain: str = "linux_host",
        at_time: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Determines whether alert is suppressed, deduplicated key, and target escalation team."""
        fp = self.fingerprint(alert_name, host, service, domain)
        for mw in self.maintenance_windows:
            if mw.matches(host, service, at_time=at_time):
                return {
                    "fingerprint": fp,
                    "action": "suppressed_maintenance",
                    "maintenance_window_id": mw.window_id,
                    "reason": mw.reason,
                    "auto_investigate": False,
                    "channels": [],
                }

        sev_rank = _SEVERITY_RANK.get(severity.lower(), 2)
        matched_rule: Optional[RoutingRule] = None
        for rule in self.rules:
            domain_ok = rule.domain == "*" or rule.domain == domain
            sev_ok = sev_rank >= _SEVERITY_RANK.get(rule.min_severity.lower(), 1)
            if domain_ok and sev_ok:
                matched_rule = rule
                break

        if not matched_rule:
            return {
                "fingerprint": fp,
                "action": "dropped_no_route",
                "auto_investigate": False,
                "channels": [],
            }

        return {
            "fingerprint": fp,
            "action": "routed",
            "rule_id": matched_rule.rule_id,
            "team_name": matched_rule.team_name,
            "channels": list(matched_rule.channels),
            "auto_investigate": matched_rule.auto_investigate,
            "escalation_minutes": matched_rule.escalation_minutes,
        }
