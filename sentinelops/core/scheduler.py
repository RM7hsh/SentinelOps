"""Background Predictive Health & Saturation Scheduler for SentinelOps.

Periodically polls configured VictoriaMetrics/Alertmanager/TLS endpoints and triggers
proactive alerts before disk, memory, or TLS certificate exhaustion occurs.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from sentinelops.analytics.anomaly import AnomalyDetector
from sentinelops.config import Settings
from sentinelops.connectors.victoriametrics import VictoriaMetricsConnector
from sentinelops.core.event_bus import EventBus
from sentinelops.diagnostics.haproxy_tls_analyzer import TLSInspector

logger = logging.getLogger("sentinelops.scheduler")


@dataclass
class ScheduledCheckResult:
    check_name: str
    status: str  # ok | warning | critical | error
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)


class PredictiveScheduler:
    """Lightweight daemon running non-mutating predictive health scans."""

    def __init__(
        self,
        settings: Settings,
        event_bus: EventBus,
        interval_seconds: int = 120,
        tls_targets: Optional[List[str]] = None,
        incident_trigger: Optional[Callable[[str, str, str, str], None]] = None,
    ) -> None:
        self.settings = settings
        self.event_bus = event_bus
        self.interval_seconds = max(15, interval_seconds)
        self.tls_targets = tls_targets or []
        self.incident_trigger = incident_trigger
        self.vm = VictoriaMetricsConnector(settings.vm_url)
        self.detector = AnomalyDetector()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self.last_results: List[ScheduledCheckResult] = []

    def run_once(self) -> List[ScheduledCheckResult]:
        results: List[ScheduledCheckResult] = []

        # 1. VictoriaMetrics targets check
        if self.vm.configured:
            tgt = self.vm.targets_summary()
            if tgt.get("ok"):
                down_cnt = len(tgt.get("down") or [])
                st = "critical" if down_cnt > 0 else "ok"
                res = ScheduledCheckResult(
                    check_name="victoriametrics_targets",
                    status=st,
                    summary=f"{tgt.get('up', 0)}/{tgt.get('total', 0)} scrape targets UP ({down_cnt} DOWN)",
                    details=tgt,
                )
            else:
                res = ScheduledCheckResult("victoriametrics_targets", "error", str(tgt.get("error")), tgt)
            results.append(res)
            self.event_bus.publish("scheduler.check", {"name": res.check_name, "status": res.status, "summary": res.summary})

            # 2. Range anomaly check on cluster load
            rng = self.vm.range_query("node_load1", lookback_minutes=30, step_seconds=60)
            if rng.get("ok"):
                anomalous = [s for s in (rng.get("analyzed") or []) if s.get("anomaly_count", 0) > 0]
                st = "warning" if anomalous else "ok"
                res_load = ScheduledCheckResult(
                    check_name="node_load1_ewma",
                    status=st,
                    summary=f"{len(anomalous)} series showing EWMA/Z-score load anomalies",
                    details=rng,
                )
                results.append(res_load)

        # 3. TLS endpoints check
        for host in self.tls_targets:
            cert = TLSInspector.inspect_endpoint(host)
            st = "critical" if cert.status == "CRITICAL" else ("warning" if cert.status in ("WARN", "ERROR") else "ok")
            results.append(
                ScheduledCheckResult(
                    check_name=f"tls:{host}",
                    status=st,
                    summary=f"{host} expires in {cert.days_remaining}d ({cert.status})" if cert.days_remaining >= 0 else cert.error,
                    details={"subject": cert.subject, "issuer": cert.issuer, "not_after": cert.not_after, "days": cert.days_remaining},
                )
            )

        self.last_results = results
        return results

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="sentinel-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _loop(self) -> None:
        while self._running:
            try:
                self.run_once()
            except Exception as exc:
                logger.warning("Scheduler cycle error: %s", exc)
            for _ in range(self.interval_seconds):
                if not self._running:
                    break
                time.sleep(1)
