"""Multi-window Error Budget, Burn-Rate Alerting, Dependency Availability, and MTTR Tracker.

Implements SRE mathematical models based on Google SRE Workbook (Ch. 5):
- Multi-window fast & slow burn rate detection (14.4x @ 1h/5m, 6x @ 6h/30m, 3x @ 1d/2h, 1x @ 3d/6h)
- Composite availability calculation across serial and N+K redundant clusters
- MTTR / MTTA percentile tracking (P50, P90, P99) across resolved incidents
- Alert noise-suppression efficiency and token compression ROI analytics
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass(frozen=True)
class BurnRateWindowPolicy:
    """Pair of long + short lookback windows verifying active SLO burn."""

    name: str
    severity: str  # page | ticket
    long_window_minutes: int
    short_window_minutes: int
    burn_rate_threshold: float
    budget_consumed_pct: float


DEFAULT_BURN_POLICIES: Tuple[BurnRateWindowPolicy, ...] if False else List[BurnRateWindowPolicy] = [
    BurnRateWindowPolicy("fast_page_2pct", "page", 60, 5, 14.4, 2.0),
    BurnRateWindowPolicy("medium_page_5pct", "page", 360, 30, 6.0, 5.0),
    BurnRateWindowPolicy("slow_ticket_10pct_24h", "ticket", 1440, 120, 3.0, 10.0),
    BurnRateWindowPolicy("slow_ticket_10pct_72h", "ticket", 4320, 360, 1.0, 10.0),
]


@dataclass
class SLIServiceDefinition:
    """Service Level Indicator & Objective specification for a microservice or cluster."""

    service_name: str
    slo_target: float = 0.999  # e.g., 99.9% = 0.999
    compliance_window_days: int = 30
    good_events_long: float = 0.0
    total_events_long: float = 0.0
    good_events_short: float = 0.0
    total_events_short: float = 0.0
    good_events_month: float = 0.0
    total_events_month: float = 0.0

    @property
    def error_budget_ratio(self) -> float:
        return max(1e-9, 1.0 - self.slo_target)

    @property
    def long_window_error_rate(self) -> float:
        if self.total_events_long <= 0:
            return 0.0
        bad = max(0.0, self.total_events_long - self.good_events_long)
        return bad / self.total_events_long

    @property
    def short_window_error_rate(self) -> float:
        if self.total_events_short <= 0:
            return 0.0
        bad = max(0.0, self.total_events_short - self.good_events_short)
        return bad / self.total_events_short

    @property
    def monthly_availability(self) -> float:
        if self.total_events_month <= 0:
            return 1.0
        return max(0.0, min(1.0, self.good_events_month / self.total_events_month))

    @property
    def monthly_budget_remaining_pct(self) -> float:
        allowed_bad = self.total_events_month * self.error_budget_ratio
        if allowed_bad <= 0:
            return 100.0
        actual_bad = max(0.0, self.total_events_month - self.good_events_month)
        remaining = max(0.0, (allowed_bad - actual_bad) / allowed_bad) * 100.0
        return round(remaining, 2)

    def evaluate_burn_rates(
        self, policies: Sequence[BurnRateWindowPolicy] = DEFAULT_BURN_POLICIES
    ) -> Dict[str, Any]:
        """Checks whether both long & short windows exceed any burn-rate threshold simultaneously."""
        triggered: List[Dict[str, Any]] = []
        long_br = self.long_window_error_rate / self.error_budget_ratio
        short_br = self.short_window_error_rate / self.error_budget_ratio

        for pol in policies:
            if long_br >= pol.burn_rate_threshold and short_br >= pol.burn_rate_threshold:
                triggered.append(
                    {
                        "policy": pol.name,
                        "severity": pol.severity,
                        "threshold": pol.burn_rate_threshold,
                        "long_burn_rate": round(long_br, 2),
                        "short_burn_rate": round(short_br, 2),
                        "budget_consumed_pct": pol.budget_consumed_pct,
                    }
                )

        max_sev = "ok"
        if any(t["severity"] == "page" for t in triggered):
            max_sev = "page"
        elif triggered:
            max_sev = "ticket"

        return {
            "service": self.service_name,
            "slo_target_pct": round(self.slo_target * 100.0, 4),
            "monthly_availability_pct": round(self.monthly_availability * 100.0, 4),
            "budget_remaining_pct": self.monthly_budget_remaining_pct,
            "long_burn_rate": round(long_br, 2),
            "short_burn_rate": round(short_br, 2),
            "alert_severity": max_sev,
            "triggered_policies": triggered,
        }


@dataclass
class ComponentAvailabilityNode:
    """Represents either a single component or an N+K redundant pool."""

    name: str
    unit_availability: float  # 0.0 .. 1.0
    replicas: int = 1
    min_required: int = 1

    def effective_availability(self) -> float:
        p = max(0.0, min(1.0, self.unit_availability))
        n = max(1, self.replicas)
        k = max(1, min(n, self.min_required))
        if n == 1 and k == 1:
            return p
        # Binomial tail: P(at least k out of n replicas up)
        total = 0.0
        for i in range(k, n + 1):
            total += math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i))
        return min(1.0, total)


class SLACompositorAndTracker:
    """Computes composite architecture SLAs and SRE MTTR percentiles."""

    @staticmethod
    def serial_composite_sla(nodes: Sequence[ComponentAvailabilityNode]) -> Dict[str, Any]:
        """Multiplies effective availabilities across critical serial dependencies."""
        composite = 1.0
        breakdown: List[Dict[str, Any]] = []
        for node in nodes:
            eff = node.effective_availability()
            composite *= eff
            downtime_min_month = (1.0 - eff) * 43200.0
            breakdown.append(
                {
                    "component": node.name,
                    "replicas": node.replicas,
                    "min_required": node.min_required,
                    "effective_availability_pct": round(eff * 100.0, 5),
                    "expected_monthly_downtime_min": round(downtime_min_month, 2),
                }
            )
        monthly_downtime = (1.0 - composite) * 43200.0
        annual_downtime = (1.0 - composite) * 525600.0
        return {
            "composite_availability_pct": round(composite * 100.0, 5),
            "expected_monthly_downtime_minutes": round(monthly_downtime, 2),
            "expected_annual_downtime_hours": round(annual_downtime / 60.0, 2),
            "components": breakdown,
        }

    @staticmethod
    def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        if len(sorted_vals) == 1:
            return float(sorted_vals[0])
        pos = (pct / 100.0) * (len(sorted_vals) - 1)
        lo = int(math.floor(pos))
        hi = int(math.ceil(pos))
        if lo == hi:
            return float(sorted_vals[lo])
        frac = pos - lo
        return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)

    @classmethod
    def compute_mttr_stats(cls, durations_seconds: Sequence[float]) -> Dict[str, Any]:
        """Computes P50/P90/P99 and mean MTTR across incident samples."""
        clean = sorted(max(0.0, float(x)) for x in durations_seconds)
        if not clean:
            return {"count": 0, "mean_s": 0.0, "p50_s": 0.0, "p90_s": 0.0, "p99_s": 0.0}
        return {
            "count": len(clean),
            "mean_s": round(sum(clean) / len(clean), 2),
            "p50_s": round(cls._percentile(clean, 50.0), 2),
            "p90_s": round(cls._percentile(clean, 90.0), 2),
            "p99_s": round(cls._percentile(clean, 99.0), 2),
            "min_s": round(clean[0], 2),
            "max_s": round(clean[-1], 2),
        }

    @staticmethod
    def build_sla_report(
        services: Sequence[SLIServiceDefinition],
        mttr_samples_s: Sequence[float],
        total_raw_alerts: int = 0,
        deduplicated_incidents: int = 0,
        tokens_saved: int = 0,
    ) -> Dict[str, Any]:
        """Generates executive SRE reliability and efficiency summary."""
        service_reports = [s.evaluate_burn_rates() for s in services]
        paging_services = [r["service"] for r in service_reports if r["alert_severity"] == "page"]
        ticket_services = [r["service"] for r in service_reports if r["alert_severity"] == "ticket"]
        compression_pct = 0.0
        if total_raw_alerts > 0:
            compression_pct = round(
                (1.0 - (deduplicated_incidents / max(1, total_raw_alerts))) * 100.0, 2
            )
        return {
            "overall_slo_status": "critical" if paging_services else ("warning" if ticket_services else "healthy"),
            "paging_services": paging_services,
            "ticket_services": ticket_services,
            "services": service_reports,
            "mttr_statistics": SLACompositorAndTracker.compute_mttr_stats(mttr_samples_s),
            "alert_storm_compression_pct": compression_pct,
            "cumulative_tokens_saved": tokens_saved,
        }
