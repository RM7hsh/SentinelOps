"""SRE Error Budget & Multi-Window Burn-Rate calculator (Google SRE Workbook pattern)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class BurnRateReport:
    service: str
    slo_target: float
    error_budget_total: float
    burn_rate_5m: float
    burn_rate_1h: float
    alert_page: bool
    alert_ticket: bool
    time_to_exhaust_hours: float


class SLOBurnRateCalculator:
    """Computes error budget consumption and multi-window burn-rate alerts."""

    @staticmethod
    def evaluate(
        service: str,
        error_rate_5m: float,
        error_rate_1h: float,
        slo_target: float = 0.999,
    ) -> BurnRateReport:
        budget = max(1e-7, 1.0 - slo_target)
        br_5m = error_rate_5m / budget
        br_1h = error_rate_1h / budget

        # Page if 14.4x burn rate on both 5m and 1h (consumes 2% of 30d budget in 1h)
        page = br_5m >= 14.4 and br_1h >= 14.4
        # Ticket if 6x burn rate sustained
        ticket = not page and br_1h >= 6.0

        effective_br = max(br_1h, 1e-6)
        # 30-day window = 720 hours
        tte_hours = 720.0 / effective_br

        return BurnRateReport(
            service=service,
            slo_target=slo_target,
            error_budget_total=round(budget, 6),
            burn_rate_5m=round(br_5m, 2),
            burn_rate_1h=round(br_1h, 2),
            alert_page=page,
            alert_ticket=ticket,
            time_to_exhaust_hours=round(tte_hours, 2),
        )

    @staticmethod
    def to_dict(report: BurnRateReport) -> Dict[str, object]:
        return {
            "service": report.service,
            "slo_target": report.slo_target,
            "error_budget_total": report.error_budget_total,
            "burn_rate_5m": report.burn_rate_5m,
            "burn_rate_1h": report.burn_rate_1h,
            "alert_page": report.alert_page,
            "alert_ticket": report.alert_ticket,
            "time_to_exhaust_hours": report.time_to_exhaust_hours,
        }
