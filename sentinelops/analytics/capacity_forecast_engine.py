"""Capacity exhaustion forecasting engine using linear regression & Holt double exponential smoothing.

Estimates remaining Time-To-Exhaustion (TTE) for:
- Persistent Volume Claims & OS root/log partitions (`disk_used_bytes`)
- Container / systemd RSS memory leak slopes (`memory_working_set_bytes`)
- TSDB active time-series ingestion ceilings
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


@dataclass
class CapacityForecastResult:
    """Output of deterministic time-to-exhaustion forecast."""

    resource_name: str
    current_value: float
    limit_value: float
    current_utilization_pct: float
    slope_per_hour: float
    r_squared: float
    hours_until_exhaustion: Optional[float]
    status: str  # critical | warning | healthy
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "resource_name": self.resource_name,
            "current_value": round(self.current_value, 3),
            "limit_value": round(self.limit_value, 3),
            "utilization_pct": self.current_utilization_pct,
            "slope_per_hour": round(self.slope_per_hour, 4),
            "r_squared": round(self.r_squared, 4),
            "hours_until_exhaustion": (
                round(self.hours_until_exhaustion, 2)
                if self.hours_until_exhaustion is not None
                else None
            ),
            "status": self.status,
            "recommendation": self.recommendation,
        }


class CapacityForecastEngine:
    """Performs ordinary least squares & Holt linear trend forecasting on metric samples."""

    @staticmethod
    def linear_ols(points: Sequence[Tuple[float, float]]) -> Tuple[float, float, float]:
        """Fits y = slope * t + intercept over (timestamp_seconds, value) pairs.

        Returns `(slope_per_hour, intercept_at_last_t, r_squared)`.
        """
        n = len(points)
        if n < 2:
            val = points[0][1] if n == 1 else 0.0
            return 0.0, val, 0.0

        t0 = points[0][0]
        xs = [(p[0] - t0) / 3600.0 for p in points]
        ys = [float(p[1]) for p in points]

        mean_x = sum(xs) / n
        mean_y = sum(ys) / n
        ss_xx = sum((x - mean_x) ** 2 for x in xs)
        ss_yy = sum((y - mean_y) ** 2 for y in ys)
        ss_xy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))

        if ss_xx <= 1e-12:
            return 0.0, mean_y, 0.0

        slope = ss_xy / ss_xx
        intercept0 = mean_y - slope * mean_x
        last_pred = slope * xs[-1] + intercept0

        if ss_yy <= 1e-12:
            r2 = 1.0 if abs(slope) <= 1e-12 else 0.0
        else:
            r2 = max(0.0, min(1.0, (ss_xy**2) / (ss_xx * ss_yy)))
        return slope, last_pred, r2

    @staticmethod
    def holt_linear_smooth(
        values: Sequence[float],
        alpha: float = 0.4,
        beta: float = 0.2,
        horizon_steps: int = 12,
    ) -> Dict[str, Any]:
        """Applies Holt double exponential smoothing to project future trend cleanly."""
        if not values:
            return {"level": 0.0, "trend": 0.0, "forecast": []}
        if len(values) == 1:
            v = float(values[0])
            return {"level": v, "trend": 0.0, "forecast": [v] * horizon_steps}

        level = float(values[0])
        trend = float(values[1]) - float(values[0])
        for raw in values[1:]:
            val = float(raw)
            prev_level = level
            level = alpha * val + (1.0 - alpha) * (level + trend)
            trend = beta * (level - prev_level) + (1.0 - beta) * trend

        forecast = [round(level + (h + 1) * trend, 3) for h in range(max(1, horizon_steps))]
        return {
            "level": round(level, 3),
            "trend_per_step": round(trend, 4),
            "forecast": forecast,
        }

    @classmethod
    def forecast_exhaustion(
        cls,
        resource_name: str,
        points: Sequence[Tuple[float, float]],
        limit_value: float,
        critical_hours: float = 24.0,
        warning_hours: float = 72.0,
    ) -> CapacityForecastResult:
        """Predicts remaining hours until resource hits `limit_value`."""
        if not points or limit_value <= 0:
            return CapacityForecastResult(
                resource_name=resource_name,
                current_value=0.0,
                limit_value=limit_value,
                current_utilization_pct=0.0,
                slope_per_hour=0.0,
                r_squared=0.0,
                hours_until_exhaustion=None,
                status="healthy",
                recommendation="Insufficient telemetry points for trend regression.",
            )

        ordered = sorted(points, key=lambda p: p[0])
        current_val = float(ordered[-1][1])
        util_pct = round((current_val / limit_value) * 100.0, 2)
        slope_hr, _, r2 = cls.linear_ols(ordered)

        hours_left: Optional[float] = None
        if slope_hr > 1e-6:
            remaining = max(0.0, limit_value - current_val)
            hours_left = remaining / slope_hr

        status = "healthy"
        rec = "Consumption stable within headroom."
        if current_val >= limit_value or (hours_left is not None and hours_left <= critical_hours):
            status = "critical"
            rec = (
                f"Projected exhaustion in {hours_left:.1f}h (slope +{slope_hr:.2f}/h). "
                "Trigger immediate HITL log vacuum / PVC resize or memory limit remediation."
                if hours_left is not None
                else "Resource already at or above hard ceiling."
            )
        elif util_pct >= 80.0 or (hours_left is not None and hours_left <= warning_hours):
            status = "warning"
            rec = (
                f"Capacity trending toward ceiling in ~{hours_left:.1f}h; schedule proactive expansion."
                if hours_left is not None
                else "Utilization >= 80%; monitor closely."
            )

        return CapacityForecastResult(
            resource_name=resource_name,
            current_value=current_val,
            limit_value=limit_value,
            current_utilization_pct=util_pct,
            slope_per_hour=slope_hr,
            r_squared=r2,
            hours_until_exhaustion=hours_left,
            status=status,
            recommendation=rec,
        )

    @staticmethod
    def recommend_rightsizing(
        service_name: str,
        p99_memory_mb: float,
        current_limit_mb: float,
        p99_cpu_cores: float,
        current_cpu_limit: float,
        headroom_factor: float = 1.25,
    ) -> Dict[str, Any]:
        """Computes safe Kubernetes / systemd resource right-sizing without risking OOM."""
        rec_mem = math.ceil(max(64.0, p99_memory_mb * headroom_factor) / 32.0) * 32
        rec_cpu = round(max(0.1, p99_cpu_cores * headroom_factor), 2)
        mem_delta_mb = round(rec_mem - current_limit_mb, 1)
        action = "ok"
        if p99_memory_mb >= current_limit_mb * 0.90:
            action = "scale_up_oom_risk"
        elif current_limit_mb > rec_mem * 1.6 and current_limit_mb >= 256:
            action = "reclaim_overprovisioned"
        return {
            "service": service_name,
            "action": action,
            "recommended_memory_mb": rec_mem,
            "recommended_cpu_cores": rec_cpu,
            "memory_delta_mb": mem_delta_mb,
        }
