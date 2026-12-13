"""Multi-Horizon Exponential Smoothing & Seasonal Baseline Forecaster for SRE Capacity."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence


@dataclass(frozen=True)
class ForecastBand:
    horizon_steps: int
    predicted_values: List[float]
    upper_bound: List[float]
    lower_bound: List[float]
    trend_slope: float


class HoltTrendForecaster:
    """Pure-Python Holt double exponential smoothing forecaster (level + trend, zero heavy libs)."""

    def __init__(self, alpha: float = 0.35, beta: float = 0.15) -> None:
        if not (0.0 < alpha <= 1.0 and 0.0 <= beta <= 1.0):
            raise ValueError("alpha in (0,1], beta in [0,1]")
        self.alpha = alpha
        self.beta = beta

    def forecast(self, series: Sequence[float], horizon: int = 6) -> ForecastBand:
        vals = [float(v) for v in series]
        if len(vals) < 2:
            val = vals[0] if vals else 0.0
            return ForecastBand(horizon, [val] * horizon, [val] * horizon, [val] * horizon, 0.0)

        level = vals[0]
        trend = vals[1] - vals[0]
        residuals: List[float] = []

        for x in vals[1:]:
            prev_level = level
            forecast_1 = level + trend
            residuals.append(abs(x - forecast_1))
            level = self.alpha * x + (1.0 - self.alpha) * (level + trend)
            trend = self.beta * (level - prev_level) + (1.0 - self.beta) * trend

        mae = (sum(residuals) / len(residuals)) if residuals else 1.0
        preds: List[float] = []
        uppers: List[float] = []
        lowers: List[float] = []
        for h in range(1, max(1, horizon) + 1):
            p = level + h * trend
            band = 1.96 * mae * (1.0 + 0.15 * h)
            preds.append(round(p, 3))
            uppers.append(round(p + band, 3))
            lowers.append(round(p - band, 3))

        return ForecastBand(
            horizon_steps=horizon,
            predicted_values=preds,
            upper_bound=uppers,
            lower_bound=lowers,
            trend_slope=round(trend, 4),
        )

    @staticmethod
    def compare_weekday_baseline(current_window: Sequence[float], historical_baseline: Sequence[float]) -> Dict[str, float]:
        cur_avg = sum(current_window) / max(1, len(current_window))
        base_avg = sum(historical_baseline) / max(1, len(historical_baseline))
        delta_pct = ((cur_avg - base_avg) / max(1e-6, abs(base_avg))) * 100.0
        return {
            "current_avg": round(cur_avg, 3),
            "baseline_avg": round(base_avg, 3),
            "deviation_pct": round(delta_pct, 2),
        }
