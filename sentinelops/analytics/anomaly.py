"""Lightweight, dependency-free statistical anomaly detection & saturation forecasting engine.

Implements EWMA (Exponentially Weighted Moving Average), rolling Z-score, Median Absolute Deviation (MAD),
and linear saturation forecasting (Time-To-Exhaustion for Disk and Memory) without heavy ML packages.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class AnomalyPoint:
    index: int
    timestamp: float
    value: float
    z_score: float
    ewma: float
    is_anomaly: bool
    severity: str


@dataclass(frozen=True)
class SaturationForecast:
    metric_name: str
    current_value: float
    limit_value: float
    slope_per_hour: float
    hours_to_exhaustion: Optional[float]
    risk_level: str
    summary: str


class AnomalyDetector:
    """Zero-dependency time-series anomaly detector for infrastructure telemetry."""

    def __init__(self, alpha: float = 0.25, z_threshold: float = 2.8, mad_threshold: float = 3.5) -> None:
        if not (0.0 < alpha <= 1.0):
            raise ValueError("alpha must be in (0, 1]")
        self.alpha = alpha
        self.z_threshold = z_threshold
        self.mad_threshold = mad_threshold

    @staticmethod
    def mean_std(values: Sequence[float]) -> Tuple[float, float]:
        if not values:
            return 0.0, 0.0
        n = len(values)
        mu = sum(values) / n
        if n < 2:
            return mu, 0.0
        var = sum((x - mu) ** 2 for x in values) / (n - 1)
        return mu, math.sqrt(max(0.0, var))

    @staticmethod
    def median_mad(values: Sequence[float]) -> Tuple[float, float]:
        if not values:
            return 0.0, 0.0
        s = sorted(values)
        n = len(s)
        med = s[n // 2] if n % 2 == 1 else 0.5 * (s[n // 2 - 1] + s[n // 2])
        devs = sorted(abs(x - med) for x in s)
        mad = devs[n // 2] if n % 2 == 1 else 0.5 * (devs[n // 2 - 1] + devs[n // 2])
        return med, mad

    def detect_series(self, points: Sequence[Tuple[float, float]]) -> List[AnomalyPoint]:
        """Analyze (timestamp, value) pairs and flag EWMA + Z-score + MAD anomalies."""
        if not points:
            return []

        values = [float(v) for _, v in points]
        ewma = values[0]
        history: List[float] = []
        out: List[AnomalyPoint] = []

        for idx, (ts, raw_val) in enumerate(points):
            val = float(raw_val)
            if idx == 0:
                history.append(val)
                out.append(AnomalyPoint(idx, ts, val, 0.0, ewma, False, "normal"))
                continue

            mu, std = self.mean_std(history[-30:])
            med, mad = self.median_mad(history[-30:])
            z_score = (val - mu) / std if std > 1e-9 else 0.0
            modified_z = 0.6745 * (val - med) / mad if mad > 1e-9 else 0.0

            ewma = self.alpha * val + (1.0 - self.alpha) * ewma
            is_anom = len(history) >= 5 and (abs(z_score) >= self.z_threshold or abs(modified_z) >= self.mad_threshold)

            severity = "normal"
            if is_anom:
                peak = max(abs(z_score), abs(modified_z))
                severity = "critical" if peak >= 4.5 else "high"

            out.append(
                AnomalyPoint(
                    index=idx,
                    timestamp=ts,
                    value=round(val, 4),
                    z_score=round(z_score, 3),
                    ewma=round(ewma, 4),
                    is_anomaly=is_anom,
                    severity=severity,
                )
            )
            history.append(val)

        return out

    @staticmethod
    def forecast_saturation(
        metric_name: str,
        points: Sequence[Tuple[float, float]],
        limit_value: float = 100.0,
    ) -> SaturationForecast:
        """Fit least-squares linear trend over (unix_ts, pct_used) to predict exhaustion ETA."""
        if len(points) < 3:
            cur = float(points[-1][1]) if points else 0.0
            return SaturationForecast(metric_name, cur, limit_value, 0.0, None, "unknown", "Insufficient history")

        t0 = points[0][0]
        xs = [(p[0] - t0) / 3600.0 for p in points]  # hours elapsed
        ys = [float(p[1]) for p in points]
        n = len(xs)
        mx = sum(xs) / n
        my = sum(ys) / n
        denom = sum((x - mx) ** 2 for x in xs)
        slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / denom if denom > 1e-9 else 0.0
        cur = ys[-1]

        if cur >= limit_value:
            return SaturationForecast(
                metric_name, round(cur, 2), limit_value, round(slope, 3), 0.0, "critical",
                f"{metric_name} has already reached {cur:.1f}% (>= {limit_value:.1f}%)"
            )

        if slope <= 0.01:
            return SaturationForecast(
                metric_name, round(cur, 2), limit_value, round(slope, 3), None, "healthy",
                f"{metric_name} stable at {cur:.1f}% (slope {slope:+.2f}/h)"
            )

        eta_hours = (limit_value - cur) / slope
        if eta_hours <= 4.0:
            risk = "critical"
        elif eta_hours <= 24.0:
            risk = "high"
        elif eta_hours <= 72.0:
            risk = "medium"
        else:
            risk = "low"

        return SaturationForecast(
            metric_name=metric_name,
            current_value=round(cur, 2),
            limit_value=limit_value,
            slope_per_hour=round(slope, 3),
            hours_to_exhaustion=round(eta_hours, 2),
            risk_level=risk,
            summary=f"{metric_name} at {cur:.1f}% growing {slope:+.2f}/h — exhaustion in {eta_hours:.1f}h",
        )

    def summarize_signals(self, series_map: Dict[str, Sequence[Tuple[float, float]]]) -> Dict[str, object]:
        """Summarize anomalies across multiple named infrastructure metrics."""
        anomalies: List[Dict[str, object]] = []
        for name, pts in series_map.items():
            detected = self.detect_series(pts)
            flagged = [p for p in detected if p.is_anomaly]
            if flagged:
                latest = flagged[-1]
                anomalies.append(
                    {
                        "metric": name,
                        "flagged_count": len(flagged),
                        "latest_value": latest.value,
                        "latest_z_score": latest.z_score,
                        "severity": latest.severity,
                    }
                )
        return {"metrics_analyzed": len(series_map), "anomalous_metrics": anomalies}
