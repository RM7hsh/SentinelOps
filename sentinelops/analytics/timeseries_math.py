"""Pure-Python time-series statistical correlation, percentile (p50/p95/p99), and seasonal baseline engine."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple


@dataclass(frozen=True)
class PercentileSummary:
    count: int
    min_val: float
    p50: float
    p90: float
    p95: float
    p99: float
    max_val: float
    mean: float


class TimeSeriesMath:
    """Zero-dependency statistical primitives for SRE metrics correlation and latency analysis."""

    @staticmethod
    def percentile(sorted_values: Sequence[float], q: float) -> float:
        if not sorted_values:
            return 0.0
        if q <= 0:
            return float(sorted_values[0])
        if q >= 100:
            return float(sorted_values[-1])
        k = (len(sorted_values) - 1) * (q / 100.0)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return float(sorted_values[int(k)])
        return float(sorted_values[f] * (c - k) + sorted_values[c] * (k - f))

    @classmethod
    def summarize(cls, values: Sequence[float]) -> PercentileSummary:
        if not values:
            return PercentileSummary(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        s = sorted(float(v) for v in values)
        mean = sum(s) / len(s)
        return PercentileSummary(
            count=len(s),
            min_val=round(s[0], 4),
            p50=round(cls.percentile(s, 50), 4),
            p90=round(cls.percentile(s, 90), 4),
            p95=round(cls.percentile(s, 95), 4),
            p99=round(cls.percentile(s, 99), 4),
            max_val=round(s[-1], 4),
            mean=round(mean, 4),
        )

    @staticmethod
    def pearson_correlation(series_a: Sequence[float], series_b: Sequence[float]) -> float:
        """Compute Pearson r in [-1, 1] to check whether two telemetry signals move together."""
        n = min(len(series_a), len(series_b))
        if n < 3:
            return 0.0
        xs = [float(x) for x in series_a[:n]]
        ys = [float(y) for y in series_b[:n]]
        mx = sum(xs) / n
        my = sum(ys) / n
        num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
        den_x = math.sqrt(sum((x - mx) ** 2 for x in xs))
        den_y = math.sqrt(sum((y - my) ** 2 for y in ys))
        if den_x < 1e-9 or den_y < 1e-9:
            return 0.0
        return round(num / (den_x * den_y), 4)

    @classmethod
    def find_correlated_pairs(
        cls,
        named_series: Dict[str, Sequence[float]],
        min_abs_r: float = 0.75,
    ) -> List[Dict[str, object]]:
        keys = sorted(named_series.keys())
        pairs: List[Dict[str, object]] = []
        for i in range(len(keys)):
            for j in range(i + 1, len(keys)):
                r = cls.pearson_correlation(named_series[keys[i]], named_series[keys[j]])
                if abs(r) >= min_abs_r:
                    pairs.append(
                        {
                            "metric_a": keys[i],
                            "metric_b": keys[j],
                            "pearson_r": r,
                            "direction": "positive" if r > 0 else "inverse",
                        }
                    )
        pairs.sort(key=lambda p: abs(float(p["pearson_r"])), reverse=True)
        return pairs
