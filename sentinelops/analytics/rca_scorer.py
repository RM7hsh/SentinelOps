"""Multi-Signal Evidence Corroboration & Confidence Calibration Engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class EvidenceItem:
    source: str  # metrics | logs | ssh | kubernetes | runbook | traces
    signal: str
    weight: float
    corroborates_root: bool


class RCAConfidenceScorer:
    """Calibrates diagnosis confidence from independent telemetry evidence sources."""

    SOURCE_WEIGHTS: Dict[str, float] = {
        "metrics": 0.25,
        "logs": 0.25,
        "ssh": 0.22,
        "kubernetes": 0.22,
        "traces": 0.18,
        "runbook": 0.12,
    }

    @classmethod
    def score(cls, items: List[EvidenceItem]) -> Dict[str, Any]:
        if not items:
            return {"confidence": 0.35, "independent_sources": 0, "band": "low", "summary": "No corroborating telemetry"}

        sources_hit = set()
        raw_score = 0.25  # base prior from alert trigger
        for it in items:
            w = cls.SOURCE_WEIGHTS.get(it.source, 0.1) * max(0.2, min(1.0, it.weight))
            if it.corroborates_root:
                raw_score += w
                sources_hit.add(it.source)
            else:
                raw_score -= 0.08

        # Cross-source corroboration bonus when >= 3 independent channels agree
        if len(sources_hit) >= 3:
            raw_score += 0.08
        elif len(sources_hit) == 1:
            raw_score = min(raw_score, 0.72)

        clamped = round(max(0.15, min(0.98, raw_score)), 2)
        band = "high" if clamped >= 0.8 else ("medium" if clamped >= 0.55 else "low")
        return {
            "confidence": clamped,
            "independent_sources": len(sources_hit),
            "sources": sorted(sources_hit),
            "band": band,
            "summary": f"Corroborated across {len(sources_hit)} independent telemetry source(s) -> {int(clamped*100)}%",
        }
