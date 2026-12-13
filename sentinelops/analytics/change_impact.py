"""Deployment & Remediation Change Risk Scorer for HITL Governance."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class ChangeRiskAssessment:
    risk_score: int  # 0..100
    risk_tier: str  # low | medium | high | critical
    requires_senior_approval: bool
    factors: List[str]


class ChangeImpactScorer:
    """Computes operational risk score before HITL execution or deployment rollout."""

    @staticmethod
    def score_action(
        command: str,
        target_environment: str = "prod",
        blast_radius_score: int = 1,
        has_rollback_plan: bool = True,
        active_alerts_count: int = 0,
    ) -> ChangeRiskAssessment:
        score = 15
        factors: List[str] = []
        low = (command or "").lower()

        if target_environment.lower() in ("prod", "production"):
            score += 20
            factors.append("Target environment is production (+20)")
        if blast_radius_score >= 4:
            score += 25
            factors.append(f"High topological blast radius ({blast_radius_score} downstream nodes, +25)")
        elif blast_radius_score >= 2:
            score += 10
            factors.append(f"Moderate blast radius ({blast_radius_score} nodes, +10)")

        if any(k in low for k in ("mysql", "postgres", "ceph", "haproxy", "coredns")):
            score += 20
            factors.append("Stateful database, storage, or core routing service (+20)")

        if not has_rollback_plan:
            score += 20
            factors.append("No verified rollback plan attached (+20)")

        if active_alerts_count >= 5:
            score += 10
            factors.append("System already experiencing elevated alert load (+10)")

        score = min(100, score)
        if score >= 75:
            tier = "critical"
        elif score >= 50:
            tier = "high"
        elif score >= 30:
            tier = "medium"
        else:
            tier = "low"

        return ChangeRiskAssessment(
            risk_score=score,
            risk_tier=tier,
            requires_senior_approval=(score >= 60),
            factors=factors,
        )
