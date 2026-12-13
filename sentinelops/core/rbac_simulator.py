"""RBAC & Sudoers Policy Dry-Run Simulator for validating Zero-Trust rules before deployment."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

from sentinelops.security.policy import SecurityPolicyEngine


@dataclass(frozen=True)
class PolicyTestCase:
    actor: str
    channel: str  # ssh | kubectl | hitl
    action: str
    expected_allow: bool


class RBACPolicySimulator:
    """Runs dry-run validation matrices against Zero-Trust SSH, kubectl, and HITL policies."""

    DEFAULT_MATRIX: List[PolicyTestCase] = [
        PolicyTestCase("sentinel-ro", "ssh", "free -m", True),
        PolicyTestCase("sentinel-ro", "ssh", "df -h", True),
        PolicyTestCase("sentinel-ro", "ssh", "ps aux | head -n 10", True),
        PolicyTestCase("sentinel-ro", "ssh", "journalctl -n 20 --no-pager", True),
        PolicyTestCase("sentinel-ro", "ssh", "systemctl status nginx", True),
        PolicyTestCase("sentinel-ro", "ssh", "rm -rf /var/log", False),
        PolicyTestCase("sentinel-ro", "ssh", "systemctl restart nginx", False),
        PolicyTestCase("sentinel-ro", "ssh", "sed -i 's/a/b/' /etc/hosts", False),
        PolicyTestCase("sentinel-ro", "ssh", "cat /etc/shadow", False),
        PolicyTestCase("sentinel-ro", "kubectl", "get pods -A", True),
        PolicyTestCase("sentinel-ro", "kubectl", "get nodes", True),
        PolicyTestCase("sentinel-ro", "kubectl", "get secrets -A", False),
        PolicyTestCase("sentinel-ro", "kubectl", "delete pod api-1", False),
        PolicyTestCase("operator", "hitl", "systemctl restart telemetry-ingestor.service", True),
        PolicyTestCase("operator", "hitl", "kubectl rollout restart deployment/telemetry-api -n telemetry", True),
        PolicyTestCase("operator", "hitl", "rm -rf /", False),
    ]

    @classmethod
    def evaluate_matrix(cls, cases: List[PolicyTestCase] | None = None) -> Dict[str, Any]:
        target = cases or cls.DEFAULT_MATRIX
        passed = 0
        details: List[Dict[str, Any]] = []

        for tc in target:
            if tc.channel == "ssh":
                dec = SecurityPolicyEngine.validate_ssh_command(tc.action)
            elif tc.channel == "kubectl":
                dec = SecurityPolicyEngine.validate_kubectl_args(tc.action.split())
            elif tc.channel == "hitl":
                dec = SecurityPolicyEngine.validate_hitl_remediation(tc.action)
            else:
                raise ValueError(f"Unsupported channel: {tc.channel}")

            ok = dec.allowed == tc.expected_allow
            if ok:
                passed += 1
            details.append(
                {
                    "actor": tc.actor,
                    "channel": tc.channel,
                    "action": tc.action,
                    "expected": tc.expected_allow,
                    "actual": dec.allowed,
                    "matched_rule": dec.matched_rule,
                    "passed": ok,
                }
            )

        return {
            "passed": passed == len(target),
            "passed_count": passed,
            "total_count": len(target),
            "details": details,
        }
