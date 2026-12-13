"""Tests for RCAConfidenceScorer, Loki/OpenSearch connectors, SSHHardeningAuditor, and ExecutiveDigestGenerator."""

from sentinelops.analytics.rca_scorer import EvidenceItem, RCAConfidenceScorer
from sentinelops.connectors.opensearch_loki import LokiConnector, OpenSearchReadOnlyConnector
from sentinelops.reporting.executive_digest import ExecutiveDigestGenerator
from sentinelops.security.ssh_key_auditor import SSHHardeningAuditor


def test_rca_confidence_scorer_corroboration() -> None:
    items = [
        EvidenceItem("metrics", "MemAvailable < 320MiB", 0.95, True),
        EvidenceItem("logs", "OOM Killer python3-ingestor", 0.95, True),
        EvidenceItem("ssh", "free -m shows 96% used", 0.90, True),
        EvidenceItem("runbook", "RB-01-OOM matched", 0.80, True),
    ]
    res = RCAConfidenceScorer.score(items)
    assert res["independent_sources"] == 4
    assert res["confidence"] >= 0.85
    assert res["band"] == "high"

    weak = RCAConfidenceScorer.score([EvidenceItem("metrics", "CPU 70%", 0.5, True)])
    assert weak["confidence"] <= 0.72


def test_ssh_hardening_auditor_and_executive_digest() -> None:
    good_sshd = "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nKbdInteractiveAuthentication no\n"
    assert SSHHardeningAuditor.audit_sshd_config(good_sshd)["passed"] is True

    bad_sshd = "PermitRootLogin yes\nPasswordAuthentication yes\n"
    res = SSHHardeningAuditor.audit_sshd_config(bad_sshd)
    assert res["passed"] is False and len(res["findings"]) >= 2

    keys = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey sentinel-ro@sentinelops\n"
    assert SSHHardeningAuditor.audit_authorized_keys(keys)["compliant"] is True

    digest = ExecutiveDigestGenerator.render_markdown_digest(
        [
            {"id": "inc-1", "status": "resolved", "target_host": "obs-01", "domain": "linux_host", "mttr_seconds": 14.0, "tokens_saved": 58000, "secrets_redacted": 2},
            {"id": "inc-2", "status": "awaiting_approval", "target_host": "k8s-w-02", "domain": "kubernetes", "mttr_seconds": 22.0, "tokens_saved": 58500, "secrets_redacted": 0},
        ]
    )
    assert "Shift Handover" in digest
    assert "116500" in digest

    assert LokiConnector("").configured is False
    assert OpenSearchReadOnlyConnector("").configured is False
