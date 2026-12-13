"""Tests for CapacityAndQuotaAnalyzer and AlertDeduplicator."""

from sentinelops.diagnostics.capacity_analyzer import CapacityAndQuotaAnalyzer
from sentinelops.integrations.deduplicator import AlertDeduplicator


def test_capacity_and_quota_analyzer() -> None:
    quotas = {
        "items": [
            {
                "metadata": {"namespace": "telemetry"},
                "status": {
                    "hard": {"limits.cpu": "2", "limits.memory": "4Gi"},
                    "used": {"limits.cpu": "1800m", "limits.memory": "3600Mi"},
                },
            }
        ]
    }
    q_res = CapacityAndQuotaAnalyzer.analyze_quotas(quotas, warn_pct=85.0)
    assert q_res["near_limit_count"] == 2

    pods = {
        "items": [
            {
                "metadata": {"namespace": "default", "name": "unbounded"},
                "spec": {"containers": [{"name": "app", "resources": {}}]},
            }
        ]
    }
    p_res = CapacityAndQuotaAnalyzer.audit_pod_limits(pods)
    assert p_res["missing_limits_count"] == 1


def test_alert_deduplicator_suppresses_within_cooldown() -> None:
    dedup = AlertDeduplicator(cooldown_seconds=300)
    assert dedup.should_ingest("HighRAM", "obs-01", "alertmanager", now_ts=1000.0) is True
    assert dedup.should_ingest("HighRAM", "obs-01", "alertmanager", now_ts=1060.0) is False
    assert dedup.should_ingest("HighRAM", "obs-01", "alertmanager", now_ts=1400.0) is True
    assert dedup.stats()[0]["occurrences"] == 3
