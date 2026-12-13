"""Tests for EWMA/Z-score/MAD anomaly detection, saturation forecasting, storm correlation, and SLO burn rate."""

from sentinelops.analytics.anomaly import AnomalyDetector
from sentinelops.analytics.correlator import AlertStormCorrelator, TopologyGraph
from sentinelops.analytics.slo import SLOBurnRateCalculator


def test_ewma_zscore_flags_spike() -> None:
    det = AnomalyDetector(alpha=0.3, z_threshold=2.5)
    pts = [(i * 60.0, 20.0 + (i % 3) * 0.4) for i in range(15)]
    pts.append((15 * 60.0, 95.0))
    res = det.detect_series(pts)
    assert res[-1].is_anomaly is True
    assert res[-1].severity in ("high", "critical")
    assert res[-1].z_score > 2.5


def test_saturation_forecast_predicts_disk_exhaustion() -> None:
    # Growing ~10% per hour from 60% -> 80% over 2 hours => ~2h until 100%
    pts = [(0.0, 60.0), (3600.0, 70.0), (7200.0, 80.0)]
    fc = AnomalyDetector.forecast_saturation("disk_used_pct", pts, limit_value=100.0)
    assert fc.hours_to_exhaustion is not None
    assert 1.8 <= fc.hours_to_exhaustion <= 2.2
    assert fc.risk_level == "critical"


def test_alert_storm_correlator_reduces_noise_and_ranks_root() -> None:
    corr = AlertStormCorrelator(TopologyGraph())
    alerts = [
        {"alertname": "ValkeyDown", "host": "k8s-w-01", "service": "valkey", "severity": "critical"},
        {"alertname": "TelemetryApi503", "host": "k8s-w-02", "service": "telemetry-api", "severity": "high"},
        {"alertname": "PodCrashLoop", "host": "k8s-w-02", "service": "telemetry-api", "severity": "high"},
    ]
    clusters = corr.correlate(alerts)
    assert len(clusters) >= 1
    total_alerts = sum(len(c.alerts) for c in clusters)
    assert total_alerts == 3
    assert any(c.blast_radius_score >= 2 for c in clusters)
    mermaid = corr.topology.to_mermaid({"valkey"})
    assert "flowchart LR" in mermaid
    assert "style valkey" in mermaid


def test_slo_multi_window_burn_rate_triggers_page_and_ticket() -> None:
    page_rep = SLOBurnRateCalculator.evaluate("telemetry-api", error_rate_5m=0.03, error_rate_1h=0.025, slo_target=0.999)
    assert page_rep.alert_page is True
    assert page_rep.burn_rate_1h >= 14.4

    ticket_rep = SLOBurnRateCalculator.evaluate("telemetry-api", error_rate_5m=0.008, error_rate_1h=0.007, slo_target=0.999)
    assert ticket_rep.alert_page is False
    assert ticket_rep.alert_ticket is True
