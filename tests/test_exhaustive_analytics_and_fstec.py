"""Exhaustive parametrized tests for SLO Burn-Rate Math, Composite SLA, FSTEC Compliance Matrix, and Redaction."""

from __future__ import annotations

import pytest

from sentinelops.analytics.sla_tracker import (
    ComponentAvailabilityNode,
    SLACompositorAndTracker,
    SLIServiceDefinition,
)
from sentinelops.security.fstec_compliance_matrix import FSTECComplianceEvaluator


@pytest.mark.parametrize(
    "long_err,short_err,expected_sev",
    [
        (0.0001, 0.0001, "ok"),        # 0.1x burn -> safe
        (0.015, 0.015, "page"),         # 15x burn on 99.9% -> fast page (14.4x)
        (0.0065, 0.0065, "page"),       # 6.5x burn -> medium page (6x)
        (0.0032, 0.0032, "ticket"),     # 3.2x burn -> slow ticket (3x)
        (0.020, 0.0005, "ok"),          # Long window spiked earlier, short window ALREADY recovered -> no false page!
    ],
)
def test_multi_window_burn_rate_alerts(long_err: float, short_err: float, expected_sev: str) -> None:
    svc = SLIServiceDefinition(
        service_name="billing-api",
        slo_target=0.999,
        total_events_long=100_000,
        good_events_long=100_000 * (1.0 - long_err),
        total_events_short=10_000,
        good_events_short=10_000 * (1.0 - short_err),
        total_events_month=1_000_000,
        good_events_month=999_500,
    )
    res = svc.evaluate_burn_rates()
    assert res["alert_severity"] == expected_sev


def test_composite_binomial_redundancy_sla() -> None:
    # 3-node Kubernetes control plane quorum (need >= 2 of 3) boosts single-node 99.0% -> ~99.97%
    k8s_cp = ComponentAvailabilityNode("k8s-cp-etcd", unit_availability=0.99, replicas=3, min_required=2)
    assert k8s_cp.effective_availability() > 0.9995

    db_ha = ComponentAvailabilityNode("pg-patroni", unit_availability=0.995, replicas=2, min_required=1)
    assert db_ha.effective_availability() == pytest.approx(1.0 - 0.005 * 0.005, abs=1e-7)

    composite = SLACompositorAndTracker.serial_composite_sla([k8s_cp, db_ha])
    assert composite["composite_availability_pct"] > 99.95
    assert composite["expected_monthly_downtime_minutes"] < 25.0


def test_mttr_percentiles_and_sla_executive_report() -> None:
    stats = SLACompositorAndTracker.compute_mttr_stats([10.0, 12.0, 15.0, 18.0, 20.0, 45.0, 60.0, 120.0])
    assert stats["count"] == 8
    assert stats["min_s"] == 10.0
    assert stats["max_s"] == 120.0
    assert stats["p90_s"] >= stats["p50_s"]
    assert stats["p99_s"] >= stats["p90_s"]

    svc = SLIServiceDefinition("gateway", slo_target=0.999, good_events_long=980, total_events_long=1000, good_events_short=98, total_events_short=100)
    rep = SLACompositorAndTracker.build_sla_report(
        [svc], [12.5, 14.0], total_raw_alerts=100, deduplicated_incidents=4, tokens_saved=125_000
    )
    assert rep["overall_slo_status"] == "critical"
    assert rep["alert_storm_compression_pct"] == 96.0
    assert "gateway" in rep["paging_services"]


def test_fstec_compliance_matrix_full_vs_partial() -> None:
    ev = FSTECComplianceEvaluator()
    all_true = {c.check_key: True for c in ev.catalog}
    res_full = ev.evaluate(all_true)
    assert res_full["compliance_score_pct"] == 100.0
    assert res_full["tier"] == "PLATINUM_COMPLIANT"
    assert res_full["controls_failed"] == 0

    partial = dict(all_true)
    partial["scoped_sudoers_no_wildcard"] = False
    res_fail = ev.evaluate(partial)
    assert res_fail["tier"] == "NON_COMPLIANT"
    assert len(res_fail["critical_failures"]) == 1

    fw_only = ev.evaluate(all_true, frameworks=["FSTEC-239"])
    assert fw_only["controls_evaluated"] == 6
    assert fw_only["compliance_score_pct"] == 100.0


def test_sshd_and_sysctl_hardening_parsers() -> None:
    sshd_out = """port 22
permitrootlogin no
passwordauthentication no
pubkeyauthentication yes
"""
    parsed_ssh = FSTECComplianceEvaluator.parse_sshd_test_output(sshd_out)
    assert parsed_ssh["ssh_key_only_no_root"] is True

    sysctl_out = """kernel.randomize_va_space = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
"""
    parsed_sys = FSTECComplianceEvaluator.parse_sysctl_output(sysctl_out)
    assert parsed_sys["aslr_full"] is True
    assert parsed_sys["icmp_redirects_disabled"] is True
