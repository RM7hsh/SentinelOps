"""Tests for CISLinuxBenchmarkAuditor and HoltTrendForecaster."""

from sentinelops.analytics.trend_forecaster import HoltTrendForecaster
from sentinelops.security.compliance_cis import CISLinuxBenchmarkAuditor


def test_cis_linux_benchmark_auditor_pass_and_fail() -> None:
    good_sysctl = "\n".join(
        [
            "kernel.randomize_va_space = 2",
            "fs.suid_dumpable = 0",
            "net.ipv4.conf.all.accept_redirects = 0",
            "net.ipv4.conf.all.send_redirects = 0",
            "net.ipv4.conf.all.accept_source_route = 0",
            "net.ipv4.tcp_syncookies = 1",
            "net.ipv4.conf.all.rp_filter = 1",
            "net.ipv4.icmp_ignore_bogus_error_responses = 1",
            "kernel.kptr_restrict = 2",
            "kernel.dmesg_restrict = 1",
        ]
    )
    res_ok = CISLinuxBenchmarkAuditor.audit_sysctl(good_sysctl)
    assert res_ok["score_pct"] == 100
    assert res_ok["passed"] == res_ok["total"]

    bad_sysctl = "kernel.randomize_va_space = 0\nfs.suid_dumpable = 1\n"
    res_bad = CISLinuxBenchmarkAuditor.audit_sysctl(bad_sysctl)
    assert res_bad["score_pct"] == 0
    assert res_bad["passed"] == 0


def test_holt_trend_forecaster_predicts_growth() -> None:
    forecaster = HoltTrendForecaster(alpha=0.4, beta=0.2)
    band = forecaster.forecast([50.0, 55.0, 60.0, 65.0, 70.0, 75.0], horizon=4)
    assert len(band.predicted_values) == 4
    assert band.trend_slope > 4.0
    assert band.predicted_values[-1] > 85.0
    assert band.upper_bound[0] >= band.predicted_values[0] >= band.lower_bound[0]

    cmp = HoltTrendForecaster.compare_weekday_baseline([80.0, 82.0], [40.0, 40.0])
    assert cmp["deviation_pct"] > 95.0
