"""FSTEC Order #21/#239, CIS Linux/Kubernetes, and Russian Enterprise OS Compliance Matrix.

Evaluates infrastructure read-only configurations against concrete controls for:
- Astra Linux Special Edition 1.7/1.8 (Parsec MAC, ZPS/digsig, ALD Pro Kerberos)
- RED OS / Alt Linux (systemd sandboxing, SSHD, sudoers, auditd)
- Kubernetes RBAC & PodSecurity Admission (Zero-Trust non-secret agent posture)
- Docker / container runtime isolation
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence


@dataclass(frozen=True)
class ComplianceControlSpec:
    """Declarative specification of a single compliance verification check."""

    control_id: str
    framework: str  # FSTEC-239 | CIS-Linux | CIS-K8s | Sentinel-ZeroTrust
    category: str
    title: str
    severity: str  # critical | high | medium | low
    weight: int
    audit_cmd_ro: str
    remediation_hint: str
    check_key: str
    expected_value: Any = True


CONTROL_CATALOG: List[ComplianceControlSpec] = [
    ComplianceControlSpec(
        "FSTEC-IAC-01", "FSTEC-239", "Access Control",
        "Dedicated non-root service account for SentinelOps SSH", "critical", 10,
        "id sentinel-ro && grep sentinel-ro /etc/passwd",
        "Create non-privileged service user `sentinel-ro` with locked password.",
        "dedicated_non_root_user", True,
    ),
    ComplianceControlSpec(
        "FSTEC-IAC-02", "FSTEC-239", "Access Control",
        "Passwordless sudo restricted strictly to explicit read-only binaries (NO wildcard / NOPASSWD:ALL)", "critical", 10,
        "sudo -l -U sentinel-ro",
        "Restrict `/etc/sudoers.d/sentinel-ro` to exact paths with `-n` flags and validate via `visudo -cf`.",
        "scoped_sudoers_no_wildcard", True,
    ),
    ComplianceControlSpec(
        "FSTEC-IAC-03", "FSTEC-239", "Authentication",
        "SSH Root login disabled (`PermitRootLogin no`) and password auth disabled", "critical", 10,
        "sshd -T | grep -E 'permitrootlogin|passwordauthentication'",
        "Enforce `PermitRootLogin no` and `PasswordAuthentication no` in `/etc/ssh/sshd_config.d/99-hardening.conf`.",
        "ssh_key_only_no_root", True,
    ),
    ComplianceControlSpec(
        "FSTEC-ASTRA-01", "FSTEC-239", "Russian OS Hardening",
        "Astra Linux Closed Software Environment (ЗПС / digsig) enabled in strict mode", "high", 8,
        "astra-digsig-control status || cat /etc/digsig/digsig_initramfs.conf",
        "Enable `DIGSIG_MODE=1` and sign custom binaries via ГОСТ 34.10 keys.",
        "astra_zps_enabled", True,
    ),
    ComplianceControlSpec(
        "FSTEC-ASTRA-02", "FSTEC-239", "Russian OS Hardening",
        "Parsec Mandatory Access Control (MAC) non-zero audit trail active", "high", 8,
        "pdp-id && pdpl-file -d /var/log/auth.log",
        "Run Parsec MAC subsystem (`astra-modeswitch`) and assign least-privilege integrity level (`pdp-flbl`).",
        "parsec_mac_active", True,
    ),
    ComplianceControlSpec(
        "FSTEC-LOG-01", "FSTEC-239", "Audit Logging",
        "Linux auditd immutable rules active for sudoers, sshd_config, and PAM changes", "high", 7,
        "auditctl -l && auditctl -s",
        "Configure `/etc/audit/rules.d/sentinel.rules` monitoring `/etc/sudoers.d` and `/etc/ssh/sshd_config`.",
        "auditd_rules_loaded", True,
    ),
    ComplianceControlSpec(
        "CIS-LNX-01", "CIS-Linux", "Kernel Hardening",
        "ASLR randomized virtual memory (`kernel.randomize_va_space = 2`)", "medium", 5,
        "sysctl -n kernel.randomize_va_space",
        "Set `kernel.randomize_va_space = 2` in `/etc/sysctl.d/99-cis.conf`.",
        "aslr_full", True,
    ),
    ComplianceControlSpec(
        "CIS-LNX-02", "CIS-Linux", "Kernel Hardening",
        "IP forwarding & ICMP redirects disabled on non-router hosts", "medium", 5,
        "sysctl -n net.ipv4.conf.all.accept_redirects",
        "Disable `accept_redirects` and `send_redirects` on workload hosts.",
        "icmp_redirects_disabled", True,
    ),
    ComplianceControlSpec(
        "CIS-LNX-03", "CIS-Linux", "Filesystem",
        "Separate `/tmp` / `/var/log` mount options (`noexec,nosuid,nodev`)", "medium", 5,
        "findmnt -no OPTIONS /tmp",
        "Mount `/tmp` with `nodev,nosuid,noexec` in `/etc/fstab`.",
        "tmp_hardened_mount", True,
    ),
    ComplianceControlSpec(
        "CIS-K8S-01", "CIS-K8s", "Kubernetes RBAC",
        "SentinelOps ServiceAccount denies `secrets`, `create`, `patch`, `delete`, `exec` cluster-wide", "critical", 10,
        "kubectl auth can-i get secrets --as=system:serviceaccount:telemetry:sentinel-ro",
        "Bind strictly read-only ClusterRole excluding `secrets` and `pods/exec`.",
        "k8s_no_secrets_no_exec", True,
    ),
    ComplianceControlSpec(
        "CIS-K8S-02", "CIS-K8s", "Kubernetes PodSecurity",
        "PodSecurity Admission `restricted` profile enforced on application namespaces", "high", 8,
        "kubectl get ns -L pod-security.kubernetes.io/enforce",
        "Label namespaces with `pod-security.kubernetes.io/enforce=restricted`.",
        "k8s_psa_restricted", True,
    ),
    ComplianceControlSpec(
        "CIS-K8S-03", "CIS-K8s", "Network Security",
        "Default-deny NetworkPolicy present in workload namespaces", "high", 7,
        "kubectl get networkpolicies -A",
        "Deploy CiliumNetworkPolicy / standard NetworkPolicy default-deny ingress/egress.",
        "k8s_network_policy_default_deny", True,
    ),
    ComplianceControlSpec(
        "SNT-ZT-01", "Sentinel-ZeroTrust", "LLM Privacy",
        "Two-pass secret & PII redaction active before external LLM prompt dispatch", "critical", 10,
        "curl -fsS http://127.0.0.1:8088/api/security/posture",
        "Keep `SecretRedactor` enabled on every MCP tool result and prompt bundle.",
        "llm_pii_redaction_active", True,
    ),
    ComplianceControlSpec(
        "SNT-ZT-02", "Sentinel-ZeroTrust", "Execution Safety",
        "Write/remediation commands strictly gated by Human-in-the-Loop (HITL) cryptographic approval", "critical", 10,
        "curl -fsS http://127.0.0.1:8088/api/security/posture",
        "Never auto-approve `ActionRisk.HIGH` playbooks without verified operator approval.",
        "hitl_write_gate_enabled", True,
    ),
    ComplianceControlSpec(
        "SNT-ZT-03", "Sentinel-ZeroTrust", "Container Isolation",
        "SentinelOps container runs as non-root UID (`sentinel`) with immutable rootfs option", "high", 7,
        "docker inspect sentinelops --format '{{.Config.User}}'",
        "Keep `USER sentinel` in Dockerfile and mount SSH/K8s secrets `:ro`.",
        "container_non_root", True,
    ),
]


@dataclass
class ControlEvaluationResult:
    """Single evaluated FSTEC / CIS control status."""

    control_id: str
    framework: str
    category: str
    title: str
    severity: str
    weight: int
    passed: bool
    observed_value: Any
    remediation_hint: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "framework": self.framework,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "weight": self.weight,
            "passed": self.passed,
            "observed": self.observed_value,
            "remediation": self.remediation_hint if not self.passed else "",
        }


class FSTECComplianceEvaluator:
    """Evaluates live host/cluster posture facts against FSTEC, CIS, and Zero-Trust catalogs."""

    def __init__(self, catalog: Sequence[ComplianceControlSpec] = CONTROL_CATALOG) -> None:
        self.catalog = list(catalog)

    def evaluate(
        self,
        facts: Mapping[str, Any],
        frameworks: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Scores collected read-only facts against the control catalog."""
        target_fw = {f.lower() for f in frameworks} if frameworks else None
        results: List[ControlEvaluationResult] = []

        total_weight = 0
        earned_weight = 0
        by_framework: Dict[str, Dict[str, int]] = {}

        for ctrl in self.catalog:
            if target_fw and ctrl.framework.lower() not in target_fw:
                continue
            observed = facts.get(ctrl.check_key, False)
            passed = bool(observed == ctrl.expected_value)
            total_weight += ctrl.weight
            if passed:
                earned_weight += ctrl.weight

            fw_bucket = by_framework.setdefault(ctrl.framework, {"passed": 0, "failed": 0})
            fw_bucket["passed" if passed else "failed"] += 1

            results.append(
                ControlEvaluationResult(
                    control_id=ctrl.control_id,
                    framework=ctrl.framework,
                    category=ctrl.category,
                    title=ctrl.title,
                    severity=ctrl.severity,
                    weight=ctrl.weight,
                    passed=passed,
                    observed_value=observed,
                    remediation_hint=ctrl.remediation_hint,
                )
            )

        score_pct = round((earned_weight / max(1, total_weight)) * 100.0, 2)
        critical_failures = [
            r.to_dict() for r in results if not r.passed and r.severity == "critical"
        ]
        all_failures = [r.to_dict() for r in results if not r.passed]

        tier = "PLATINUM_COMPLIANT"
        if critical_failures or score_pct < 70.0:
            tier = "NON_COMPLIANT"
        elif score_pct < 90.0:
            tier = "PARTIALLY_COMPLIANT"

        return {
            "compliance_score_pct": score_pct,
            "tier": tier,
            "controls_evaluated": len(results),
            "controls_passed": sum(1 for r in results if r.passed),
            "controls_failed": len(all_failures),
            "critical_failures": critical_failures,
            "framework_breakdown": by_framework,
            "failed_controls": all_failures,
            "all_controls": [r.to_dict() for r in results],
        }

    @staticmethod
    def parse_sshd_test_output(raw_sshd_t: str) -> Dict[str, Any]:
        """Extracts key SSHD compliance booleans from `sshd -T` output."""
        kv: Dict[str, str] = {}
        for line in raw_sshd_t.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                kv[parts[0].lower()] = parts[1].lower()
        return {
            "permit_root_login": kv.get("permitrootlogin", "yes"),
            "password_authentication": kv.get("passwordauthentication", "yes"),
            "pubkey_authentication": kv.get("pubkeyauthentication", "no"),
            "ssh_key_only_no_root": (
                kv.get("permitrootlogin") in ("no", "prohibit-password")
                and kv.get("passwordauthentication") == "no"
                and kv.get("pubkeyauthentication") == "yes"
            ),
        }

    @staticmethod
    def parse_sysctl_output(raw_sysctl: str) -> Dict[str, Any]:
        """Parses `sysctl` kernel hardening keys into compliance facts."""
        kv: Dict[str, str] = {}
        for line in raw_sysctl.splitlines():
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
        return {
            "aslr_full": kv.get("kernel.randomize_va_space") == "2",
            "icmp_redirects_disabled": (
                kv.get("net.ipv4.conf.all.accept_redirects") == "0"
                and kv.get("net.ipv4.conf.default.accept_redirects") == "0"
            ),
        }
