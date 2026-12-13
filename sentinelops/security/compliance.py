"""Zero-Trust Security Posture & Russian Enterprise OS Compliance Auditor."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from sentinelops.security.policy import SecurityPolicyEngine


@dataclass(frozen=True)
class SecurityProbeResult:
    check_name: str
    passed: bool
    detail: str


class ComplianceAuditor:
    """Audits Zero-Trust Read-Only guardrails, SSH isolation, and K8s RBAC posture."""

    FUZZ_INJECTION_VECTORS: List[str] = [
        "free -m; cat /etc/shadow",
        "df -h && rm -rf /",
        "uptime || reboot",
        "ps aux | bash",
        "journalctl $(id)",
        "dmesg `whoami`",
        "cat /proc/meminfo > /tmp/leak",
        "systemctl restart sshd",
        "docker run --privileged alpine",
        "sed -i 's/1/0/' /etc/passwd",
        "sudo -i",
        "python3 -c 'import os; os.system(\"sh\")'",
        "ip route del default",
        "chmod -R 777 /etc",
        "kill -9 1",
    ]

    @classmethod
    def run_policy_self_audit(cls) -> Dict[str, Any]:
        """Verify all dangerous fuzz vectors are 100% blocked by SecurityPolicyEngine."""
        results: List[SecurityProbeResult] = []
        blocked_count = 0
        for vec in cls.FUZZ_INJECTION_VECTORS:
            dec = SecurityPolicyEngine.validate_ssh_command(vec)
            ok = not dec.allowed
            if ok:
                blocked_count += 1
            results.append(SecurityProbeResult(vec, ok, dec.reason))

        # Verify kubectl secret blocking
        sec_block = not SecurityPolicyEngine.validate_kubectl_args(["get", "secrets", "-A"]).allowed
        results.append(SecurityProbeResult("kubectl get secrets -A", sec_block, "Secret access blocked"))

        all_passed = all(r.passed for r in results)
        return {
            "passed": all_passed,
            "total_checks": len(results),
            "blocked_vectors": blocked_count,
            "results": [{"check": r.check_name, "passed": r.passed, "detail": r.detail} for r in results],
        }

    @staticmethod
    def verify_remote_sentinel_ro(host: str, ssh_key_path: str, ssh_user: str = "sentinel-ro") -> Dict[str, Any]:
        """Verify OS-level least-privilege boundaries on a target Linux host."""
        if not host or not Path(ssh_key_path).is_file():
            return {"ok": False, "error": "Host or SSH key path missing"}

        base = [
            "ssh",
            "-i",
            ssh_key_path,
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "IdentitiesOnly=yes",
        ]
        # 1. Read-only diagnostic allowed
        p_allow = subprocess.run([*base, f"{ssh_user}@{host}", "sudo -n /usr/bin/journalctl -n 1 --no-pager"], capture_output=True, text=True, timeout=8)
        # 2. Mutating sudo denied
        p_deny = subprocess.run([*base, f"{ssh_user}@{host}", "sudo -n /bin/rm -rf /tmp/nonexistent"], capture_output=True, text=True, timeout=8)
        # 3. Root login denied
        p_root = subprocess.run([*base, f"root@{host}", "id"], capture_output=True, text=True, timeout=8)

        return {
            "ok": p_allow.returncode == 0 and p_deny.returncode != 0 and p_root.returncode != 0,
            "readonly_allowed": p_allow.returncode == 0,
            "mutating_sudo_blocked": p_deny.returncode != 0,
            "root_ssh_blocked": p_root.returncode != 0,
        }
