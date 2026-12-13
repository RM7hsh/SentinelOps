"""CIS Linux Benchmark Read-Only Hardening Auditor (sysctl, permissions, PAM, kernel flags)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class CISCheck:
    control_id: str
    title: str
    passed: bool
    observed: str
    expected: str
    remediation: str


class CISLinuxBenchmarkAuditor:
    """Evaluates read-only kernel sysctl and permission snapshots against CIS Level 1 Server controls."""

    REQUIRED_SYSCTLS: Dict[str, tuple[str, str, str]] = {
        "kernel.randomize_va_space": ("2", "CIS-1.5.2", "Enable full ASLR"),
        "fs.suid_dumpable": ("0", "CIS-1.5.1", "Restrict core dumps of SUID programs"),
        "net.ipv4.conf.all.accept_redirects": ("0", "CIS-3.3.2", "Disable ICMP redirects"),
        "net.ipv4.conf.all.send_redirects": ("0", "CIS-3.2.2", "Disable packet send redirects"),
        "net.ipv4.conf.all.accept_source_route": ("0", "CIS-3.3.1", "Disable source-routed packets"),
        "net.ipv4.tcp_syncookies": ("1", "CIS-3.3.8", "Enable TCP SYN cookies"),
        "net.ipv4.conf.all.rp_filter": ("1", "CIS-3.3.7", "Enable reverse path filtering"),
        "net.ipv4.icmp_ignore_bogus_error_responses": ("1", "CIS-3.3.6", "Ignore bogus ICMP errors"),
        "kernel.kptr_restrict": ("1", "CIS-1.5.4", "Restrict kernel pointer exposure"),
        "kernel.dmesg_restrict": ("1", "CIS-1.5.5", "Restrict unprivileged dmesg access"),
    }

    @classmethod
    def parse_sysctl_output(cls, stdout: str) -> Dict[str, str]:
        parsed: Dict[str, str] = {}
        for ln in (stdout or "").splitlines():
            if "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            parsed[k.strip()] = v.strip()
        return parsed

    @classmethod
    def audit_sysctl(cls, sysctl_stdout: str) -> Dict[str, Any]:
        values = cls.parse_sysctl_output(sysctl_stdout)
        checks: List[CISCheck] = []
        for param, (expected, cid, title) in cls.REQUIRED_SYSCTLS.items():
            obs = values.get(param, "<unset>")
            ok = obs == expected or (param == "kernel.kptr_restrict" and obs in ("1", "2"))
            checks.append(
                CISCheck(
                    control_id=cid,
                    title=f"{title} ({param})",
                    passed=ok,
                    observed=obs,
                    expected=expected,
                    remediation=f"sysctl -w {param}={expected}",
                )
            )
        passed_cnt = sum(1 for c in checks if c.passed)
        return {
            "score_pct": int(round((passed_cnt / len(checks)) * 100)),
            "passed": passed_cnt,
            "total": len(checks),
            "checks": [
                {
                    "id": c.control_id,
                    "title": c.title,
                    "passed": c.passed,
                    "observed": c.observed,
                    "expected": c.expected,
                    "remediation": c.remediation,
                }
                for c in checks
            ],
        }
