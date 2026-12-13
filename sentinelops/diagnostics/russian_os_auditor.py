"""Russian Enterprise Linux OS (Astra Linux SE, RED OS, ALT Linux) Read-Only Diagnostics & Posture."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class RussianOSProfile:
    distro_family: str  # astra | redos | alt | generic
    security_subsystem: str
    domain_stack: str
    safe_diagnostic_commands: List[str]
    hardening_rules: List[str]


class RussianOSDiagnostics:
    """Provides distribution-aware Read-Only commands and security posture checks."""

    PROFILES: Dict[str, RussianOSProfile] = {
        "astra": RussianOSProfile(
            distro_family="astra",
            security_subsystem="Parsec MAC (Мандатный контроль доступа) + ЗПС",
            domain_stack="ALD Pro (FreeIPA + Kerberos + SSSD)",
            safe_diagnostic_commands=[
                "pdp-flbl /var/log",
                "astra-modeswitch get",
                "systemctl status sssd",
                "journalctl -u sssd -n 30 --no-pager",
            ],
            hardening_rules=[
                "Never disable Parsec MAC or ZPS to troubleshoot permissions.",
                "Run sentinel-ro at integrity level 0 (low) with explicit read-only POSIX ACLs.",
                "Do not inspect raw Kerberos keytabs (/etc/krb5.keytab).",
            ],
        ),
        "redos": RussianOSProfile(
            distro_family="redos",
            security_subsystem="SELinux Enforcing + auditd",
            domain_stack="FreeIPA / Samba AD + SSSD",
            safe_diagnostic_commands=[
                "getenforce",
                "systemctl status auditd",
                "journalctl -t setroubleshoot -n 20 --no-pager",
                "ss -tulpn",
            ],
            hardening_rules=[
                "Never use setenforce 0 as a workaround; inspect AVC denials and propose restorecon via HITL.",
                "Use absolute paths in /etc/sudoers.d/sentinel-ro.",
            ],
        ),
        "alt": RussianOSProfile(
            distro_family="alt",
            security_subsystem="Alterator / TCB / systemd hardening",
            domain_stack="Samba AD DC / FreeIPA",
            safe_diagnostic_commands=[
                "systemctl status samba",
                "systemctl is-failed --all",
                "journalctl -p err -n 30 --no-pager",
                "df -h",
            ],
            hardening_rules=[
                "Keep /etc/sudoers.d/sentinel-ro limited strictly to read-only inspection binaries.",
            ],
        ),
    }

    @classmethod
    def detect_profile(cls, os_release_text: str) -> RussianOSProfile:
        low = (os_release_text or "").lower()
        if "astra" in low:
            return cls.PROFILES["astra"]
        if "red os" in low or "redos" in low or "ред ос" in low:
            return cls.PROFILES["redos"]
        if "alt " in low or "altlinux" in low:
            return cls.PROFILES["alt"]
        return RussianOSProfile(
            distro_family="generic",
            security_subsystem="Linux DAC + POSIX ACL + sudoers",
            domain_stack="Standard Linux / Kubernetes",
            safe_diagnostic_commands=["uname -a", "free -m", "df -h", "systemctl is-failed"],
            hardening_rules=["Enforce sentinel-ro dedicated SSH key and read-only sudoers whitelist."],
        )

    @staticmethod
    def parse_selinux_avc_denials(log_lines: List[str]) -> Dict[str, Any]:
        denials: List[Dict[str, str]] = []
        for ln in log_lines:
            if "avc:" in ln.lower() and "denied" in ln.lower():
                denials.append({"line": ln.strip()[:260]})
        return {"avc_denials_count": len(denials), "denials": denials[:15]}
