"""SSH Daemon Configuration & Authorized Keys Zero-Trust Auditor."""

from __future__ import annotations

from typing import Any, Dict, List


class SSHHardeningAuditor:
    """Audits `/etc/ssh/sshd_config` and `authorized_keys` against Zero-Trust Linux baselines."""

    @staticmethod
    def audit_sshd_config(config_text: str) -> Dict[str, Any]:
        settings: Dict[str, str] = {}
        for raw in (config_text or "").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if len(parts) == 2:
                settings[parts[0].lower()] = parts[1].strip().lower()

        findings: List[Dict[str, str]] = []
        if settings.get("permitrootlogin", "prohibit-password") not in ("no", "prohibit-password"):
            findings.append({"rule": "SSH-01", "severity": "critical", "msg": "PermitRootLogin should be 'no'"})
        if settings.get("passwordauthentication", "yes") != "no":
            findings.append({"rule": "SSH-02", "severity": "high", "msg": "PasswordAuthentication should be 'no'"})
        if settings.get("permitemptypasswords", "no") != "no":
            findings.append({"rule": "SSH-03", "severity": "critical", "msg": "PermitEmptyPasswords must be 'no'"})
        if settings.get("kbdinteractiveauthentication", "yes") == "yes":
            findings.append({"rule": "SSH-04", "severity": "warning", "msg": "Disable KbdInteractiveAuthentication if key-only"})

        return {
            "passed": not any(f["severity"] in ("critical", "high") for f in findings),
            "findings": findings,
        }

    @staticmethod
    def audit_authorized_keys(keys_text: str) -> Dict[str, Any]:
        weak_keys: List[str] = []
        strong_keys = 0
        for idx, raw in enumerate((keys_text or "").splitlines(), start=1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if "ssh-dss" in s or "ssh-rsa " in s:
                weak_keys.append(f"Line {idx}: legacy key type (prefer ssh-ed25519)")
            elif "ssh-ed25519" in s or "ecdsa-sha2" in s:
                strong_keys += 1
        return {
            "strong_keys": strong_keys,
            "weak_keys": weak_keys,
            "compliant": len(weak_keys) == 0 and strong_keys > 0,
        }
