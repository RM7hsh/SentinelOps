"""Static Sudoers Drop-In Linter: validates least-privilege /etc/sudoers.d/* files for security defects."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class SudoersFinding:
    line_number: int
    severity: str  # critical | high | warning
    rule_id: str
    message: str


class SudoersSecurityLinter:
    """Audits sudoers drop-ins against Zero-Trust Read-Only best practices."""

    DANGEROUS_BINARIES = (
        "vim",
        "vi",
        "nano",
        "less",
        "more",
        "awk",
        "python",
        "python3",
        "perl",
        "ruby",
        "bash",
        "sh",
        "zsh",
        "find",
        "env",
        "tar",
        "tee",
        "docker",
    )

    @classmethod
    def lint_text(cls, content: str) -> Dict[str, Any]:
        findings: List[SudoersFinding] = []
        lines = (content or "").splitlines()

        for idx, raw in enumerate(lines, start=1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue

            if re.search(r"NOPASSWD:\s*ALL\b", ln):
                findings.append(
                    SudoersFinding(idx, "critical", "SUD-001", "Unrestricted 'NOPASSWD: ALL' violates least-privilege policy.")
                )

            if "NOPASSWD:" in ln:
                cmd_part = ln.split("NOPASSWD:", 1)[1]
                for item in [c.strip() for c in cmd_part.split(",") if c.strip()]:
                    if item == "*":
                        findings.append(SudoersFinding(idx, "critical", "SUD-002", "Bare wildcard '*' in sudoers grants arbitrary execution."))
                    # Check relative paths
                    tok = item.split()[0] if item.split() else ""
                    if tok and not tok.startswith("/") and tok != "\\":
                        findings.append(SudoersFinding(idx, "high", "SUD-003", f"Relative binary path '{tok}' must be absolute."))
                    # Check dangerous escape binaries (except safe docker wrapper / restricted docker subcommands)
                    base_bin = tok.rsplit("/", 1)[-1]
                    if base_bin in cls.DANGEROUS_BINARIES:
                        if base_bin == "docker" and any(sub in item for sub in ("ps", "logs", "inspect", "stats", "top")):
                            continue
                        findings.append(
                            SudoersFinding(idx, "critical", "SUD-004", f"Interactive/GTFOBins-capable binary '{base_bin}' exposed in sudoers.")
                        )

        return {
            "passed": not any(f.severity in ("critical", "high") for f in findings),
            "findings_count": len(findings),
            "findings": [
                {"line": f.line_number, "severity": f.severity, "rule_id": f.rule_id, "message": f.message}
                for f in findings
            ],
        }
