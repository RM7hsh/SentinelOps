"""Interactive SRE CLI formatting, Chaos walkthrough, and RBAC linter runner."""

from __future__ import annotations

from typing import Any, Dict, List

from sentinelops.core.rbac_simulator import RBACPolicySimulator
from sentinelops.security.secret_scanner import RepositorySecretScanner
from sentinelops.security.sudoers_parser import SudoersSecurityLinter


def format_ascii_table(headers: List[str], rows: List[List[Any]]) -> str:
    """Render clean fixed-width ASCII tables without external tabulate dependency."""
    widths = [len(h) for h in headers]
    str_rows = [[str(cell) for cell in row] for row in rows]
    for row in str_rows:
        for idx, val in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], len(val))

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    hdr = "| " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)) + " |"
    body = [
        "| " + " | ".join((r[i] if i < len(r) else "").ljust(widths[i]) for i in range(len(widths))) + " |"
        for r in str_rows
    ]
    return "\n".join([sep, hdr, sep, *body, sep])


def run_self_diagnostics(repo_root: str) -> Dict[str, Any]:
    """Run offline self-check across RBAC simulator, sudoers template, and repo secret hygiene."""
    rbac = RBACPolicySimulator.evaluate_matrix()
    secrets = RepositorySecretScanner.scan_directory(repo_root)
    sudoers_sample = (
        "Defaults:sentinel-ro !requiretty\n"
        "sentinel-ro ALL=(root) NOPASSWD: /usr/bin/journalctl *, /usr/bin/dmesg *, /usr/bin/ss -tulpn\n"
    )
    sudo_lint = SudoersSecurityLinter.lint_text(sudoers_sample)
    return {
        "rbac_matrix_passed": rbac["passed"],
        "repo_secrets_clean": secrets["clean"],
        "files_scanned": secrets["files_scanned"],
        "sudoers_lint_passed": sudo_lint["passed"],
    }
