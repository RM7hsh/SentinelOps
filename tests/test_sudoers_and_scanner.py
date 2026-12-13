"""Tests for SudoersSecurityLinter, RepositorySecretScanner, and CLI diagnostics."""

from pathlib import Path

from sentinelops.cli.diagnostics_cmd import format_ascii_table, run_self_diagnostics
from sentinelops.security.sudoers_parser import SudoersSecurityLinter


def test_sudoers_linter_accepts_whitelisted_and_rejects_gtfobins() -> None:
    good = (
        "Defaults:sentinel-ro !requiretty\n"
        "sentinel-ro ALL=(root) NOPASSWD: /usr/bin/journalctl *, /usr/bin/dmesg *, /usr/bin/docker ps *\n"
    )
    assert SudoersSecurityLinter.lint_text(good)["passed"] is True

    bad = "sentinel-ro ALL=(root) NOPASSWD: ALL, /usr/bin/vim /etc/hosts, python3 -c\n"
    res = SudoersSecurityLinter.lint_text(bad)
    assert res["passed"] is False
    assert res["findings_count"] >= 3


def test_repo_self_diagnostics_and_ascii_table() -> None:
    repo_root = str(Path(__file__).resolve().parent.parent)
    diag = run_self_diagnostics(repo_root)
    assert diag["rbac_matrix_passed"] is True
    assert diag["repo_secrets_clean"] is True
    assert diag["sudoers_lint_passed"] is True

    tbl = format_ascii_table(["Agent", "Tokens"], [["Planner", "1102"], ["Baseline", "60000"]])
    assert "Planner" in tbl and "60000" in tbl
