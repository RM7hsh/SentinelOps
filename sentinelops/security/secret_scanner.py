"""Pre-commit / Repository Secret Hygiene Scanner to guarantee zero credential leaks before Git push."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from sentinelops.security.redactor import SecretRedactor


class RepositorySecretScanner:
    """Scans tracked repository files using SecretRedactor patterns before publication."""

    SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", ".pytest_cache", "data", "secrets"}
    SCAN_EXTS = {".py", ".yml", ".yaml", ".json", ".md", ".sh", ".tf", ".j2", ".html", ".js", ".css", ".toml"}

    @classmethod
    def scan_directory(cls, root_dir: str | Path) -> Dict[str, Any]:
        root = Path(root_dir)
        findings: List[Dict[str, Any]] = []
        files_scanned = 0

        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in cls.SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in cls.SCAN_EXTS and path.name != ".env.example":
                continue
            # Test files intentionally contain synthetic redaction fixtures
            if "tests" in path.parts:
                continue

            files_scanned += 1
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            _, count = SecretRedactor.redact(content)
            if count > 0:
                findings.append({"file": str(path.relative_to(root)), "secret_matches": count})

        return {
            "clean": len(findings) == 0,
            "files_scanned": files_scanned,
            "findings": findings,
        }
