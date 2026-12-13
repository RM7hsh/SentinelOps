"""Structured log classifiers for systemd/journald, kernel, Nginx, PostgreSQL, and MySQL."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class ClassifiedLogLine:
    timestamp: str
    service: str
    severity: str  # fatal | error | warn | info
    category: str  # oom | db_lock | http_5xx | network | auth | systemd | general
    message: str


class SystemLogClassifier:
    """Classifies raw heterogeneous infrastructure logs into actionable incident categories."""

    _PATTERNS = (
        ("oom", re.compile(r"(?i)(out of memory|oom-killer|killed process|status=9/kill)")),
        ("db_lock", re.compile(r"(?i)(lock wait timeout|deadlock|too many connections|pg_stat_activity|remaining connection slots)")),
        ("http_5xx", re.compile(r"(?i)(502 bad gateway|503 service|504 gateway|upstream timed out|connection refused)")),
        ("network", re.compile(r"(?i)(i/o timeout|servfail|policy denied|no route to host|reset by peer|link down)")),
        ("auth", re.compile(r"(?i)(permission denied|authentication failed|unauthorized|403 forbidden|avc:\s*denied)")),
        ("systemd", re.compile(r"(?i)(systemd\[\d+\]:.*(failed|exited|activating|restarted))")),
    )

    @classmethod
    def classify_lines(cls, lines: List[str]) -> Dict[str, Any]:
        classified: List[ClassifiedLogLine] = []
        cat_counts: Counter[str] = Counter()
        sev_counts: Counter[str] = Counter()

        for raw in lines:
            s = raw.strip()
            if not s:
                continue
            ts_m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)", s)
            ts = ts_m.group(1) if ts_m else ""

            svc_m = re.search(r"\b([a-zA-Z0-9_.-]+)(?:\[\d+\])?:", s)
            svc = svc_m.group(1) if svc_m else "unknown"

            low = s.lower()
            if any(k in low for k in ("fatal", "panic", "crit", "killed", "emerg")):
                sev = "fatal"
            elif any(k in low for k in ("error", "err ", "fail", "denied", "503", "timeout")):
                sev = "error"
            elif "warn" in low:
                sev = "warn"
            else:
                sev = "info"

            category = "general"
            for cat, pat in cls._PATTERNS:
                if pat.search(s):
                    category = cat
                    break

            cat_counts[category] += 1
            sev_counts[sev] += 1
            classified.append(ClassifiedLogLine(ts, svc, sev, category, s[:280]))

        dominant = cat_counts.most_common(1)[0][0] if cat_counts else "general"
        return {
            "total_lines": len(classified),
            "dominant_category": dominant,
            "category_counts": dict(cat_counts),
            "severity_counts": dict(sev_counts),
            "highlights": [
                {"ts": c.timestamp, "service": c.service, "severity": c.severity, "category": c.category, "msg": c.message}
                for c in classified
                if c.severity in ("fatal", "error")
            ][:20],
        }
