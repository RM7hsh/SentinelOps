"""Alertmanager & Zabbix Silence/Maintenance Window Guard & Flapping Suppressor."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class DedupRecord:
    fingerprint: str
    title: str
    first_seen: float
    last_seen: float
    occurrences: int


class AlertDeduplicator:
    """Suppresses duplicate webhook storms within a configurable cooldown window."""

    def __init__(self, cooldown_seconds: int = 300) -> None:
        self.cooldown_seconds = max(10, cooldown_seconds)
        self._seen: Dict[str, DedupRecord] = {}

    @staticmethod
    def compute_fingerprint(title: str, target_host: str, source: str) -> str:
        raw = f"{source.lower()}|{target_host.lower()}|{title.lower().strip()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def should_ingest(self, title: str, target_host: str, source: str, now_ts: float | None = None) -> bool:
        now = now_ts if now_ts is not None else time.time()
        fp = self.compute_fingerprint(title, target_host, source)
        rec = self._seen.get(fp)
        if rec and (now - rec.last_seen) < self.cooldown_seconds:
            rec.last_seen = now
            rec.occurrences += 1
            return False
        self._seen[fp] = DedupRecord(fp, title, now, now, (rec.occurrences + 1) if rec else 1)
        return True

    def stats(self) -> List[Dict[str, object]]:
        return [
            {"fingerprint": r.fingerprint, "title": r.title, "occurrences": r.occurrences}
            for r in self._seen.values()
        ]
