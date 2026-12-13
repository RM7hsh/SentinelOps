"""Zabbix Trigger Flapping Detector, Severity Classifier, and Item History Analyzer."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List


class ZabbixProblemAnalyzer:
    """Detects flapping triggers, unacknowledged disasters, and recurring host problems."""

    SEVERITY_LABELS = {
        0: "Not classified",
        1: "Information",
        2: "Warning",
        3: "Average",
        4: "High",
        5: "Disaster",
    }

    @classmethod
    def summarize_problems(cls, problems: List[Dict[str, Any]]) -> Dict[str, Any]:
        sev_counts: Counter[str] = Counter()
        obj_counts: Counter[str] = Counter()
        unack_high: List[Dict[str, Any]] = []

        for p in problems:
            sev_int = int(p.get("severity") or 0)
            sev_lbl = cls.SEVERITY_LABELS.get(sev_int, "Unknown")
            sev_counts[sev_lbl] += 1
            obj_id = str(p.get("objectid") or p.get("name") or "")
            if obj_id:
                obj_counts[obj_id] += 1

            acked = str(p.get("acknowledged") or "0") == "1"
            resolved = str(p.get("r_eventid") or "0") != "0"
            if sev_int >= 4 and not acked and not resolved:
                unack_high.append(
                    {
                        "eventid": p.get("eventid"),
                        "name": p.get("name"),
                        "severity": sev_lbl,
                    }
                )

        flapping = [{"trigger_id": k, "occurrences": v} for k, v in obj_counts.items() if v >= 3]
        return {
            "total_problems": len(problems),
            "by_severity": dict(sev_counts),
            "unacknowledged_high_or_disaster": unack_high[:20],
            "flapping_triggers": flapping,
        }
