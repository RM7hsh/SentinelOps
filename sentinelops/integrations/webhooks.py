"""Multi-source webhook normalizers: Alertmanager v2, Zabbix Action JSON, and Grafana Alerting."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class NormalizedAlert:
    title: str
    description: str
    target_host: str
    severity: str
    source: str
    labels: Dict[str, Any]


def normalize_alertmanager_payload(payload: Dict[str, Any]) -> List[NormalizedAlert]:
    alerts = payload.get("alerts") or []
    out: List[NormalizedAlert] = []
    for al in alerts:
        if str(al.get("status", "")).lower() == "resolved":
            continue
        labels = al.get("labels") or {}
        ann = al.get("annotations") or {}
        title = str(labels.get("alertname") or "Alertmanager Firing Alert")
        host = str(labels.get("instance") or labels.get("node") or labels.get("pod") or "").split(":")[0]
        severity = str(labels.get("severity") or "high").lower()
        desc = str(ann.get("summary") or ann.get("description") or json.dumps(labels, ensure_ascii=False))
        out.append(NormalizedAlert(title, desc, host, severity, "alertmanager", labels))
    return out


def normalize_zabbix_payload(payload: Dict[str, Any]) -> List[NormalizedAlert]:
    events = payload.get("events") if isinstance(payload.get("events"), list) else [payload]
    out: List[NormalizedAlert] = []
    sev_map = {"0": "info", "1": "info", "2": "warning", "3": "high", "4": "high", "5": "critical"}
    for ev in events:
        if str(ev.get("status", "")).lower() in ("ok", "resolved"):
            continue
        title = str(ev.get("trigger") or ev.get("name") or ev.get("event_name") or "Zabbix Problem")
        host = str(ev.get("host") or ev.get("host_ip") or ev.get("hostname") or "")
        raw_sev = str(ev.get("severity") or "3").lower()
        severity = sev_map.get(raw_sev, raw_sev)
        desc = str(ev.get("message") or ev.get("description") or title)
        out.append(NormalizedAlert(title, desc, host, severity, "zabbix", ev))
    return out


def normalize_grafana_payload(payload: Dict[str, Any]) -> List[NormalizedAlert]:
    alerts = payload.get("alerts") or []
    out: List[NormalizedAlert] = []
    for al in alerts:
        if str(al.get("status", "")).lower() == "resolved":
            continue
        labels = al.get("labels") or {}
        ann = al.get("annotations") or {}
        title = str(labels.get("alertname") or payload.get("title") or "Grafana Alert")
        host = str(labels.get("instance") or labels.get("host") or labels.get("node") or "").split(":")[0]
        severity = str(labels.get("severity") or "high").lower()
        desc = str(ann.get("summary") or ann.get("description") or payload.get("message") or title)
        out.append(NormalizedAlert(title, desc, host, severity, "grafana", labels))
    return out
