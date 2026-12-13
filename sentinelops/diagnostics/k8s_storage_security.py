"""Kubernetes Cloud-Native Security & PKI Analyzers (Trivy, Kyverno, Tetragon, OpenBao)."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List


class CloudNativeSecurityAnalyzer:
    """Read-only analyzer for Trivy VulnerabilityReports, Kyverno PolicyReports, Tetragon, and OpenBao."""

    @staticmethod
    def summarize_trivy_reports(reports_json: Dict[str, Any]) -> Dict[str, Any]:
        items = reports_json.get("items") or []
        counts: Counter[str] = Counter()
        critical_images: List[Dict[str, Any]] = []
        for rep in items:
            meta = rep.get("metadata") or {}
            summary = ((rep.get("report") or {}).get("summary")) or {}
            crit = int(summary.get("criticalCount") or 0)
            high = int(summary.get("highCount") or 0)
            counts["critical"] += crit
            counts["high"] += high
            counts["medium"] += int(summary.get("mediumCount") or 0)
            if crit > 0:
                artifact = (rep.get("report") or {}).get("artifact") or {}
                critical_images.append(
                    {
                        "namespace": meta.get("namespace", ""),
                        "name": meta.get("name", ""),
                        "image": f"{artifact.get('repository', '')}:{artifact.get('tag', '')}",
                        "critical": crit,
                        "high": high,
                    }
                )
        return {
            "reports_scanned": len(items),
            "totals": dict(counts),
            "critical_workloads": critical_images[:15],
        }

    @staticmethod
    def summarize_kyverno_policy_reports(reports_json: Dict[str, Any]) -> Dict[str, Any]:
        items = reports_json.get("items") or []
        total_fail = 0
        total_pass = 0
        failures: List[Dict[str, str]] = []
        for rep in items:
            summary = rep.get("summary") or {}
            total_pass += int(summary.get("pass") or 0)
            total_fail += int(summary.get("fail") or 0)
            for res in rep.get("results") or []:
                if res.get("result") == "fail":
                    failures.append(
                        {
                            "policy": str(res.get("policy") or ""),
                            "rule": str(res.get("rule") or ""),
                            "message": str(res.get("message") or "")[:200],
                        }
                    )
        return {
            "total_pass": total_pass,
            "total_fail": total_fail,
            "compliant": total_fail == 0,
            "failures": failures[:20],
        }

    @staticmethod
    def parse_tetragon_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
        alerts: List[Dict[str, str]] = []
        for ev in events:
            proc = (ev.get("process_exec") or ev.get("process_kprobe") or {}).get("process") or {}
            binary = str(proc.get("binary") or "")
            pod = str((proc.get("pod") or {}).get("name") or "")
            if any(x in binary for x in ("/bin/sh", "/bin/bash", "nc", "curl", "wget", "python")):
                alerts.append({"pod": pod, "binary": binary, "arguments": str(proc.get("arguments") or "")[:140]})
        return {"events_inspected": len(events), "suspicious_exec_count": len(alerts), "alerts": alerts[:20]}

    @staticmethod
    def evaluate_openbao_health(sys_health_json: Dict[str, Any]) -> Dict[str, Any]:
        initialized = bool(sys_health_json.get("initialized"))
        sealed = bool(sys_health_json.get("sealed"))
        standby = bool(sys_health_json.get("standby"))
        version = str(sys_health_json.get("version") or "unknown")
        return {
            "initialized": initialized,
            "sealed": sealed,
            "standby": standby,
            "version": version,
            "healthy": initialized and not sealed,
        }
