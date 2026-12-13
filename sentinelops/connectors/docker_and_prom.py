"""Docker Container Inspect & Prometheus Text Exposition Read-Only Parsers."""

from __future__ import annotations

import re
from typing import Any, Dict, List


class DockerInspectAnalyzer:
    """Analyzes `docker inspect` JSON payloads for OOMKilled, restart loops, and missing healthchecks."""

    @staticmethod
    def analyze_containers(inspect_list: List[Dict[str, Any]]) -> Dict[str, Any]:
        unhealthy: List[Dict[str, Any]] = []
        oom_killed: List[str] = []
        missing_hc: List[str] = []

        for c in inspect_list:
            name = str(c.get("Name") or c.get("Id") or "unknown").lstrip("/")
            state = c.get("State") or {}
            cfg = c.get("Config") or {}
            host_cfg = c.get("HostConfig") or {}

            running = bool(state.get("Running"))
            oom = bool(state.get("OOMKilled"))
            exit_code = int(state.get("ExitCode") or 0)
            restarts = int(c.get("RestartCount") or 0)
            hc = (state.get("Health") or {}).get("Status", "")

            if oom:
                oom_killed.append(name)
            if not cfg.get("Healthcheck"):
                missing_hc.append(name)

            if not running or oom or restarts >= 3 or hc == "unhealthy":
                unhealthy.append(
                    {
                        "name": name,
                        "running": running,
                        "exit_code": exit_code,
                        "oom_killed": oom,
                        "restart_count": restarts,
                        "health": hc or "none",
                        "mem_limit_mb": round(int(host_cfg.get("Memory") or 0) / (1024 * 1024), 1),
                    }
                )

        return {
            "total_containers": len(inspect_list),
            "unhealthy_count": len(unhealthy),
            "oom_killed_containers": oom_killed,
            "missing_healthcheck": missing_hc,
            "unhealthy": unhealthy,
        }


class PrometheusExpositionParser:
    """Parses raw `/metrics` Prometheus exposition text to audit cardinality and extract values."""

    _LINE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|NaN|[+-]?Inf)")

    @classmethod
    def parse_text(cls, text: str) -> Dict[str, Any]:
        series_counts: Dict[str, int] = {}
        samples: List[Dict[str, Any]] = []
        for raw in (text or "").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            m = cls._LINE_RE.match(s)
            if not m:
                continue
            metric = m.group(1)
            labels = m.group(2) or ""
            val_str = m.group(3)
            series_counts[metric] = series_counts.get(metric, 0) + 1
            if len(samples) < 50:
                samples.append({"metric": metric, "labels": labels, "value": val_str})

        high_card = sorted(
            [{"metric": k, "series": v} for k, v in series_counts.items()],
            key=lambda x: x["series"],
            reverse=True,
        )
        return {
            "unique_metric_names": len(series_counts),
            "total_series": sum(series_counts.values()),
            "top_cardinality": high_card[:10],
            "samples": samples[:20],
        }
