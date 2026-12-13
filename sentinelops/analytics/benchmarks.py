"""Automated Benchmark Suite comparing SentinelOps vs baseline monolithic agents."""

from __future__ import annotations

import time
from typing import Any, Dict, List

from sentinelops.analytics.anomaly import AnomalyDetector
from sentinelops.analytics.correlator import AlertStormCorrelator
from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import SCENARIOS, ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry


def run_full_benchmark(db_path: str = "/tmp/sentinel_bench.db") -> Dict[str, Any]:
    """Execute deterministic end-to-end benchmarks across all Chaos scenarios, correlation, and anomaly math."""
    cfg = Settings(llm_provider="replay", db_path=db_path)
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, reg)

    t0 = time.perf_counter()
    scenario_metrics: List[Dict[str, Any]] = []
    for key in SCENARIOS:
        sc = chaos.inject(key)
        inc = db.create_incident(sc.title, sc.alert_summary, target_host=sc.target_host, severity=sc.severity, domain=sc.domain)
        out = orch.run_investigation(inc["id"])
        appr = out["approvals"][0]
        ver_out = orch.process_approval(appr["id"], approved=True, decided_by="bench-runner")
        scenario_metrics.append(
            {
                "scenario": key,
                "domain": out["domain"],
                "confidence": out["confidence"],
                "tokens_used": out["tokens_used"],
                "tokens_saved": out["tokens_saved"],
                "verified_recovery": ver_out["verification"]["verified"],
                "final_status": ver_out["incident"]["status"],
            }
        )

    corr = AlertStormCorrelator()
    storm_clusters = corr.correlate(
        [
            {"alertname": "ValkeyDown", "host": "k8s-w-01", "service": "valkey", "severity": "critical"},
            {"alertname": "TelemetryApi503", "host": "k8s-w-02", "service": "telemetry-api", "severity": "high"},
            {"alertname": "GatewayLatency", "host": "lb-01", "service": "rm-gateway", "severity": "high"},
            {"alertname": "PodCrashLoop", "host": "k8s-w-02", "service": "telemetry-api", "severity": "high"},
        ]
    )

    det = AnomalyDetector()
    pts = [(i * 60.0, 20.0 + (i % 2) * 0.5) for i in range(20)] + [(1200.0, 96.8)]
    flagged = [p for p in det.detect_series(pts) if p.is_anomaly]
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    avg_saved = int(sum(m["tokens_saved"] for m in scenario_metrics) / max(1, len(scenario_metrics)))
    return {
        "scenarios_tested": len(scenario_metrics),
        "all_verified": all(m["verified_recovery"] for m in scenario_metrics),
        "avg_tokens_saved_per_incident": avg_saved,
        "storm_clusters": len(storm_clusters),
        "anomalies_flagged": len(flagged),
        "total_benchmark_ms": elapsed_ms,
        "scenarios": scenario_metrics,
    }
