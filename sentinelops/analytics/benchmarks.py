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
from sentinelops.llm.context_budget import ContextBudgetManager
from sentinelops.mcp.tools import build_mcp_registry


def run_full_benchmark(
    db_path: str = "/tmp/sentinel_bench.db",
    mode: str = "replay",
    llm_model: str = "",
) -> Dict[str, Any]:
    """Execute end-to-end benchmarks across Chaos scenarios, correlation, and anomaly math (`replay` or live `opencode`)."""
    use_live = mode == "opencode"
    cfg = Settings(
        llm_provider="opencode" if use_live else "replay",
        llm_model=llm_model or Settings().llm_model,
        db_path=db_path,
    )
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, reg)
    baseline_tokens = ContextBudgetManager.estimate_monolithic_baseline(reg.list_tools(domains=None))

    t0 = time.perf_counter()
    scenario_metrics: List[Dict[str, Any]] = []
    # In live OpenCode LLM mode run the flagship scenario cleanly inside interactive API latency (~40-75s)
    if use_live:
        orig_investigate = orch.investigator.investigate
        orch.investigator.investigate = lambda *a, **kw: orig_investigate(*a, max_turns_override=2, **kw)
    target_keys = ["k8s_crashloop_db"] if use_live else list(SCENARIOS.keys())
    for key in target_keys:
        sc = chaos.inject(key)
        inc = db.create_incident(sc.title, sc.alert_summary, target_host=sc.target_host, severity=sc.severity, domain=sc.domain, source="chaos-lab")
        out = orch.run_investigation(inc["id"])
        approvals = out.get("approvals") or []
        if approvals:
            ver_out = orch.process_approval(approvals[0]["id"], approved=True, decided_by="bench-runner")
            verified = ver_out["verification"]["verified"]
            final_status = ver_out["incident"]["status"]
        else:
            verified = out["status"] == "resolved"
            final_status = out["status"]
        scenario_metrics.append(
            {
                "scenario": key,
                "domain": out["domain"],
                "confidence": out["confidence"],
                "tokens_used": out["tokens_used"],
                "tokens_saved": out["tokens_saved"],
                "verified_recovery": verified,
                "final_status": final_status,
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
    avg_used = int(sum(m["tokens_used"] for m in scenario_metrics) / max(1, len(scenario_metrics)))
    return {
        "mode": mode,
        "llm_model": cfg.llm_model if use_live else "deterministic-replay",
        "baseline_tokens": baseline_tokens,
        "scenarios_tested": len(scenario_metrics),
        "all_verified": all(m["verified_recovery"] for m in scenario_metrics),
        "avg_tokens_used_per_incident": avg_used,
        "avg_tokens_saved_per_incident": avg_saved,
        "storm_clusters": len(storm_clusters),
        "anomalies_flagged": len(flagged),
        "total_benchmark_ms": elapsed_ms,
        "scenarios": scenario_metrics,
    }
