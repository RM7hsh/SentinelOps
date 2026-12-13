"""sentinelctl — Command-Line Interface for SentinelOps SRE Platform."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from sentinelops.analytics.anomaly import AnomalyDetector
from sentinelops.analytics.correlator import AlertStormCorrelator
from sentinelops.analytics.slo import SLOBurnRateCalculator
from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import SCENARIOS, ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelctl", description="SentinelOps Autonomous SRE CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("health", help="Show active configuration and connectivity summary")

    inv_p = sub.add_parser("investigate", help="Run 4-agent RCA investigation on an incident")
    inv_p.add_argument("--title", required=True, help="Incident title or question")
    inv_p.add_argument("--host", default="", help="Target host or node")
    inv_p.add_argument("--description", default="", help="Detailed alert summary")
    inv_p.add_argument("--provider", default="", help="Override LLM provider (opencode|openai_compat|replay)")

    ch_p = sub.add_parser("chaos", help="Run a Chaos Engineering scenario end-to-end")
    ch_p.add_argument("--scenario", choices=sorted(SCENARIOS.keys()), default="oom_leak")
    ch_p.add_argument("--auto-approve", action="store_true", help="Simulate HITL approval and run Verifier")

    sub.add_parser("mcp-stdio", help="Start MCP JSON-RPC 2.0 server on stdio")

    aud_p = sub.add_parser("audit", help="Display Zero-Trust security audit log")
    aud_p.add_argument("--limit", type=int, default=20)

    exp_p = sub.add_parser("export-rca", help="Export incident RCA Markdown to stdout or file")
    exp_p.add_argument("--incident-id", required=True)
    exp_p.add_argument("--out", default="")

    slo_p = sub.add_parser("slo", help="Calculate multi-window SLO error budget burn rate")
    slo_p.add_argument("--service", required=True)
    slo_p.add_argument("--err-5m", type=float, required=True)
    slo_p.add_argument("--err-1h", type=float, required=True)
    slo_p.add_argument("--target", type=float, default=0.999)

    sub.add_parser("benchmark", help="Run offline Chaos + Correlation + Anomaly benchmark")
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = Settings()
    if getattr(args, "provider", ""):
        cfg.llm_provider = args.provider

    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    registry = build_mcp_registry(cfg, db, chaos)

    if args.command == "health":
        print(json.dumps(cfg.as_safe_summary(), ensure_ascii=False, indent=2))
        return 0

    if args.command == "mcp-stdio":
        registry.serve_stdio()
        return 0

    if args.command == "audit":
        print(json.dumps(db.list_audit(limit=args.limit), ensure_ascii=False, indent=2))
        return 0

    if args.command == "slo":
        rep = SLOBurnRateCalculator.evaluate(args.service, args.err_5m, args.err_1h, args.target)
        print(json.dumps(SLOBurnRateCalculator.to_dict(rep), ensure_ascii=False, indent=2))
        return 0

    if args.command == "export-rca":
        inc = db.get_incident(args.incident_id)
        if not inc:
            print(f"Incident {args.incident_id} not found", file=sys.stderr)
            return 1
        md = inc.get("rca_markdown") or ""
        if args.out:
            Path(args.out).write_text(md, encoding="utf-8")
            print(f"Exported to {args.out}")
        else:
            print(md)
        return 0

    if args.command == "investigate":
        orch = SentinelOrchestrator(cfg, db, chaos, registry)
        inc = db.create_incident(title=args.title, description=args.description, target_host=args.host, source="cli")
        res = orch.run_investigation(inc["id"])
        print(json.dumps({"id": res["id"], "status": res["status"], "confidence": res["confidence"], "mttr_seconds": res["mttr_seconds"], "tokens_saved": res["tokens_saved"]}, ensure_ascii=False, indent=2))
        print("\n" + (res.get("rca_markdown") or ""))
        return 0

    if args.command == "chaos":
        sc = chaos.inject(args.scenario)
        orch = SentinelOrchestrator(cfg, db, chaos, registry)
        inc = db.create_incident(title=sc.title, description=sc.alert_summary, target_host=sc.target_host, severity=sc.severity, domain=sc.domain, source="chaos-cli")
        res = orch.run_investigation(inc["id"])
        if args.auto_approve and res.get("approvals"):
            res = orch.process_approval(res["approvals"][0]["id"], approved=True, decided_by="cli-operator")["incident"]
        print(json.dumps({"id": res["id"], "status": res["status"], "confidence": res["confidence"], "tokens_saved": res["tokens_saved"]}, ensure_ascii=False, indent=2))
        return 0

    if args.command == "benchmark":
        cfg.llm_provider = "replay"
        orch = SentinelOrchestrator(cfg, db, chaos, registry)
        correlator = AlertStormCorrelator()
        clusters = correlator.correlate([
            {"alertname": "ValkeyDown", "host": "k8s-w-01", "service": "valkey", "severity": "critical"},
            {"alertname": "TelemetryApi503", "host": "k8s-w-02", "service": "telemetry-api", "severity": "high"},
            {"alertname": "PodCrashLoop", "host": "k8s-w-02", "service": "telemetry-api", "severity": "high"},
        ])
        det = AnomalyDetector()
        pts = [(i * 60.0, 22.0 + (0.2 if i < 12 else 65.0)) for i in range(15)]
        anoms = [p for p in det.detect_series(pts) if p.is_anomaly]
        summary: Dict[str, Any] = {
            "storm_clusters": len(clusters),
            "top_root_candidate": clusters[0].root_candidate if clusters else None,
            "anomalies_detected": len(anoms),
            "chaos_runs": [],
        }
        for key in list(SCENARIOS.keys())[:3]:
            sc = chaos.inject(key)
            inc = db.create_incident(sc.title, sc.alert_summary, target_host=sc.target_host, severity=sc.severity, source="bench")
            out = orch.run_investigation(inc["id"])
            if out.get("approvals"):
                out = orch.process_approval(out["approvals"][0]["id"], True, "benchmark")["incident"]
            summary["chaos_runs"].append({"scenario": key, "status": out["status"], "confidence": out["confidence"], "tokens_saved": out["tokens_saved"]})
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
