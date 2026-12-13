"""Schema & architectural compliance tests for Grafana JSON, vmalert PromQL rules, and 10k-line stress."""

import json
from pathlib import Path

from sentinelops.llm.context_budget import ContextBudgetManager


def test_grafana_dashboard_json_follows_24grid_and_rate_interval() -> None:
    dash_path = Path(__file__).resolve().parent.parent / "deploy/observability/grafana_sentinelops_dashboard.json"
    data = json.loads(dash_path.read_text(encoding="utf-8"))
    panels = data["panels"]
    ids = [p["id"] for p in panels]
    assert len(ids) == len(set(ids)), "Grafana panel IDs must be unique integers"
    raw_txt = dash_path.read_text(encoding="utf-8")
    assert "$__rate_interval" in raw_txt
    assert "${DS_PROMETHEUS}" in raw_txt
    for p in panels:
        gp = p["gridPos"]
        assert gp["x"] + gp["w"] <= 24


def test_vmalert_rules_include_predict_linear_and_burn_rate() -> None:
    rules_path = Path(__file__).resolve().parent.parent / "deploy/observability/vmalert_sentinelops_rules.yml"
    txt = rules_path.read_text(encoding="utf-8")
    assert "predict_linear" in txt
    assert "14.4" in txt
    assert "runbook_url" in txt


def test_stress_compress_10000_log_lines() -> None:
    lines = [f"2026-12-14T01:{i%60:02d}:{(i*7)%60:02d}Z worker[{1000+(i%5)}]: ERROR valkey timeout {i}" for i in range(10000)]
    raw = "\n".join(lines)
    compressed, stats = ContextBudgetManager.compress_logs(raw, max_chars=2400)
    assert len(compressed) <= 2400
    assert stats.collapsed_duplicates >= 9900
    assert stats.compressed_tokens < 800
