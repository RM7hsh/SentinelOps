"""Terminal SRE Overview Renderer (`sentinelctl top`) for headless SSH diagnostics."""

from __future__ import annotations

from typing import Any, Dict, List

from sentinelops.cli.diagnostics_cmd import format_ascii_table
from sentinelops.security.audit_report import SecurityPostureReporter


def render_terminal_dashboard(incidents: List[Dict[str, Any]], config_summary: Dict[str, Any]) -> str:
    """Render a compact terminal status board summarizing incidents, token savings, and posture."""
    posture = SecurityPostureReporter.build_posture_report(
        ssh_hardened=bool(config_summary.get("ssh_hosts_count")),
        k8s_rbac_scoped=bool(config_summary.get("kubeconfig_configured")),
        read_only_strict=bool(config_summary.get("read_only_strict", True)),
    )
    rows = []
    for inc in incidents[:10]:
        rows.append(
            [
                inc.get("id", ""),
                str(inc.get("title", ""))[:38],
                inc.get("target_host") or "cluster",
                inc.get("status", ""),
                f"{int(round(float(inc.get('confidence', 0)) * 100))}%",
                f"-{inc.get('tokens_saved', 0)}",
            ]
        )
    if not rows:
        rows.append(["—", "No incidents recorded", "—", "idle", "—", "0"])

    inc_table = format_ascii_table(["ID", "Incident", "Host", "Status", "Conf", "TokensSaved"], rows)
    header = (
        f"=== SentinelOps SRE Console ===\n"
        f"LLM: {config_summary.get('llm_provider')} ({config_summary.get('llm_model')}) | "
        f"Zero-Trust Score: {posture['score_pct']}% ({posture['passed_controls']}/{posture['total_controls']})\n"
    )
    return header + "\n" + inc_table
