"""Offline HTML & Markdown SRE Audit & Postmortem Bundle Exporter.

Generates self-contained, secret-redacted HTML compliance & incident reports suitable
for archiving, regulatory review (FSTEC / SOC), or management shift handover.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from sentinelops.reporting.executive_digest import ExecutiveDigestGenerator
from sentinelops.security.redactor import SecretRedactor


class AuditBundleExporter:
    """Produces standalone dark-themed HTML audit reports with redacted evidence."""

    def __init__(self, redactor: Optional[SecretRedactor] = None) -> None:
        self.redactor = redactor or SecretRedactor()

    def build_html_report(
        self,
        incidents: Sequence[Dict[str, Any]],
        fstec_summary: Optional[Mapping[str, Any]] = None,
        sla_summary: Optional[Mapping[str, Any]] = None,
        cluster_name: str = "lab.rm.se",
    ) -> str:
        """Constructs a complete self-contained HTML audit & reliability report."""
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        digest = ExecutiveDigestGenerator.summarize_shift(list(incidents))

        inc_rows: List[str] = []
        for inc in incidents[:50]:
            title_safe, _ = self.redactor.redact(str(inc.get("title", "")))
            rca_safe, _ = self.redactor.redact(str(inc.get("root_cause", "Pending investigation")))
            host_safe = html.escape(str(inc.get("target_host") or "cluster"))
            sev_safe = html.escape(str(inc.get("severity") or "medium"))
            status_safe = html.escape(str(inc.get("status") or "open"))
            conf = float(inc.get("confidence") or 0.0)
            inc_rows.append(
                "<tr>"
                f"<td><code>{html.escape(str(inc.get('id', ''))[:8])}</code></td>"
                f"<td>{html.escape(title_safe)}</td>"
                f"<td><code>{host_safe}</code></td>"
                f"<td><span class='badge badge-{sev_safe}'>{sev_safe}</span></td>"
                f"<td>{status_safe}</td>"
                f"<td>{int(conf * 100)}%</td>"
                f"<td>{html.escape(rca_safe[:180])}</td>"
                "</tr>"
            )

        rows_html = "\n".join(inc_rows) or "<tr><td colspan='7'>No incidents recorded yet.</td></tr>"
        fstec_score = fstec_summary.get("compliance_score_pct", "N/A") if fstec_summary else "N/A"
        fstec_tier = fstec_summary.get("tier", "UNSCORED") if fstec_summary else "UNSCORED"
        slo_status = sla_summary.get("overall_slo_status", "N/A") if sla_summary else "N/A"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SentinelOps SRE & Zero-Trust Audit Report — {html.escape(cluster_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  h1 {{ color: #38bdf8; margin-bottom: 4px; }}
  .meta {{ color: #94a3b8; font-size: 14px; margin-bottom: 24px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 28px; }}
  .card {{ background: #131c2e; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; }}
  .card h3 {{ margin: 0 0 8px 0; font-size: 13px; color: #94a3b8; text-transform: uppercase; }}
  .card .val {{ font-size: 26px; font-weight: 700; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; background: #131c2e; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; text-align: left; font-size: 13px; vertical-align: top; }}
  th {{ background: #0f172a; color: #38bdf8; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; text-transform: uppercase; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-low {{ background: #14532d; color: #bbf7d0; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>SentinelOps Zero-Trust SRE Audit &amp; Reliability Report</h1>
  <div class="meta">Environment: <strong>{html.escape(cluster_name)}</strong> | Generated: {now_iso} | Secrets Redacted: <strong>{digest['secrets_redacted_total']}</strong></div>
  <div class="kpis">
    <div class="card"><h3>Total Incidents</h3><div class="val">{digest['total_incidents']}</div></div>
    <div class="card"><h3>Tokens Saved</h3><div class="val">{digest['tokens_saved_total']}</div></div>
    <div class="card"><h3>FSTEC / Zero-Trust</h3><div class="val">{fstec_score}% ({html.escape(str(fstec_tier))})</div></div>
    <div class="card"><h3>SLO Status</h3><div class="val">{html.escape(str(slo_status).upper())}</div></div>
  </div>
  <h2>Incident Investigation Ledger (PII / Secret Redacted)</h2>
  <table>
    <thead>
      <tr><th>ID</th><th>Title</th><th>Target</th><th>Severity</th><th>Status</th><th>Conf</th><th>Root Cause Summary</th></tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
</div>
</body>
</html>
"""

    def write_html_bundle(
        self,
        output_path: str,
        incidents: Sequence[Dict[str, Any]],
        fstec_summary: Optional[Mapping[str, Any]] = None,
        sla_summary: Optional[Mapping[str, Any]] = None,
        cluster_name: str = "lab.rm.se",
    ) -> Path:
        """Writes HTML audit bundle to disk cleanly."""
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        content = self.build_html_report(
            incidents=incidents,
            fstec_summary=fstec_summary,
            sla_summary=sla_summary,
            cluster_name=cluster_name,
        )
        target.write_text(content, encoding="utf-8")
        return target
