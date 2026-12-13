"""HAProxy, Nginx, and TLS certificate expiry / HTTP2 coalescing 503 diagnostics."""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List


@dataclass(frozen=True)
class TLSCertStatus:
    host: str
    port: int
    subject: str
    issuer: str
    not_after: str
    days_remaining: int
    status: str  # OK | WARN | CRITICAL | ERROR
    error: str = ""


class TLSInspector:
    """Pure-Python non-intrusive TLS certificate expiry and handshake verifier."""

    @staticmethod
    def inspect_endpoint(host: str, port: int = 443, timeout: float = 4.0) -> TLSCertStatus:
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            not_after_raw = str(cert.get("notAfter") or "")
            exp = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            subj = dict(x[0] for x in cert.get("subject", ()))
            iss = dict(x[0] for x in cert.get("issuer", ()))
            status = "CRITICAL" if days <= 7 else ("WARN" if days <= 21 else "OK")
            return TLSCertStatus(
                host=host,
                port=port,
                subject=str(subj.get("commonName") or host),
                issuer=str(iss.get("commonName") or iss.get("organizationName") or "unknown"),
                not_after=exp.strftime("%Y-%m-%d"),
                days_remaining=days,
                status=status,
            )
        except Exception as exc:
            return TLSCertStatus(host, port, "", "", "", -1, "ERROR", str(exc))


class ProxyTrafficAnalyzer:
    """Detects HAProxy backend outages, HTTP/2 coalescing 503s, and Nginx upstream timeouts."""

    @staticmethod
    def analyze_haproxy_csv(csv_text: str) -> Dict[str, Any]:
        down_backends: List[Dict[str, str]] = []
        total_5xx = 0
        rows_parsed = 0
        for line in (csv_text or "").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            cols = s.split(",")
            if len(cols) < 40:
                continue
            rows_parsed += 1
            pxname, svname, status = cols[0], cols[1], cols[17]
            hrsp_5xx = int(cols[43]) if cols[43].isdigit() else 0
            total_5xx += hrsp_5xx
            if status in ("DOWN", "NOLB", "MAINT"):
                down_backends.append({"proxy": pxname, "server": svname, "status": status, "hrsp_5xx": str(hrsp_5xx)})
        return {
            "rows_parsed": rows_parsed,
            "down_count": len(down_backends),
            "down_backends": down_backends,
            "total_5xx": total_5xx,
            "healthy": len(down_backends) == 0,
        }

    @staticmethod
    def detect_http2_coalescing_503(log_lines: List[str]) -> Dict[str, Any]:
        """Identify HTTP/2 connection coalescing 503s caused by shared wildcard SNI across backends."""
        hits = [ln for ln in log_lines if re.search(r"\b503\b", ln) or "http2" in ln.lower() or "misdirected" in ln.lower()]
        suspected = len(hits) >= 2 and any(re.search(r"\b503\b", h) for h in hits)
        return {
            "matched_lines": len(hits),
            "http2_coalescing_suspected": suspected,
            "recommendation": (
                "Disable HTTP/2 (alpn http/1.1) on shared wildcard SNI frontends or split certificates by SAN."
                if suspected
                else "No HTTP/2 coalescing pattern detected."
            ),
        }
