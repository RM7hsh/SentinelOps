"""Nginx, Envoy Gateway, and HAProxy L7 HTTP access/error log forensics analyzer.

Performs fast streaming analysis over sanitized proxy logs:
- Status class breakdown (2xx, 3xx, 4xx, 499 client-abort, 502, 503, 504)
- Per-upstream latency P50/P95/P99 (both total `request_time` and `upstream_response_time`)
- Error classification (`upstream timed out`, `Connection refused`, `Connection reset by peer`, `no live upstreams`)
- Anonymized `/24` traffic surge detection without storing raw PII IP addresses in LLM prompts
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class HttpAccessRecord:
    """Normalized HTTP proxy log event across Nginx, Envoy, and Ingress controllers."""

    method: str
    path: str
    status: int
    request_time_ms: float = 0.0
    upstream_time_ms: Optional[float] = None
    upstream_addr: str = ""
    client_subnet: str = ""
    bytes_sent: int = 0
    error_reason: str = ""

    @property
    def is_5xx(self) -> bool:
        return 500 <= self.status <= 599

    @property
    def is_client_abort_499(self) -> bool:
        return self.status == 499

    @property
    def upstream_wait_ratio(self) -> float:
        if self.upstream_time_ms is None or self.request_time_ms <= 0:
            return 0.0
        return round(min(1.0, max(0.0, self.upstream_time_ms / self.request_time_ms)), 3)


def _anonymize_ipv4_subnet(ip_str: str) -> str:
    m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$", (ip_str or "").strip())
    if m:
        return f"{m.group(1)}.0/24"
    return "subnet-masked"


def _pct(sorted_vals: Sequence[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (p / 100.0) * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = pos - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 2)


class NginxEnvoyLogAnalyzer:
    """Stateless L7 proxy forensics engine converting tens of thousands of log lines into compact RCA."""

    _NGINX_LINE = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\d+)(?:.*?\brt=(?P<rt>[\d.]+))?(?:.*?\burt=(?P<urt>[\d.-]+))?(?:.*?\bupstream=(?P<up>\S+))?'
    )

    @classmethod
    def parse_access_lines(cls, lines: Sequence[str]) -> List[HttpAccessRecord]:
        """Parses either Nginx JSON access logs or key=value augmented combined logs."""
        records: List[HttpAccessRecord] = []
        for raw in lines:
            clean = raw.strip()
            if not clean:
                continue
            if clean.startswith("{"):
                try:
                    obj = json.loads(clean)
                    status = int(obj.get("status") or obj.get("response_code") or 200)
                    rt_s = float(obj.get("request_time") or (float(obj.get("duration", 0.0)) / 1000.0))
                    urt_raw = obj.get("upstream_response_time")
                    urt_ms = (float(urt_raw) * 1000.0) if urt_raw not in (None, "-", "") else None
                    path_clean = str(obj.get("path") or obj.get("uri") or "/").split("?")[0]
                    records.append(
                        HttpAccessRecord(
                            method=str(obj.get("method", "GET")),
                            path=path_clean,
                            status=status,
                            request_time_ms=rt_s * 1000.0,
                            upstream_time_ms=urt_ms,
                            upstream_addr=str(obj.get("upstream_addr", obj.get("upstream_host", ""))),
                            client_subnet=_anonymize_ipv4_subnet(str(obj.get("remote_addr", ""))),
                            bytes_sent=int(obj.get("bytes_sent") or 0),
                        )
                    )
                    continue
                except (ValueError, TypeError):
                    pass

            m = cls._NGINX_LINE.match(clean)
            if not m:
                continue
            rt_ms = float(m.group("rt")) * 1000.0 if m.group("rt") else 0.0
            urt_s = m.group("urt")
            urt_ms = float(urt_s) * 1000.0 if urt_s and urt_s != "-" else None
            path_only = m.group("path").split("?")[0]
            records.append(
                HttpAccessRecord(
                    method=m.group("method"),
                    path=path_only,
                    status=int(m.group("status")),
                    request_time_ms=rt_ms,
                    upstream_time_ms=urt_ms,
                    upstream_addr=m.group("up") or "",
                    client_subnet=_anonymize_ipv4_subnet(m.group("ip")),
                    bytes_sent=int(m.group("bytes")),
                )
            )
        return records

    @staticmethod
    def classify_error_lines(error_lines: Sequence[str]) -> Dict[str, Any]:
        """Classifies Nginx/Envoy error log failure mechanisms."""
        cats: Counter[str] = Counter()
        for line in error_lines:
            low = line.lower()
            if "upstream timed out" in low or "upstream_reset_before_response_started" in low:
                cats["upstream_timeout_504"] += 1
            elif "connection refused" in low or "upstream_reset" in low:
                cats["upstream_connection_refused_502"] += 1
            elif "connection reset by peer" in low:
                cats["upstream_reset_by_peer"] += 1
            elif "no live upstreams" in low or "no healthy upstream" in low:
                cats["no_live_upstreams_502_503"] += 1
            elif "ssl" in low or "tls" in low or "handshake" in low:
                cats["tls_handshake_failure"] += 1
            elif "limiting requests" in low or "rate limit" in low:
                cats["rate_limit_triggered_429_503"] += 1
            elif "too many open files" in low or "nofile" in low:
                cats["worker_connections_or_fd_exhaustion"] += 1
            else:
                cats["other_proxy_errors"] += 1

        dominant = cats.most_common(1)[0][0] if cats else "none"
        return {
            "total_error_lines": len(error_lines),
            "dominant_failure_mode": dominant,
            "breakdown": dict(cats),
        }

    @classmethod
    def synthesize_l7_forensics(
        cls,
        records: Sequence[HttpAccessRecord],
        error_lines: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Produces a token-compressed L7 traffic & upstream latency forensic report."""
        total = len(records)
        if total == 0:
            return {
                "total_requests": 0,
                "status": "no_data",
                "error_classification": cls.classify_error_lines(error_lines),
            }

        status_buckets: Counter[str] = Counter()
        path_errors: Counter[str] = Counter()
        upstream_latencies: Dict[str, List[float]] = defaultdict(list)
        all_lat: List[float] = []
        subnets: Counter[str] = Counter()

        for rec in records:
            status_buckets[f"{rec.status // 100}xx"] += 1
            if rec.status in (499, 502, 503, 504):
                status_buckets[f"code_{rec.status}"] += 1
            if rec.is_5xx or rec.is_client_abort_499:
                path_errors[f"{rec.method} {rec.path}"] += 1
            if rec.request_time_ms > 0:
                all_lat.append(rec.request_time_ms)
            if rec.upstream_addr:
                upstream_latencies[rec.upstream_addr].append(
                    rec.upstream_time_ms if rec.upstream_time_ms is not None else rec.request_time_ms
                )
            if rec.client_subnet:
                subnets[rec.client_subnet] += 1

        all_lat.sort()
        pct_5xx = round((status_buckets["5xx"] / total) * 100.0, 2)
        pct_499 = round((status_buckets["code_499"] / total) * 100.0, 2)

        upstream_stats: List[Dict[str, Any]] = []
        for up, lats in upstream_latencies.items():
            lats.sort()
            upstream_stats.append(
                {
                    "upstream": up,
                    "requests": len(lats),
                    "p50_ms": _pct(lats, 50),
                    "p95_ms": _pct(lats, 95),
                    "p99_ms": _pct(lats, 99),
                }
            )
        upstream_stats.sort(key=lambda x: x["p99_ms"], reverse=True)

        findings: List[str] = []
        if pct_5xx >= 1.0:
            findings.append(f"HTTP 5xx rate {pct_5xx}% breaches 1.0% edge SLA")
        if pct_499 >= 3.0:
            findings.append(f"High HTTP 499 client aborts ({pct_499}%): backend response slower than client timeout")
        if all_lat and _pct(all_lat, 99) >= 1500.0:
            findings.append(f"Edge p99 latency {_pct(all_lat, 99)}ms exceeds 1500ms budget")

        return {
            "total_requests": total,
            "status": "critical" if pct_5xx >= 5.0 else ("warning" if findings else "healthy"),
            "error_rate_5xx_pct": pct_5xx,
            "abort_rate_499_pct": pct_499,
            "latency_ms": {
                "p50": _pct(all_lat, 50),
                "p95": _pct(all_lat, 95),
                "p99": _pct(all_lat, 99),
            },
            "status_distribution": dict(status_buckets),
            "top_failing_endpoints": [{"endpoint": k, "errors": v} for k, v in path_errors.most_common(5)],
            "slowest_upstreams": upstream_stats[:5],
            "top_client_subnets_masked": dict(subnets.most_common(5)),
            "error_classification": cls.classify_error_lines(error_lines),
            "findings": findings,
        }
