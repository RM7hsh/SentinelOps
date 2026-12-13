"""Structured Infrastructure Causal Knowledge Graph (Symptom -> Signal -> Root Cause -> Remediation)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class CausalPattern:
    pattern_id: str
    component: str
    symptom_keywords: List[str]
    primary_metrics: List[str]
    primary_logs: List[str]
    likely_causes: List[str]
    safe_verifications: List[str]
    hitl_remediation: str


CAUSAL_PATTERNS: List[CausalPattern] = [
    CausalPattern("CP-01", "Linux Memory / OOM", ["oom", "killed process", "memavailable", "swap"], ["node_memory_MemAvailable_bytes", "node_vmstat_oom_kill"], ["Out of memory", "status=9/KILL"], ["Unbounded queue or memory leak in service", "Missing MemoryMax cgroup limit"], ["free -m", "ps aux | head -n 15", "dmesg -T"], "systemctl restart <service>"),
    CausalPattern("CP-02", "Kubernetes Pod CrashLoop", ["crashloopbackoff", "back-off", "restarts"], ["kube_pod_container_status_restarts_total", "http_requests_503_rate"], ["readiness probe failed", "connection refused"], ["Dependency startup race (Valkey/DB)", "Bad config or OOMKilled"], ["kubectl get pods -A", "kubectl get events -A"], "kubectl rollout restart deployment/<name> -n <ns>"),
    CausalPattern("CP-03", "Root / Var Log Disk Full", ["no space left", "disk", "journal", "iowait"], ["node_filesystem_avail_bytes", "node_cpu_seconds_total"], ["slow disk flush", "journal consuming"], ["Unrotated systemd-journald", "Verbose debug logging"], ["df -h", "du -sh /var/log/*"], "journalctl --vacuum-size=200M"),
    CausalPattern("CP-04", "MySQL InnoDB Lock Storm", ["1205", "lock wait", "too many connections", "mysql"], ["mysql_global_status_threads_connected", "innodb_row_lock_waits"], ["Lock wait timeout exceeded", "Too many connections"], ["Unindexed table scan holding row locks", "Connection pool leak in upstream"], ["ss -tulpn", "systemctl status mysql"], "systemctl restart mysql.service"),
    CausalPattern("CP-05", "PostgreSQL Connection & Lock Pileup", ["remaining connection slots", "pg_stat", "deadlock", "postgres"], ["pg_stat_activity_count", "pg_locks_count"], ["deadlock detected", "remaining connection slots"], ["Missing PgBouncer pooling", "Long idle-in-transaction session"], ["ss -tulpn", "systemctl status postgresql"], "systemctl reload postgresql.service"),
    CausalPattern("CP-06", "Cilium eBPF Policy Drop", ["cilium", "hubble", "policy denied", "ebpf"], ["cilium_drop_count_total", "hubble_flows_processed_total"], ["DROP (Policy denied)", "CT_TRUNCATED"], ["Overly restrictive CiliumNetworkPolicy", "Stale pod identity label"], ["kubectl get pods -A"], "kubectl rollout restart deployment/<name> -n <ns>"),
    CausalPattern("CP-07", "CoreDNS SERVFAIL / Latency", ["servfail", "nxdomain", "coredns", "dns timeout"], ["coredns_dns_responses_total", "coredns_dns_request_duration_seconds"], ["i/o timeout", "plugin/errors"], ["Upstream DNS unreachable", "Conntrack table full"], ["ss -tuln", "ip route show"], "systemctl restart coredns.service"),
    CausalPattern("CP-08", "HAProxy HTTP/2 Coalescing 503", ["503", "misdirected", "haproxy", "http2"], ["haproxy_backend_active_servers", "haproxy_server_http_responses_total"], ["503 Service Unavailable", "HTTP/2"], ["Shared wildcard SNI across mismatched backends", "Backend healthcheck down"], ["systemctl status haproxy", "ss -tulpn"], "systemctl reload haproxy.service"),
    CausalPattern("CP-09", "Rook-Ceph Degraded PGs / Slow Ops", ["ceph", "pg_degraded", "osd", "d-state"], ["ceph_pg_degraded", "ceph_osd_utilization"], ["slow ops", "task blocked for more than 120s"], ["OSD disk I/O saturation", "Monitor clock skew"], ["vmstat 1 2", "kubectl get pods -n rook-ceph"], "systemctl reload docker.service"),
    CausalPattern("CP-10", "OpenBao / Vault Sealed", ["sealed", "openbao", "vault", "pki"], ["vault_core_unsealed", "vault_expire_num_leases"], ["vault is sealed", "permission denied"], ["Node reboot without auto-unseal", "Storage backend hiccup"], ["systemctl status openbao", "ss -tuln"], "systemctl restart openbao.service"),
    CausalPattern("CP-11", "Astra Linux Parsec / ALD Pro", ["parsec", "astra", "ald", "sssd", "pdp"], ["sssd_domain_offline"], ["SSSD offline", "Permission denied (MAC)"], ["Expired Kerberos ticket / SSSD cache", "Mismatched Parsec MAC label"], ["systemctl status sssd", "journalctl -u sssd -n 20"], "systemctl restart sssd.service"),
    CausalPattern("CP-12", "RED OS SELinux AVC Denial", ["selinux", "avc", "denied", "redos"], ["journal_avc_denied_count"], ["avc: denied", "setroubleshoot"], ["Incorrect file security context after manual copy", "Missing SELinux boolean"], ["dmesg", "journalctl -t setroubleshoot -n 20"], "systemctl restart auditd.service"),
]


class CausalKnowledgeGraph:
    """Queries structured causal SRE patterns for deterministic reasoning enrichment."""

    @classmethod
    def match(cls, text: str, limit: int = 3) -> List[Dict[str, object]]:
        low = (text or "").lower()
        scored = []
        for pat in CAUSAL_PATTERNS:
            hits = sum(1 for kw in pat.symptom_keywords if kw in low)
            if hits > 0:
                scored.append((hits, pat))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            {
                "pattern_id": p.pattern_id,
                "component": p.component,
                "score": sc,
                "likely_causes": p.likely_causes,
                "safe_verifications": p.safe_verifications,
                "hitl_remediation": p.hitl_remediation,
            }
            for sc, p in scored[:limit]
        ]
