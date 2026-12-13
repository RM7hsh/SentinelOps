"""Declarative catalog of 24 SRE diagnostic rules across Linux, Kubernetes, DBs, Network, and Russian OS."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class DiagnosticRule:
    rule_id: str
    domain: str
    severity: str
    title: str
    promql_or_signal: str
    threshold_desc: str
    runbook_id: str
    remediation_hint: str


RULES_CATALOG: List[DiagnosticRule] = [
    DiagnosticRule("SR-001", "linux_host", "critical", "Host RAM Saturation & OOM Risk", "(1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) > 0.92", "> 92% used for 5m", "RB-01-OOM", "systemctl restart <leaking_service>"),
    DiagnosticRule("SR-002", "linux_host", "critical", "Linux OOM Killer Invoked", "increase(node_vmstat_oom_kill[5m]) > 0", ">= 1 OOM kill in 5m", "RB-01-OOM", "Inspect dmesg & adjust MemoryMax"),
    DiagnosticRule("SR-003", "linux_host", "warning", "Disk Exhaustion Predicted (<24h)", "predict_linear(node_filesystem_avail_bytes[4h], 86400) < 0", "Predicted < 0 bytes in 24h", "RB-03-DISK-FULL", "journalctl --vacuum-size=200M"),
    DiagnosticRule("SR-004", "linux_host", "high", "High CPU I/O Wait Bottleneck", "avg by(instance)(rate(node_cpu_seconds_total{mode='iowait'}[5m])) > 0.25", "> 25% iowait", "RB-10-CEPH-OSD", "Check vmstat D-state tasks & disk latency"),
    DiagnosticRule("SR-005", "linux_host", "high", "Load Average > 2x CPU Cores", "node_load5 / count without(cpu)(node_cpu_seconds_total{mode='idle'}) > 2.0", "> 2.0 per core", "RB-10-CEPH-OSD", "Inspect ps aux & iowait"),
    DiagnosticRule("SR-006", "linux_host", "warning", "Swap Thrashing Detected", "rate(node_vmstat_pswpout[5m]) > 100", "> 100 pages/s", "RB-01-OOM", "Identify RSS consumer via ps aux"),
    DiagnosticRule("SR-007", "linux_host", "critical", "Systemd Unit Failed State", "node_systemd_unit_state{state='failed'} == 1", "state == failed", "RB-04-ZERO-TRUST-HOST", "systemctl status <unit> & journalctl"),
    DiagnosticRule("SR-008", "kubernetes", "critical", "Pod CrashLoopBackOff", "rate(kube_pod_container_status_restarts_total[15m]) > 0.2", ">= 3 restarts in 15m", "RB-02-K8S-CRASHLOOP", "kubectl rollout restart deployment/<name>"),
    DiagnosticRule("SR-009", "kubernetes", "critical", "Kubernetes Node NotReady", "kube_node_status_condition{condition='Ready',status='true'} == 0", "Ready != true", "RB-02-K8S-CRASHLOOP", "Inspect kubelet & containerd via sentinel-ro"),
    DiagnosticRule("SR-010", "kubernetes", "high", "Node MemoryPressure / DiskPressure", "kube_node_status_condition{condition=~'MemoryPressure|DiskPressure',status='true'} == 1", "Pressure condition true", "RB-03-DISK-FULL", "Inspect kubelet eviction & df -h"),
    DiagnosticRule("SR-011", "kubernetes", "critical", "Deployment Zero Ready Replicas", "kube_deployment_status_replicas_available == 0", "available == 0", "RB-02-K8S-CRASHLOOP", "Check events & readinessProbe"),
    DiagnosticRule("SR-012", "kubernetes", "high", "Cilium eBPF Policy Drops", "rate(cilium_drop_count_total[5m]) > 10", "> 10 drops/s", "RB-06-CILIUM-DROP", "Inspect Hubble L3/L4/L7 verdict logs"),
    DiagnosticRule("SR-013", "observability", "critical", "SLO Error Budget Fast Burn (14.4x)", "http_5xx_ratio_1h > 0.0144 and http_5xx_ratio_5m > 0.0144", "14.4x burn rate", "RB-02-K8S-CRASHLOOP", "Correlate traces in Tempo & pod logs"),
    DiagnosticRule("SR-014", "observability", "high", "CoreDNS SERVFAIL Spike", "rate(coredns_dns_responses_total{rcode='SERVFAIL'}[5m]) > 1", "> 1 SERVFAIL/s", "RB-07-COREDNS", "systemctl restart coredns.service"),
    DiagnosticRule("SR-015", "observability", "warning", "Prometheus/VM Scrape Target Down", "up == 0", "up == 0 for 3m", "RB-04-ZERO-TRUST-HOST", "Check TCP socket & exporter service"),
    DiagnosticRule("SR-016", "observability", "high", "VictoriaLogs Ingestion Slow Flush", "rate(vl_rows_dropped_total[5m]) > 0", "dropped > 0", "RB-03-DISK-FULL", "Check /var/lib/vlogs disk availability"),
    DiagnosticRule("SR-017", "database", "critical", "MySQL Connection Pool Saturation", "mysql_global_status_threads_connected / mysql_global_variables_max_connections > 0.9", "> 90% max_connections", "RB-05-MYSQL-LOCKS", "Inspect processlist & InnoDB locks"),
    DiagnosticRule("SR-018", "database", "high", "PostgreSQL Lock Wait Pileup", "pg_locks_count{mode='ExclusiveLock'} > 10", "> 10 waiting locks", "RB-05-MYSQL-LOCKS", "Inspect pg_stat_activity"),
    DiagnosticRule("SR-019", "storage", "critical", "Rook-Ceph Degraded PGs", "ceph_pg_degraded > 0", "degraded_pgs > 0", "RB-10-CEPH-OSD", "Check OSD pods & network latency"),
    DiagnosticRule("SR-020", "storage", "warning", "Ceph OSD Nearfull (>80%)", "ceph_osd_utilization > 80", "> 80% utilization", "RB-10-CEPH-OSD", "Expand storage or prune snapshots"),
    DiagnosticRule("SR-021", "network", "critical", "HAProxy Backend Down", "haproxy_backend_active_servers == 0", "0 active servers", "RB-02-K8S-CRASHLOOP", "Inspect backend health & HTTP/2 ALPN"),
    DiagnosticRule("SR-022", "network", "warning", "TLS Certificate Expiring (<14d)", "probe_ssl_earliest_cert_expiry - time() < 1209600", "< 14 days remaining", "RB-04-ZERO-TRUST-HOST", "Renew via cert-manager / OpenBao"),
    DiagnosticRule("SR-023", "russian_os", "high", "RED OS / Rocky SELinux AVC Denial", "journal_avc_denied_count > 0", "avc: denied events", "RB-09-REDOS-SELINUX", "Review audit2allow / restorecon via HITL"),
    DiagnosticRule("SR-024", "russian_os", "high", "Astra Linux ALD Pro / SSSD Auth Degradation", "sssd_domain_offline == 1", "SSSD offline", "RB-08-ASTRA-PARSEC", "Inspect SSSD/Kerberos & Parsec MAC labels"),
]


def list_rules_by_domain(domain: str = "") -> List[Dict[str, str]]:
    items = [r for r in RULES_CATALOG if not domain or r.domain == domain]
    return [
        {
            "rule_id": r.rule_id,
            "domain": r.domain,
            "severity": r.severity,
            "title": r.title,
            "signal": r.promql_or_signal,
            "threshold": r.threshold_desc,
            "runbook_id": r.runbook_id,
            "remediation_hint": r.remediation_hint,
        }
        for r in items
    ]
