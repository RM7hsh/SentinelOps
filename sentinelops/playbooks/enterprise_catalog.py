"""Extended Enterprise SRE Playbook Catalog covering 18 infrastructure failure modes."""

from __future__ import annotations

from typing import Dict

from sentinelops.playbooks.engine import PLAYBOOKS, DiagnosticPlaybook, PlaybookStep


ENTERPRISE_PLAYBOOKS: Dict[str, DiagnosticPlaybook] = {
    **PLAYBOOKS,
    "PB-KAFKA-LAG": DiagnosticPlaybook(
        "PB-KAFKA-LAG",
        "Kafka Consumer Group Lag & ISR Degradation",
        "linux_host",
        ["kafka", "consumer", "lag", "isr", "partition"],
        [
            PlaybookStep("query_metrics", {"query": "kafka_consumergroup_lag", "target_host": "{host}"}, "Check consumer lag"),
            PlaybookStep("query_logs", {"query": "kafka OR under-replicated", "target_host": "{host}"}, "Check broker logs"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "df -h"}, "Verify broker disk space"),
        ],
    ),
    "PB-VALKEY-EVICT": DiagnosticPlaybook(
        "PB-VALKEY-EVICT",
        "Valkey / Redis Memory Saturation & Key Eviction Storm",
        "kubernetes",
        ["valkey", "redis", "evict", "maxmemory", "6379"],
        [
            PlaybookStep("query_metrics", {"query": "valkey_connected_clients", "target_host": "{host}"}, "Check Valkey connections"),
            PlaybookStep("inspect_kubernetes", {"args": ["get", "pods", "-A"], "target_host": "{host}"}, "Check Valkey pod status"),
            PlaybookStep("check_tcp_port", {"host": "{host}", "port": 6379}, "Measure TCP 6379 reachability"),
        ],
    ),
    "PB-OPENBAO-SEALED": DiagnosticPlaybook(
        "PB-OPENBAO-SEALED",
        "OpenBao / Vault Sealed State & PKI Lease Failure",
        "linux_host",
        ["openbao", "vault", "sealed", "pki", "8200"],
        [
            PlaybookStep("check_tcp_port", {"host": "{host}", "port": 8200}, "Verify OpenBao port 8200"),
            PlaybookStep("query_logs", {"query": "sealed OR vault OR openbao", "target_host": "{host}"}, "Inspect seal logs"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "systemctl status openbao"}, "Check systemd unit"),
        ],
    ),
    "PB-KEYCLOAK-OIDC": DiagnosticPlaybook(
        "PB-KEYCLOAK-OIDC",
        "Keycloak OIDC IdP 502/503 & Postgres Backend Degradation",
        "kubernetes",
        ["keycloak", "oidc", "sso", "auth", "502"],
        [
            PlaybookStep("inspect_kubernetes", {"args": ["get", "pods", "-A"], "target_host": "{host}"}, "Inspect keycloak pods"),
            PlaybookStep("query_logs", {"query": "keycloak OR oidc OR 502", "target_host": "{host}"}, "Fetch auth error logs"),
            PlaybookStep("search_traces", {"service": "keycloak", "min_duration_ms": 500}, "Inspect slow OIDC traces"),
        ],
    ),
    "PB-HAPROXY-HTTP2": DiagnosticPlaybook(
        "PB-HAPROXY-HTTP2",
        "HAProxy Backend Down & HTTP/2 Wildcard Coalescing 503",
        "linux_host",
        ["haproxy", "http2", "503", "keepalived", "vip"],
        [
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "systemctl status haproxy"}, "Inspect haproxy status"),
            PlaybookStep("query_logs", {"query": "503 OR haproxy OR misdirected", "target_host": "{host}"}, "Check 503 access logs"),
            PlaybookStep("check_tcp_port", {"host": "{host}", "port": 443}, "Check TLS VIP 443"),
        ],
    ),
    "PB-ZABBIX-AGENT": DiagnosticPlaybook(
        "PB-ZABBIX-AGENT",
        "Zabbix Agent2 / Proxy Unreachable & Active Checks Nodata",
        "linux_host",
        ["zabbix", "agent2", "10050", "10051", "nodata"],
        [
            PlaybookStep("query_zabbix_problems", {"min_severity": 2, "limit": 10}, "Fetch Zabbix active problems"),
            PlaybookStep("check_tcp_port", {"host": "{host}", "port": 10050}, "Verify agent port 10050"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "systemctl status zabbix-agent2"}, "Check zabbix-agent2 unit"),
        ],
    ),
    "PB-ASTRA-PARSEC": DiagnosticPlaybook(
        "PB-ASTRA-PARSEC",
        "Astra Linux SE Parsec MAC & ALD Pro SSSD Triage",
        "linux_host",
        ["astra", "parsec", "ald", "sssd", "mac"],
        [
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "systemctl status sssd"}, "Check SSSD daemon"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "journalctl -u sssd -n 20 --no-pager"}, "Inspect SSSD auth logs"),
            PlaybookStep("search_runbooks", {"query": "Astra Linux Parsec ALD Pro"}, "Load RB-08-ASTRA-PARSEC"),
        ],
    ),
    "PB-REDOS-SELINUX": DiagnosticPlaybook(
        "PB-REDOS-SELINUX",
        "RED OS / Rocky Linux SELinux AVC Denial Triage",
        "linux_host",
        ["redos", "selinux", "avc", "denied", "rocky"],
        [
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "dmesg"}, "Inspect kernel AVC messages"),
            PlaybookStep("query_logs", {"query": "avc denied", "target_host": "{host}"}, "Check auditd/journald AVC logs"),
            PlaybookStep("search_runbooks", {"query": "RED OS SELinux AVC"}, "Load RB-09-REDOS-SELINUX"),
        ],
    ),
    "PB-BAREOS-DR": DiagnosticPlaybook(
        "PB-BAREOS-DR",
        "Bareos / Velero Backup Failure & RPO Breach Investigation",
        "linux_host",
        ["bareos", "velero", "backup", "rpo", "snapshot"],
        [
            PlaybookStep("query_logs", {"query": "bareos OR velero OR backup failed", "target_host": "{host}"}, "Inspect backup job logs"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "df -h"}, "Verify backup spool capacity"),
        ],
    ),
    "PB-CEPH-DEGRADED": DiagnosticPlaybook(
        "PB-CEPH-DEGRADED",
        "Rook-Ceph Degraded Placement Groups & OSD Slow Ops",
        "kubernetes",
        ["ceph", "osd", "pg", "rook", "rbd"],
        [
            PlaybookStep("inspect_kubernetes", {"args": ["get", "pods", "-n", "rook-ceph"], "target_host": "{host}"}, "Check rook-ceph pods"),
            PlaybookStep("query_metrics", {"query": "ceph_pg_degraded", "target_host": "{host}"}, "Check degraded PGs"),
            PlaybookStep("run_ssh_readonly", {"host": "{host}", "command": "vmstat 1 2"}, "Check OSD iowait"),
        ],
    ),
}
