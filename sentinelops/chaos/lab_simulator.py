"""Built-in Chaos Lab Simulator: realistic multi-signal fault injection and recovery verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class ChaosScenario:
    key: str
    title: str
    severity: str
    target_host: str
    domain: str
    alert_summary: str
    service_name: str
    remediation_cmd: str
    metrics_active: Dict[str, Any]
    metrics_recovered: Dict[str, Any]
    logs_active: List[str]
    logs_recovered: List[str]
    ssh_outputs_active: Dict[str, str]
    ssh_outputs_recovered: Dict[str, str]
    k8s_status_active: Dict[str, Any] = field(default_factory=dict)
    k8s_status_recovered: Dict[str, Any] = field(default_factory=dict)


SCENARIOS: Dict[str, ChaosScenario] = {
    "oom_leak": ChaosScenario(
        key="oom_leak",
        title="OOM Killer & Memory Leak on telemetry-worker-01",
        severity="critical",
        target_host="telemetry-worker-01",
        domain="linux_host",
        alert_summary="Host memory utilization > 94% (Available < 320 MiB) and OOM Killer events detected for telemetry-ingestor.service",
        service_name="telemetry-ingestor.service",
        remediation_cmd="systemctl restart telemetry-ingestor.service",
        metrics_active={
            "node_memory_MemAvailable_bytes": 318_000_000,
            "node_memory_MemTotal_bytes": 8_589_934_592,
            "memory_used_pct": 96.3,
            "node_load1": 6.42,
            "oom_kills_5m": 2,
        },
        metrics_recovered={
            "node_memory_MemAvailable_bytes": 5_640_000_000,
            "node_memory_MemTotal_bytes": 8_589_934_592,
            "memory_used_pct": 34.3,
            "node_load1": 0.48,
            "oom_kills_5m": 0,
        },
        logs_active=[
            "2026-12-14T00:50:11Z kernel: Out of memory: Killed process 18421 (python3-ingestor) total-vm:6142800kB, anon-rss:5891200kB",
            "2026-12-14T00:50:14Z telemetry-ingestor[19204]: ERROR buffer queue unbounded growth: 412000 items buffered",
            "2026-12-14T00:50:14Z telemetry-ingestor[19204]: ERROR buffer queue unbounded growth: 412500 items buffered",
            "2026-12-14T00:50:15Z systemd[1]: telemetry-ingestor.service: Main process exited, code=killed, status=9/KILL",
        ],
        logs_recovered=[
            "2026-12-14T00:52:02Z systemd[1]: Started telemetry-ingestor.service - Telemetry Stream Ingestor.",
            "2026-12-14T00:52:04Z telemetry-ingestor[20411]: INFO buffer queue steady at 142 items; RSS 184 MiB",
        ],
        ssh_outputs_active={
            "free": "               total        used        free      shared  buff/cache   available\nMem:           7.9Gi       7.4Gi       120Mi        22Mi       380Mi       303Mi\nSwap:          1.0Gi       980Mi        44Mi",
            "ps": "USER         PID %CPU %MEM    VSZ   RSS COMMAND\nappsvc     19204 42.1 71.4 6142800 5891200 /opt/ingestor/venv/bin/python3 worker.py\npostgres    1102  2.1  4.2 512000 342000 /usr/lib/postgresql/16/bin/postgres",
            "dmesg": "[84129.112] Out of memory: Killed process 18421 (python3-ingestor) score 891 or sacrifice child\n[84135.409] Memory cgroup out of memory: Kill process 18421",
            "systemctl": "● telemetry-ingestor.service - Telemetry Stream Ingestor\n   Loaded: loaded (/etc/systemd/system/telemetry-ingestor.service; enabled)\n   Active: activating (auto-restart) (Result: signal) since Mon 2026-12-14 00:50:15 MSK",
        },
        ssh_outputs_recovered={
            "free": "               total        used        free      shared  buff/cache   available\nMem:           7.9Gi       2.1Gi       4.2Gi        22Mi       1.6Gi       5.4Gi\nSwap:          1.0Gi        12Mi      1012Mi",
            "ps": "USER         PID %CPU %MEM    VSZ   RSS COMMAND\nappsvc     20411  3.4  2.3 310200 188400 /opt/ingestor/venv/bin/python3 worker.py",
            "systemctl": "● telemetry-ingestor.service - Telemetry Stream Ingestor\n   Active: active (running) since Mon 2026-12-14 00:52:02 MSK",
        },
    ),
    "k8s_crashloop_db": ChaosScenario(
        key="k8s_crashloop_db",
        title="Kubernetes Pod CrashLoopBackOff & Valkey Timeout (telemetry-api)",
        severity="high",
        target_host="k8s-w-02",
        domain="kubernetes",
        alert_summary="KubePodCrashLooping in namespace 'telemetry' for deployment/telemetry-api; HTTP 503 rate 68% on Ingress",
        service_name="deployment/telemetry-api",
        remediation_cmd="kubectl rollout restart deployment/telemetry-api -n telemetry",
        metrics_active={
            "kube_pod_container_status_restarts_total": 14,
            "http_requests_503_rate": 0.68,
            "valkey_connected_clients": 0,
            "pg_pool_waiting_connections": 47,
        },
        metrics_recovered={
            "kube_pod_container_status_restarts_total": 0,
            "http_requests_503_rate": 0.0,
            "valkey_connected_clients": 18,
            "pg_pool_waiting_connections": 0,
        },
        logs_active=[
            "2026-12-14T00:51:03Z telemetry-api-7f9c4b-x2k9p ERROR failed to dial valkey-master.telemetry.svc:6379: connection refused",
            "2026-12-14T00:51:05Z telemetry-api-7f9c4b-x2k9p FATAL readiness probe failed: cachepool exhausted after DNS refresh",
        ],
        logs_recovered=[
            "2026-12-14T00:53:10Z telemetry-api-84b21d-m9p1q INFO connected to valkey-master.telemetry.svc:6379 & cnpg-rw:5432",
            "2026-12-14T00:53:12Z telemetry-api-84b21d-m9p1q INFO readiness probe 200 OK",
        ],
        ssh_outputs_active={
            "ss": "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0      4096   0.0.0.0:6443        0.0.0.0:*",
            "df": "Filesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        80G   31G   49G  39% /",
        },
        ssh_outputs_recovered={
            "ss": "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0      4096   0.0.0.0:6443        0.0.0.0:*",
        },
        k8s_status_active={
            "namespace": "telemetry",
            "pods": [
                {"name": "telemetry-api-7f9c4b-x2k9p", "ready": "0/1", "status": "CrashLoopBackOff", "restarts": 14, "node": "k8s-w-02"},
                {"name": "valkey-0", "ready": "1/1", "status": "Running", "restarts": 0, "node": "k8s-w-01"},
                {"name": "telemetry-pg-1", "ready": "1/1", "status": "Running", "restarts": 0, "node": "k8s-w-03"},
            ],
            "events": [
                "Warning BackOff pod/telemetry-api-7f9c4b-x2k9p: Back-off restarting failed container (stale endpoint cache before Valkey readiness)"
            ],
        },
        k8s_status_recovered={
            "namespace": "telemetry",
            "pods": [
                {"name": "telemetry-api-84b21d-m9p1q", "ready": "1/1", "status": "Running", "restarts": 0, "node": "k8s-w-02"},
                {"name": "valkey-0", "ready": "1/1", "status": "Running", "restarts": 0, "node": "k8s-w-01"},
                {"name": "telemetry-pg-1", "ready": "1/1", "status": "Running", "restarts": 0, "node": "k8s-w-03"},
            ],
            "events": ["Normal Started pod/telemetry-api-84b21d-m9p1q: Started container api"],
        },
    ),
    "disk_log_storm": ChaosScenario(
        key="disk_log_storm",
        title="Root Disk 97% Full Due to Unrotated Journald & Debug Logs",
        severity="high",
        target_host="obs-01",
        domain="linux_host",
        alert_summary="DiskSpaceCritical: /var/log usage 97% on obs-01 (only 1.2 GiB left); VictoriaLogs ingestion slowing",
        service_name="systemd-journald",
        remediation_cmd="journalctl --vacuum-size=200M",
        metrics_active={"node_filesystem_avail_bytes": 1_280_000_000, "disk_used_pct": 97.4, "iowait_pct": 28.5},
        metrics_recovered={"node_filesystem_avail_bytes": 24_500_000_000, "disk_used_pct": 48.2, "iowait_pct": 1.1},
        logs_active=[
            "2026-12-14T00:49:10Z victoria-logs[991]: WARN slow disk flush on /var/lib/vlogs (available < 3%)",
            "2026-12-14T00:49:12Z systemd-journald[412]: Runtime journal (/var/log/journal) consuming 18.4G",
        ],
        logs_recovered=[
            "2026-12-14T00:52:40Z systemd-journald[412]: Vacuuming done, freed 18.2G of archived journals",
            "2026-12-14T00:52:42Z victoria-logs[991]: INFO flush latency normalized to 4ms",
        ],
        ssh_outputs_active={
            "df": "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        50G   48G  1.2G  97% /\n/dev/sda1        50G   48G  1.2G  97% /var/log",
            "du": "18.4G\t/var/log/journal\n4.1G\t/var/log/containers",
        },
        ssh_outputs_recovered={
            "df": "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        50G   24G   25G  48% /",
        },
    ),
    "mysql_lock_storm": ChaosScenario(
        key="mysql_lock_storm",
        title="MySQL InnoDB Lock Wait Storm & Max Connections Exhaustion",
        severity="critical",
        target_host="db-shard-01",
        domain="linux_host",
        alert_summary="MySQL connections 198/200 (99%) on db-shard-01; InnoDB lock_wait_timeout exceeded for pon_upstream",
        service_name="mysql.service",
        remediation_cmd="systemctl restart mysql.service",
        metrics_active={"mysql_global_status_threads_connected": 198, "mysql_max_connections": 200, "innodb_row_lock_waits": 420},
        metrics_recovered={"mysql_global_status_threads_connected": 24, "mysql_max_connections": 200, "innodb_row_lock_waits": 0},
        logs_active=[
            "2026-12-14T01:10:02Z mysqld[2210]: ERROR 1205 (HY000): Lock wait timeout exceeded; try restarting transaction",
            "2026-12-14T01:10:04Z mysqld[2210]: WARN Too many connections (198/200) from pool 10.244.2.11",
        ],
        logs_recovered=["2026-12-14T01:12:00Z mysqld[4412]: INFO InnoDB buffer pool ready; active connections 24"],
        ssh_outputs_active={"ss": "ESTAB 198 0 0.0.0.0:3306 ..."},
        ssh_outputs_recovered={"ss": "ESTAB 24 0 0.0.0.0:3306 ..."},
    ),
    "cilium_policy_drop": ChaosScenario(
        key="cilium_policy_drop",
        title="Cilium eBPF Policy Drop Blocking Telemetry Ingress Traffic",
        severity="high",
        target_host="k8s-w-01",
        domain="kubernetes",
        alert_summary="Cilium drop rate > 120 pkt/s in namespace telemetry; Hubble L3/L4 policy denied egress to 5432",
        service_name="deployment/telemetry-api",
        remediation_cmd="kubectl rollout restart deployment/telemetry-api -n telemetry",
        metrics_active={"cilium_drop_count_total": 4890, "http_requests_503_rate": 0.42},
        metrics_recovered={"cilium_drop_count_total": 0, "http_requests_503_rate": 0.0},
        logs_active=["2026-12-14T01:11:10Z hubble-relay: DROP (Policy denied) src=telemetry-api dst=postgresql-cnpg:5432"],
        logs_recovered=["2026-12-14T01:12:30Z hubble-relay: FORWARDED src=telemetry-api dst=postgresql-cnpg:5432"],
        ssh_outputs_active={"ip": "eth0 UP 192.168.77.245/24"},
        ssh_outputs_recovered={"ip": "eth0 UP 192.168.77.245/24"},
    ),
    "coredns_nxdomain": ChaosScenario(
        key="coredns_nxdomain",
        title="CoreDNS Upstream Timeout & NXDOMAIN Latency Spike",
        severity="high",
        target_host="core-01",
        domain="linux_host",
        alert_summary="CoreDNS p99 lookup latency 2.4s and SERVFAIL rate 19% on core-01 (.236:53)",
        service_name="coredns.service",
        remediation_cmd="systemctl restart coredns.service",
        metrics_active={"coredns_dns_responses_servfail_total": 312, "coredns_dns_request_duration_p99_ms": 2410},
        metrics_recovered={"coredns_dns_responses_servfail_total": 0, "coredns_dns_request_duration_p99_ms": 3.2},
        logs_active=["2026-12-14T01:11:44Z coredns[810]: ERROR plugin/errors: 2 api.lab.rm.se. A: read udp -> i/o timeout"],
        logs_recovered=["2026-12-14T01:13:01Z coredns[1940]: INFO CoreDNS-1.11 ready; upstream healthy"],
        ssh_outputs_active={"ss": "UNCONN 0 0 192.168.77.236:53 0.0.0.0:*"},
        ssh_outputs_recovered={"ss": "UNCONN 0 0 192.168.77.236:53 0.0.0.0:*"},
    ),
    "cpu_dstate_iowait": ChaosScenario(
        key="cpu_dstate_iowait",
        title="High Load Average & Uninterruptible D-State I/O Bottleneck",
        severity="high",
        target_host="k8s-w-03",
        domain="linux_host",
        alert_summary="Load Average 18.4 (>2x vCPU) with 38% iowait on k8s-w-03; Ceph OSD flush stalled",
        service_name="docker.service",
        remediation_cmd="systemctl reload docker.service",
        metrics_active={"node_load1": 18.4, "node_cpu_iowait_pct": 38.2, "d_state_processes": 7},
        metrics_recovered={"node_load1": 1.1, "node_cpu_iowait_pct": 1.4, "d_state_processes": 0},
        logs_active=["2026-12-14T01:12:01Z kernel: INFO: task ceph-osd:11402 blocked for more than 120 seconds (D-state)"],
        logs_recovered=["2026-12-14T01:13:45Z kernel: OSD writeback queue drained; 0 blocked tasks"],
        ssh_outputs_active={"vmstat": "procs ---memory--- ---io--- ---system--- ---cpu---\n 2 7 0 210000 12000 410000 0 0 140 8900 1200 3400 12 8 42 38"},
        ssh_outputs_recovered={"vmstat": " 1 0 0 4200000 220000 1900000 0 0 4 120 400 900 4 2 93 1"},
    ),
}


class ChaosLabState:
    """In-memory fault state for deterministic Chaos demos and post-HITL recovery verification."""

    def __init__(self) -> None:
        self.active_faults: Dict[str, str] = {}  # target_host -> scenario_key
        self.recovered_hosts: Dict[str, str] = {}  # transient post-HITL verification cache

    def inject(self, scenario_key: str) -> ChaosScenario:
        if scenario_key not in SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario_key}'. Available: {list(SCENARIOS)}")
        sc = SCENARIOS[scenario_key]
        self.recovered_hosts.pop(sc.target_host, None)
        self.active_faults[sc.target_host] = scenario_key
        return sc

    def recover_for_host(self, target_host: str) -> Optional[ChaosScenario]:
        key = self.active_faults.pop(target_host, None)
        if key:
            self.recovered_hosts[target_host] = key
        return SCENARIOS.get(key) if key else None

    def clear_recovered(self, target_host: str) -> None:
        self.recovered_hosts.pop(target_host, None)

    def get_active_for_host(self, target_host: str) -> Optional[ChaosScenario]:
        key = self.active_faults.get(target_host)
        return SCENARIOS.get(key) if key else None

    def get_chaos_state_for_host(self, target_host: str) -> Optional[Tuple[ChaosScenario, bool]]:
        """Returns (scenario, is_active) ONLY if host is currently in active_faults or transient Chaos recovery."""
        if not target_host:
            return None
        if target_host in self.active_faults:
            sc = SCENARIOS.get(self.active_faults[target_host])
            return (sc, True) if sc else None
        if target_host in self.recovered_hosts:
            sc = SCENARIOS.get(self.recovered_hosts[target_host])
            return (sc, False) if sc else None
        return None

    def find_scenario(self, host_or_query: str) -> Optional[ChaosScenario]:
        if host_or_query in self.active_faults:
            return SCENARIOS[self.active_faults[host_or_query]]
        low = (host_or_query or "").lower()
        for key, sc in SCENARIOS.items():
            if sc.target_host.lower() in low or key in low or sc.service_name.lower() in low:
                return sc
        return None
