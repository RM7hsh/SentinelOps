"""Comprehensive unit tests for LinuxOutputParser across free, df, ps, ss, vmstat, dmesg, and systemctl."""

from sentinelops.connectors.linux_parsers import LinuxOutputParser


def test_parse_free_detects_critical_memory_pressure() -> None:
    raw = (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:           7.9Gi       7.4Gi       120Mi        22Mi       380Mi       303Mi\n"
        "Swap:          1.0Gi       980Mi        44Mi\n"
    )
    snap = LinuxOutputParser.parse_free(raw)
    assert snap is not None
    assert snap.total_mib > 7900
    assert snap.available_mib == 303.0
    assert snap.pressure_level == "critical"
    assert snap.used_pct > 95.0


def test_parse_df_flags_critical_partitions_first() -> None:
    raw = (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        50G   12G   38G  24% /\n"
        "/dev/sdb1       100G   97G  3.0G  97% /var/log\n"
    )
    parts = LinuxOutputParser.parse_df(raw, critical_pct=85)
    assert len(parts) == 2
    assert parts[0].mountpoint == "/var/log"
    assert parts[0].critical is True
    assert parts[1].critical is False


def test_parse_ps_aux_sorts_by_rss() -> None:
    raw = (
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        "root         101  0.5  1.0 120000 32000 ?        Ss   00:00   0:01 /usr/sbin/sshd\n"
        "appsvc     19204 42.1 71.4 6142800 5891200 ?     Rl   00:10   2:30 /opt/ingestor/python3 worker.py\n"
    )
    procs = LinuxOutputParser.parse_ps_aux(raw, limit=5)
    assert len(procs) == 2
    assert procs[0].pid == 19204
    assert procs[0].rss_kib == 5891200


def test_parse_ss_vmstat_dmesg_and_systemctl() -> None:
    ss_raw = (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "tcp   LISTEN 0      4096   0.0.0.0:8428        0.0.0.0:*         users:((\"victoria-metrics\",pid=900,fd=7))\n"
    )
    listeners = LinuxOutputParser.parse_ss_listeners(ss_raw)
    assert len(listeners) == 1
    assert listeners[0].port == 8428

    vmstat_raw = (
        "procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
        " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n"
        " 2  7 210000 120000  12000 410000    0    0   140  8900 1200 3400 12  8 42 38  0\n"
    )
    vm = LinuxOutputParser.parse_vmstat(vmstat_raw)
    assert vm["ok"] is True
    assert vm["blocked_d_state"] == 7
    assert vm["iowait_pct"] == 38

    dmesg_raw = "[84129.112] Out of memory: Killed process 18421 (python3-ingestor) total-vm:6142800kB, anon-rss:5891200kB"
    oom = LinuxOutputParser.parse_dmesg_oom(dmesg_raw)
    assert oom["oom_detected"] is True
    assert oom["events"][0]["process"] == "python3-ingestor"

    svc_raw = (
        "● telemetry-ingestor.service - Telemetry Stream Ingestor\n"
        "   Loaded: loaded (/etc/systemd/system/telemetry-ingestor.service; enabled)\n"
        "   Active: active (running) since Mon 2026-12-14 00:52:02 MSK\n"
        " Main PID: 20411 (python3)\n"
    )
    svc = LinuxOutputParser.parse_systemctl_status(svc_raw)
    assert svc["healthy"] is True

    bundle = LinuxOutputParser.summarize_host_bundle(
        {"free": "Mem: 8Gi 7Gi 100Mi 0Mi 100Mi 300Mi", "dmesg": dmesg_raw, "systemctl": svc_raw}
    )
    assert bundle["memory"]["pressure"] == "critical"
    assert bundle["oom"]["oom_detected"] is True
    assert bundle["service"]["healthy"] is True
