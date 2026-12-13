"""Unit tests for DatabaseLockAndPoolAnalyzer (PostgreSQL blocking trees, cycles, InnoDB deadlocks, PgBouncer)."""

from __future__ import annotations

from sentinelops.diagnostics.database_deadlock_analyzer import (
    DatabaseLockAndPoolAnalyzer,
    PgSessionLockRow,
    PoolerMetrics,
)


def test_pg_blocking_tree_identifies_idle_in_tx_head_blocker() -> None:
    sessions = [
        PgSessionLockRow(
            pid=1001,
            usename="billing_svc",
            state="idle in transaction",
            duration_seconds=95.0,
            blocking_pids=[],
            query_fingerprint="UPDATE accounts SET balance = balance - 10 WHERE id = $1",
        ),
        PgSessionLockRow(
            pid=1002,
            usename="billing_svc",
            state="active",
            wait_event_type="Lock",
            wait_event="transactionid",
            duration_seconds=88.5,
            blocking_pids=[1001],
            query_fingerprint="UPDATE accounts SET balance = balance + 10 WHERE id = $1",
        ),
        PgSessionLockRow(
            pid=1003,
            usename="reporting",
            state="active",
            wait_event_type="Lock",
            wait_event="relation",
            duration_seconds=42.0,
            blocking_pids=[1002],
            query_fingerprint="ALTER TABLE accounts ADD COLUMN note text",
        ),
    ]
    res = DatabaseLockAndPoolAnalyzer.build_pg_blocking_tree(sessions)
    assert res["status"] == "critical"
    assert res["blocked_count"] == 2
    assert len(res["head_blockers"]) == 1
    assert res["head_blockers"][0]["pid"] == 1001
    assert len(res["idle_in_tx_blockers"]) == 1
    assert res["cycles"] == []


def test_pg_blocking_tree_detects_lock_cycle() -> None:
    sessions = [
        PgSessionLockRow(pid=201, usename="app", state="active", duration_seconds=5.0, blocking_pids=[202]),
        PgSessionLockRow(pid=202, usename="app", state="active", duration_seconds=5.0, blocking_pids=[201]),
    ]
    res = DatabaseLockAndPoolAnalyzer.build_pg_blocking_tree(sessions)
    assert res["status"] == "critical"
    assert len(res["cycles"]) == 1
    assert set(res["cycles"][0]) == {201, 202}


def test_innodb_deadlock_parser_and_pool_saturation() -> None:
    innodb_raw = """
LATEST DETECTED DEADLOCK
------------------------
*** (1) TRANSACTION:
TRANSACTION 421988, ACTIVE 12 sec starting index read
RECORD LOCKS space id 58 page no 4 n bits 72 index PRIMARY of table `orders`.`payments` trx id 421988 lock_mode X
*** (2) TRANSACTION:
TRANSACTION 421989, ACTIVE 10 sec updating or deleting
*** WE ROLL BACK TRANSACTION (2)
Buffer pool hit rate 985 / 1000
"""
    dl = DatabaseLockAndPoolAnalyzer.parse_innodb_deadlock_section(innodb_raw)
    assert dl["deadlock_detected"] is True
    assert len(dl["involved_transactions"]) == 2
    assert "orders.payments" in dl["contended_tables"]
    assert dl["rolled_back_victim"] == "2"
    assert dl["buffer_pool_hit_pct"] == 98.5

    pools = [
        PoolerMetrics("prod_billing", active_clients=120, waiting_clients=18, server_active=40, server_idle=0, max_client_conn=500, pool_size=40, avg_wait_ms=140.0),
        PoolerMetrics("prod_readonly", active_clients=10, waiting_clients=0, server_active=5, server_idle=15, max_client_conn=200, pool_size=20, avg_wait_ms=1.2),
    ]
    pa = DatabaseLockAndPoolAnalyzer.audit_connection_pools(pools)
    assert pa["status"] == "critical"
    assert pa["total_waiting_clients"] == 18
    assert len(pa["congested_pools"]) == 1
