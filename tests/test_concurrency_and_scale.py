"""Concurrent SQLite WAL stress tests and scale validation."""

import threading
from pathlib import Path

from sentinelops.agents.orchestrator import SentinelOrchestrator
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.mcp.tools import build_mcp_registry


def test_concurrent_sqlite_wal_writes_and_investigations(tmp_path: Path) -> None:
    cfg = Settings(llm_provider="replay", db_path=str(tmp_path / "wal_stress.db"))
    db = Database(cfg.db_path)
    chaos = ChaosLabState()
    reg = build_mcp_registry(cfg, db, chaos)
    orch = SentinelOrchestrator(cfg, db, chaos, reg)

    errors = []
    created_ids = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        try:
            inc = db.create_incident(
                title=f"Concurrent Stress Incident #{idx}",
                description="OOM memory pressure check",
                target_host=f"node-{idx:02d}",
                severity="high",
                source="stress-test",
            )
            res = orch.run_investigation(inc["id"])
            with lock:
                created_ids.append(res["id"])
        except Exception as exc:
            with lock:
                errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"Concurrency errors: {errors}"
    assert len(created_ids) == 12
    assert len(db.list_incidents(limit=50)) == 12
