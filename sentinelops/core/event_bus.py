"""Lightweight thread-safe in-memory Pub/Sub Event Bus for incident & audit streaming."""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List


@dataclass(frozen=True)
class BusEvent:
    topic: str
    payload: Dict[str, Any]
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))


EventHandler = Callable[[BusEvent], None]


class EventBus:
    """Decouples ingestion, agents, Telegram/Nextcloud notifiers, and UI streams."""

    def __init__(self, history_limit: int = 200) -> None:
        self._lock = threading.Lock()
        self._subs: Dict[str, List[EventHandler]] = defaultdict(list)
        self._history: List[BusEvent] = []
        self._history_limit = history_limit

    def subscribe(self, topic: str, handler: EventHandler) -> None:
        with self._lock:
            self._subs[topic].append(handler)

    def publish(self, topic: str, payload: Dict[str, Any]) -> BusEvent:
        evt = BusEvent(topic=topic, payload=payload)
        with self._lock:
            self._history.append(evt)
            if len(self._history) > self._history_limit:
                self._history = self._history[-self._history_limit :]
            handlers = list(self._subs.get(topic, [])) + list(self._subs.get("*", []))
        for fn in handlers:
            try:
                fn(evt)
            except Exception:
                continue
        return evt

    def recent_events(self, topic: str | None = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            items = self._history if not topic else [e for e in self._history if e.topic == topic]
            sliced = items[-limit:]
        return [{"topic": e.topic, "timestamp": e.timestamp, "payload": e.payload} for e in sliced]
