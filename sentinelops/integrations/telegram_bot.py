"""Telegram Bot integration: real-time RCA alerts and Human-in-the-Loop (Approve/Reject) inline buttons."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

import httpx

logger = logging.getLogger("sentinelops.telegram")


class TelegramHITLBot:
    """Zero-dependency Telegram Bot API client supporting inline HITL approval polling."""

    def __init__(self, bot_token: str, chat_id: str) -> None:
        self.bot_token = (bot_token or "").strip()
        self.chat_id = (chat_id or "").strip()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._offset = 0
        self._decision_handler: Optional[Callable[[str, bool, str], Dict[str, Any]]] = None

    @property
    def enabled(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    def _api(self, method: str, payload: Dict[str, Any], timeout: float = 10.0) -> Optional[Dict[str, Any]]:
        if not self.bot_token:
            return None
        url = f"https://api.telegram.org/bot{self.bot_token}/{method}"
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, json=payload)
                data = resp.json()
                return data if data.get("ok") else None
        except Exception as exc:
            logger.warning("Telegram API %s error: %s", method, exc)
            return None

    def send_approval_request(
        self,
        incident: Dict[str, Any],
        approval: Dict[str, Any],
        root_cause: str,
    ) -> Optional[int]:
        if not self.enabled:
            return None
        text = (
            f"🚨 *SentinelOps HITL Approval Required*\n\n"
            f"*Инцидент:* `{incident['title']}` (`{incident['id']}`)\n"
            f"*Узел:* `{approval.get('target_host') or 'cluster'}`\n"
            f"*Причина (RCA):* {root_cause[:450]}\n\n"
            f"*Предложенная команда ({approval.get('risk_level', 'medium')} risk):*\n"
            f"`{approval['command']}`\n\n"
            f"Подтвердить выполнение?"
        )
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "✅ Выполнить", "callback_data": f"approve:{approval['id']}"},
                    {"text": "❌ Отклонить", "callback_data": f"reject:{approval['id']}"},
                ]
            ]
        }
        res = self._api(
            "sendMessage",
            {
                "chat_id": self.chat_id,
                "text": text,
                "parse_mode": "Markdown",
                "reply_markup": reply_markup,
            },
        )
        if res and "result" in res:
            return int(res["result"]["message_id"])
        return None

    def send_rca_summary(self, incident: Dict[str, Any], root_cause: str, confidence: float) -> None:
        if not self.enabled:
            return
        pct = int(round(confidence * 100))
        text = (
            f"🛡️ *SentinelOps RCA Ready ({pct}% confidence)*\n"
            f"*Инцидент:* {incident['title']} (`{incident['id']}`)\n"
            f"*Узел:* `{incident.get('target_host') or 'auto'}`\n\n"
            f"{root_cause[:700]}"
        )
        self._api("sendMessage", {"chat_id": self.chat_id, "text": text, "parse_mode": "Markdown"})

    def start_polling(self, decision_handler: Callable[[str, bool, str], Dict[str, Any]]) -> None:
        if not self.enabled or self._running:
            return
        self._decision_handler = decision_handler
        self._running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True, name="sentinel-tg-poll")
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _poll_loop(self) -> None:
        while self._running:
            try:
                res = self._api(
                    "getUpdates",
                    {"offset": self._offset, "timeout": 15, "allowed_updates": ["callback_query"]},
                    timeout=20.0,
                )
                if res and res.get("result"):
                    for upd in res["result"]:
                        self._offset = int(upd["update_id"]) + 1
                        cb = upd.get("callback_query")
                        if cb:
                            self._handle_callback(cb)
            except Exception as exc:
                logger.warning("Telegram poll loop error: %s", exc)
                time.sleep(3)

    def _handle_callback(self, cb: Dict[str, Any]) -> None:
        data = str(cb.get("data", ""))
        if ":" not in data or not self._decision_handler:
            return
        action, approval_id = data.split(":", 1)
        if action not in ("approve", "reject"):
            return
        user_info = cb.get("from", {})
        actor = f"telegram:@{user_info.get('username') or user_info.get('id', 'operator')}"
        approved = action == "approve"
        try:
            outcome = self._decision_handler(approval_id, approved, actor)
            ver = outcome.get("verification", {})
            ver_badge = "✅ Проверено и восстановлено" if ver.get("verified") else ("✅ Выполнено" if approved else "❌ Отклонено")
            self._api("answerCallbackQuery", {"callback_query_id": cb["id"], "text": ver_badge})
            msg = cb.get("message") or {}
            if msg.get("chat", {}).get("id") and msg.get("message_id"):
                orig = msg.get("text", "")
                self._api(
                    "editMessageText",
                    {
                        "chat_id": msg["chat"]["id"],
                        "message_id": msg["message_id"],
                        "text": f"{orig}\n\n———\nСтатус: {ver_badge} ({actor})",
                    },
                )
        except Exception as exc:
            self._api("answerCallbackQuery", {"callback_query_id": cb["id"], "text": f"Error: {exc}"})
