"""Telegram Bot integration: real-time RCA alerts, interactive SRE commands, and HITL inline buttons.

Includes resilient connectivity options for restricted networks:
- Custom API base URL (`SENTINEL_TELEGRAM_API_BASE`) for reverse proxies / relays
- HTTP proxy support (`SENTINEL_TELEGRAM_PROXY`)
- Direct IP SNI routing (`SENTINEL_TELEGRAM_CONNECT_IP`)
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, List, Optional

import httpx

logger = logging.getLogger("sentinelops.telegram")


class TelegramHITLBot:
    """Zero-dependency Telegram Bot API client supporting inline HITL approval and interactive commands."""

    def __init__(
        self,
        bot_token: str,
        chat_id: str = "",
        api_base: str = "https://api.telegram.org",
        proxy_url: str = "",
        connect_ip: str = "",
    ) -> None:
        self.bot_token = (bot_token or "").strip()
        self.chat_id = (chat_id or "").strip()
        self.api_base = (api_base or "https://api.telegram.org").rstrip("/")
        self.proxy_url = (proxy_url or "").strip()
        self.connect_ip = (connect_ip or "").strip()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._offset = 0
        self._decision_handler: Optional[Callable[[str, bool, str], Dict[str, Any]]] = None
        self._command_handler: Optional[Callable[[str, str], str]] = None

    @property
    def enabled(self) -> bool:
        return bool(self.bot_token)

    @property
    def can_push(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    def _build_client(self, timeout: float) -> httpx.Client:
        kwargs: Dict[str, Any] = {"timeout": timeout}
        if self.proxy_url:
            kwargs["proxy"] = self.proxy_url
        if self.connect_ip:
            kwargs["verify"] = False
        return httpx.Client(**kwargs)

    def _api(self, method: str, payload: Dict[str, Any], timeout: float = 10.0) -> Optional[Dict[str, Any]]:
        if not self.bot_token:
            return None
        base = self.api_base
        headers: Dict[str, str] = {}
        if self.connect_ip and "api.telegram.org" in base:
            base = f"https://{self.connect_ip}"
            headers["Host"] = "api.telegram.org"
        url = f"{base}/bot{self.bot_token}/{method}"
        try:
            with self._build_client(timeout) as client:
                resp = client.post(url, json=payload, headers=headers)
                data = resp.json()
                return data if data.get("ok") else None
        except Exception as exc:
            logger.warning("Telegram API %s error: %s", method, exc)
            return None

    def get_me(self) -> Optional[Dict[str, Any]]:
        res = self._api("getMe", {}, timeout=6.0)
        return res.get("result") if res else None

    def send_text(self, text: str, chat_id: Optional[str] = None, reply_markup: Optional[Dict[str, Any]] = None) -> Optional[int]:
        target_chat = (chat_id or self.chat_id).strip()
        if not self.bot_token or not target_chat:
            return None
        payload: Dict[str, Any] = {"chat_id": target_chat, "text": text, "parse_mode": "Markdown"}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        res = self._api("sendMessage", payload)
        if res and "result" in res:
            return int(res["result"]["message_id"])
        # Retry without Markdown in case of formatting characters
        payload.pop("parse_mode", None)
        res = self._api("sendMessage", payload)
        if res and "result" in res:
            return int(res["result"]["message_id"])
        return None

    def send_approval_request(
        self,
        incident: Dict[str, Any],
        approval: Dict[str, Any],
        root_cause: str,
    ) -> Optional[int]:
        if not self.can_push:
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
        return self.send_text(text, reply_markup=reply_markup)

    def send_rca_summary(self, incident: Dict[str, Any], root_cause: str, confidence: float) -> None:
        if not self.can_push:
            return
        pct = int(round(confidence * 100))
        text = (
            f"🛡️ *SentinelOps RCA Ready ({pct}% confidence)*\n"
            f"*Инцидент:* {incident['title']} (`{incident['id']}`)\n"
            f"*Узел:* `{incident.get('target_host') or 'auto'}`\n\n"
            f"{root_cause[:700]}"
        )
        self.send_text(text)

    def start_polling(
        self,
        decision_handler: Callable[[str, bool, str], Dict[str, Any]],
        command_handler: Optional[Callable[[str, str], str]] = None,
    ) -> None:
        if not self.enabled or self._running:
            return
        self._decision_handler = decision_handler
        self._command_handler = command_handler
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
                    {"offset": self._offset, "timeout": 15, "allowed_updates": ["callback_query", "message"]},
                    timeout=20.0,
                )
                if res and res.get("result"):
                    for upd in res["result"]:
                        self._offset = int(upd["update_id"]) + 1
                        cb = upd.get("callback_query")
                        msg = upd.get("message")
                        if cb:
                            self._handle_callback(cb)
                        elif msg:
                            self._handle_message(msg)
            except Exception as exc:
                logger.warning("Telegram poll loop error: %s", exc)
                time.sleep(3)

    def _handle_message(self, msg: Dict[str, Any]) -> None:
        chat_id = str((msg.get("chat") or {}).get("id", ""))
        text = str(msg.get("text") or "").strip()
        if not chat_id or not text:
            return
        # Auto-discover operator chat_id on /start if not configured
        if not self.chat_id and text.startswith("/start"):
            self.chat_id = chat_id
            self.send_text(
                f"🛡️ *SentinelOps Bot подключён!*\nChat ID `{chat_id}` привязан для HITL-уведомлений и подтверждений.\n"
                "Доступные команды: `/health`, `/alerts`, `/investigate <описание>`",
                chat_id=chat_id,
            )
            return
        if self._command_handler and text.startswith("/"):
            reply = self._command_handler(text, chat_id)
            if reply:
                self.send_text(reply, chat_id=chat_id)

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
            ver_badge = (
                "✅ Проверено и восстановлено"
                if ver.get("verified")
                else ("✅ Выполнено" if approved else "❌ Отклонено")
            )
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
