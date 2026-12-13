# ADR-003: Human-in-the-Loop (HITL) и отказоустойчивость Telegram в РФ

## Контекст
При расследовании инцидентов инженер должен получать уведомление и иметь возможность подтвердить или отклонить безопасное действие (например, `kubectl rollout restart` или `systemctl restart`) как из веб-консоли, так и с мобильного телефона.

## Решение
1. **Двухканальный HITL (`pending_approvals` в SQLite WAL):**
   - Единая таблица ожидающих подтверждений обслуживает одновременно Web UI и Telegram Bot (`✅ Выполнить / ❌ Отклонить`).
   - Каждая команда повторно проверяется через `SecurityPolicyEngine.validate_hitl_remediation()` непосредственно перед исполнением.
   - После одобрения `VerifierAgent` автоматически опрашивает метрики и логи для подтверждения фактического восстановления.
2. **Сетевая устойчивость Telegram Bot API:**
   - Поддержка `SENTINEL_TELEGRAM_API_BASE` (кастомный relay / reverse-proxy endpoint).
   - Поддержка `SENTINEL_TELEGRAM_PROXY` (HTTP/SOCKS прокси).
   - Поддержка `SENTINEL_TELEGRAM_CONNECT_IP` (прямая маршрутизация по IP с заголовком `Host: api.telegram.org`).
   - Параллельная поддержка self-hosted **Nextcloud Talk** (`hub.lab.rm.se`).
