# RB-15: Multi-Window SLO Error Budget Burn Rate Alerting

## 1. Описание порогов (Google SRE Framework)
| Политика | Длинное / Короткое окно | Коэффициент сгорания | Реакция |
| :--- | :--- | :--- | :--- |
| `fast_page_2pct` | 1h / 5m | `14.4x` (2% бюджета за час) | Немедленный Pager / Telegram HITL |
| `medium_page_5pct` | 6h / 30m | `6.0x` (5% бюджета за 6ч) | Эскалация дежурному SRE |
| `slow_ticket_10pct_24h` | 24h / 2h | `3.0x` | Инженерный тикет |

## 2. Автоматический расчёт в SentinelOps
- Модуль `sentinelops.analytics.sla_tracker` оценивает оба окна одновременно, исключая ложные срабатывания после кратких деплоев.
- `SLACompositorAndTracker.serial_composite_sla` вычисляет итоговый SLA цепочки последовательных сервисов и N+K реплик (биномиальный хвост).
