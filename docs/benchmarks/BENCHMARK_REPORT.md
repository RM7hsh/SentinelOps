# Отчёт о тестировании и бенчмарках SentinelOps

## 1. Экономия контекста LLM
| Конфигурация | Загруженные схемы | Стартовый промпт (токены) | Экономия |
|---|---|---|---|
| Монолитный агент (все облака + K8s + Helm + AWS/GCP) | 40+ тулсетов | ~60 000 | базовая |
| **SentinelOps (`TriagePlanner` + `ContextBudgetManager`)** | 3 доменных MCP-слоя | **1 102 – 2 500** | **-95% .. -98%** |

## 2. Апробация на живом кластере (`lab.rm.se`)
- **Kubernetes `v1.37.3` (6 нод):** `inspect_kubernetes` (122 ms), `pods=200 OK`, `secrets=403 Forbidden`.
- **VictoriaMetrics (`obs-01`):** `query_metrics` (56 ms, 55 активных таргетов).
- **Zero-Trust SSH (`sentinel-ro`):** `sudo -n journalctl` разрешён, `sudo -n rm` и `ssh root` заблокированы; идемпотентность Ansible `changed=0`.
- **LLM OpenCode (`opencode/deepseek-v4.1-flash-free`):** стоимость `$0`, уверенность диагноза `82%`.

## 3. Автоматизированное тестирование (`pytest`)
- Политика безопасности (SSH + kubectl + HITL + GTFOBins fuzz matrix): **100% блокировка опасных паттернов**.
- Маскирование секретов (`Bearer`, `API keys`, `Telegram tokens`, `DB URLs`, `PEM`): **0 утечек**.
- Стресс-тест сжатия 10 000 строк логов: сжатие до `< 800` токенов.
- Многопоточный SQLite WAL стресс-тест (`12` параллельных потоков): **0 ошибок блокировки**.
