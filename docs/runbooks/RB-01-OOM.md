# RB-01-OOM: Диагностика утечки памяти и срабатывания Linux OOM Killer

## Симптомы
- Алерт `SentinelMemorySaturationCritical`: утилизация ОЗУ > 92% (`node_memory_MemAvailable_bytes`).
- В `dmesg` / `VictoriaLogs` зафиксированы события `Out of memory: Killed process <PID>`.
- Служба (`systemd` или контейнер) уходит в рестарт с кодом `status=9/KILL`.

## Автоматические шаги SentinelOps (Read-Only)
1. `TriagePlanner` выбирает домены `observability` + `linux_host`.
2. `InvestigatorAgent` выполняет `query_metrics` (`node_memory_MemAvailable_bytes`), `query_logs` (`oom OR killed`), и через `sentinel-ro` SSH вызывает `free -m`, `ps aux | head -n 15`, `dmesg -T`.
3. `LinuxOutputParser` ранжирует процессы по RSS и проверяет давление памяти.

## HITL Устранение и верификация
- Предлагаемая команда (требует подтверждения оператора): `systemctl restart <service>`.
- После подтверждения `VerifierAgent` проверяет рост `MemAvailable` и статус `active (running)`.
