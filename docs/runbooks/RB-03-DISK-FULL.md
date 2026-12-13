# RB-03-DISK-FULL: Прогнозирование и устранение переполнения дисков

## Симптомы
- Алерт `SentinelDiskFillingUpFast` (`predict_linear` прогнозирует 0 байт < 24ч) или > 90% занято на `/` / `/var/log`.
- Рост `iowait` и замедление записи VictoriaLogs / СУБД.

## Автоматические шаги SentinelOps (Read-Only)
1. `run_ssh_readonly` выполняет `df -h` и `du -sh /var/log/*`.
2. `AnomalyDetector.forecast_saturation` оценивает время до полного исчерпания диска.

## HITL Устранение и верификация
- Безопасная HITL-команда: `journalctl --vacuum-size=200M`.
- После подтверждения `VerifierAgent` проверяет освобождение места и нормализацию `iowait`.
