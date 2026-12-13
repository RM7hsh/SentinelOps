# RB-05-MYSQL-LOCKS: Диагностика блокировок InnoDB и исчерпания max_connections

## Симптомы
- `ERROR 1205 (HY000): Lock wait timeout exceeded` в журналах СУБД.
- Использование пула подключений > 90% (`mysql_global_status_threads_connected`).

## Шаги расследования
1. Анализ `SHOW PROCESSLIST` и `SHOW ENGINE INNODB STATUS` через `DatabaseDiagnosticAnalyzer`.
2. Корреляция с пулами upstream-сервисов.
3. При подтверждённой блокировке: предложение безопасного HITL-перезапуска сервиса или сброса пула.
