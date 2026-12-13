# RB-12: Bareos DR & PostgreSQL WAL Archiver Stall

## 1. Симптомы и триггеры
- Ошибка в `pg_stat_archiver`: `failed_count` растёт, а `last_failed_time > last_archived_time`.
- Накопление WAL-сегментов в `$PGDATA/pg_wal` (угроза 100% заполнения диска и остановки СУБД).
- В Bareos каталоге отсутствуют валидные Full/VirtualFull якоря или сломана цепочка Incremental/Differential.

## 2. Безопасная Read-Only диагностика
1. Проверить `SELECT archived_count, failed_count, last_archived_wal, last_failed_wal FROM pg_stat_archiver;`
2. В Bareos Director (`bconsole`) в read-only режиме запросить `list jobs` и `list volumes` и передать в `POST /api/v2/diagnostics/bareos`.
3. Оценить RPO (`pg.rpo_seconds`) и RTO восстановления полной цепочки Full+Diff+Incr.

## 3. Восстановление (HITL Gate)
- Очистить битый транспорт / права SSH или заполненный том `Pool` в Bareos Storage Daemon.
- После восстановления архивации запустить внеочередной инкрементальный снимок или `VirtualFull` без остановки первичной БД.
