# RB-10-CEPH-OSD: Расследование деградации PG Rook-Ceph и процессов в D-state

## Симптомы
- Статус `HEALTH_WARN` / `PG_DEGRADED` или утилизация OSD > 80%.
- Процессы в состоянии `D (uninterruptible sleep)` и `iowait > 25%` по данным `vmstat`.

## Шаги расследования
1. Анализ `ceph status -f json` и `ceph osd df -f json` через `CephDiagnosticAnalyzer`.
2. Проверка `vmstat` и `dmesg` на аппаратные ошибки дисков.
3. Верификация синхронизации времени (`MON_CLOCK_SKEW`) и восстановления кворума.
