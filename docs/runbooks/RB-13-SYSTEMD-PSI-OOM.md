# RB-13: Systemd Cgroup v2 OOM Kill & PSI Stall Triage

## 1. Симптомы и триггеры
- Юнит переходит в `Result=oom-kill` или `ManagedOOMKills > 0`.
- Частые рестарты (`NRestarts >= 3`, `SubState=auto-restart`) в связке с деградацией `/proc/pressure/memory` (`full avg10 >= 15.0`).
- Каскадное падение зависимых сервисов по `Requires=`.

## 2. Диагностика Read-Only
1. Снять свойства юнита: `systemctl show <unit>.service --all --no-pager`.
2. Считать PSI метрики хоста: `cat /proc/pressure/memory /proc/pressure/cpu /proc/pressure/io`.
3. Передать в `POST /api/v2/diagnostics/systemd` для автоматической постройки графа каскадных сбоев (`analyze_dependency_cascade`) и оценки безопасности `systemd-analyze security`.

## 3. Рекомендации по устранению (через HITL)
- Отличить реальную утечку RSS от заниженного `MemoryMax=` в unit drop-in `/etc/systemd/system/<unit>.d/limits.conf`.
- При выявлении слабого индекса песочницы (`grade: C/F`) применить `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`.
