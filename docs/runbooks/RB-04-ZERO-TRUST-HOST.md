# RB-04-ZERO-TRUST-HOST: Провижининг и аудит безопасности узлов (`sentinel-ro`)

## Политика наименьших привилегий
- Никогда не использовать `root` или `NOPASSWD: ALL` для AI-агентов.
- Выделенный пользователь `sentinel-ro` с отдельным SSH-ключом (`~/.ssh/sentinel_ro_ed25519`), входящий только в группы `adm` и `systemd-journal`.
- Read-only POSIX ACL (`setfacl -m u:sentinel-ro:rX`) на каталоги логов.

## Проверка границ
1. `SudoersSecurityLinter.lint_text` проверяет отсутствие GTFOBins и относительных путей.
2. `ComplianceAuditor.verify_remote_sentinel_ro` проверяет отказ на `sudo rm` и `ssh root@...`.
