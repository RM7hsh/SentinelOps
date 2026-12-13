# RB-09-REDOS-SELINUX: Диагностика SELinux AVC-отказов на РЕД ОС и Rocky Linux

## Политика безопасности
- Запрещено переводить SELinux в `Permissive` (`setenforce 0`) как постоянное решение.
- Агент считывает журналы `journalctl -t setroubleshoot` и `dmesg` через `RussianOSDiagnostics.parse_selinux_avc_denials`.

## Рекомендуемое исправление (HITL)
- Восстановление контекста безопасности (`restorecon -Rv <path>`) или генерация минимального модуля политики.
