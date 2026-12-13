# Модель безопасности SentinelOps (Zero-Trust Read-Only & ФСТЭК/Enterprise OS Compliance)

## 1. Принципы эшелонированной защиты
1. **Изоляция учётной записи ОС (`sentinel-ro`):**
   - Пользователь без прав `wheel`, `sudo` или `docker`.
   - Авторизация только по выделенному ключу `ed25519`, который отсутствует в `/root/.ssh/authorized_keys`.
   - Гранулярный `/etc/sudoers.d/sentinel-ro` с абсолютными путями и `validate: visudo -cf %s`.
   - Прозрачный wrapper `/usr/local/bin/docker`, пропускающий только `ps|inspect|logs|top|stats|version|info`.
2. **Изоляция Kubernetes RBAC:**
   - `ClusterRole sentinel-ro-reader` не включает ресурс `secrets` (попытка чтения даёт `403 Forbidden`).
   - Контейнер `sentinelops` запускается от `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
3. **Программный Policy Gate и SecretRedactor:**
   - Проверка всех команд через `SecurityPolicyEngine` (защита от `;`, `&&`, `||`, `$()`, `` ` ``, редиректов, редакторов и интерпретаторов).
   - Вырезание Bearer-токенов, API-ключей, паролей в URL, Telegram-токенов и PEM-ключей до попадания в LLM.
4. **Совместимость с Astra Linux SE, РЕД ОС и Альт Линукс:**
   - Инспекция Parsec MAC (`pdp-flbl`, `astra-modeswitch get`) и SELinux AVC без отключения защитных подсистем (`setenforce 0` запрещён).
   - Модуль `CISLinuxBenchmarkAuditor` для непрерывного аудита параметров ядра (`ASLR`, `suid_dumpable`, `rp_filter`, `kptr_restrict`).
