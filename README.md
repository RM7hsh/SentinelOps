# SentinelOps — Автономная мультиагентная SRE-платформа расследования и верификации инцидентов

**SentinelOps** — это on-premises мультиагентная AIOps-система для гибридной Linux- и Kubernetes-инфраструктуры (ВМ, systemd, Docker, Kubernetes, VictoriaMetrics, VictoriaLogs, Alertmanager, Zabbix), построенная по принципу **Zero-Trust Read-Only + Human-in-the-Loop (HITL)**.

> Автор: **Раджабали Рахимов** (команда `SentinelOps`, конференция «Горизонты искусственного интеллекта»)

---

## Зачем нужен SentinelOps (и чем он лучше аналогов)

| Критерий | K8sGPT | HolmesGPT / Cloud SRE Agents | **SentinelOps** |
|---|---|---|---|
| **Область работы** | Только манифесты K8s | Преимущественно K8s + западные облака | **Гибрид: Linux-хосты (ВМ/systemd/Docker) + Kubernetes + Observability** |
| **Расход контекста LLM** | Средний | До ~60 000 токенов при старте всех тулсетов | **~2 000–3 000 токенов (-95%)** за счёт доменного планировщика и сжатия логов |
| **Защита от мутаций** | Нет / ручная | Требует внешних патчей | **4 эшелона Zero-Trust из коробки** (`sentinel-ro`, sudoers whitelist, POSIX ACL `rX`, Policy Gate + Redactor) |
| **Устранение сбоев** | Только совет в тексте | Опасно без явного HITL | **HITL-подтверждение в Web UI и Telegram Bot** + авто-верификация восстановления |
| **Работа в закрытом контуре** | Зависит от API | Завязан на внешние конфиги | **Pluggable LLM Router:** Ollama / vLLM / LiteLLM / OpenCode DeepSeek / Replay-режим |

---

## Архитектура мультиагентного конвейера

```mermaid
flowchart LR
    IN["Alertmanager / Zabbix / SRE UI"] --> P["1. TriagePlanner<br/>(классификация домена,<br/>скоупинг MCP -95% токенов)"]
    P --> I["2. InvestigatorAgent<br/>(ReAct цикл гипотез<br/>и вызовов MCP)"]
    I <--> G["3. GuardrailAgent + Redactor<br/>(Read-Only Policy Gate,<br/>маскирование секретов)"]
    G <--> MCP["MCP JSON-RPC 2.0 Gateway<br/>(VictoriaMetrics, VictoriaLogs,<br/>K8s RO, SSH sentinel-ro, Runbooks)"]
    G -->|Если нужна мутация| HITL["HITL Gate<br/>(Web UI + Telegram Inline Buttons)"]
    HITL -->|Approve| V["4. VerifierAgent<br/>(Пост-проверка метрик/логов,<br/>Confidence %, MTTR, RCA)"]
```

### Четыре эшелона безопасности (Zero-Trust)
1. **Уровень ОС (`deploy/ansible/roles/sentinel_ro`):** выделенный непривилегированный пользователь `sentinel-ro` без `wheel`/`docker`, доступ только по выделенному SSH-ключу (без пароля и без root-ключа).
2. **Ограниченный `NOPASSWD sudo` и POSIX ACL:** разрешены только абсолютные пути read-only диагностики (`journalctl`, `dmesg`, `ss`, `systemctl status`), плюс `setfacl rX` на журналы.
3. **Программный Policy Gate & Secret Redactor:** блокировка любых опасных команд/инъекций и автоматическое маскирование паролей, Bearer-токенов, API-ключей и приватных ключей **до отправки в LLM**.
4. **Human-in-the-Loop (Web UI + Telegram):** ни одна мутирующая команда не выполняется без явного нажатия **«Подтвердить»** инженером, после чего `VerifierAgent` автоматически подтверждает восстановление сервиса.

---

## Быстрый старт (Локально или в Docker)

### Вариант 1: Локальный запуск (Chaos Lab + Web Console)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env
# По умолчанию включён SENTINEL_LLM_PROVIDER=opencode (либо установите replay / openai_compat)
uvicorn sentinelops.api.app:app --host 127.0.0.1 --port 8088
```
Откройте в браузере: `http://127.0.0.1:8088` и нажмите любую кнопку **⚡ Chaos** (`OOM Leak`, `K8s 503`, `Disk 97%`) для живой демонстрации работы всех 4 агентов.

### Вариант 2: Docker Compose
```bash
cp .env.example .env
docker compose up -d --build
```

### Вариант 3: Подключение боевого/лабораторного Linux и Kubernetes контура
1. Провижининг ограниченного пользователя `sentinel-ro` через Ansible:
   ```bash
   ansible-playbook deploy/ansible/provision_sentinel_ro.yml -i inventory.ini \
     -e "sentinel_ro_ssh_public_key='$(cat ~/.ssh/sentinel_ro_ed25519.pub)'"
   ```
2. Установка Read-Only RBAC в Kubernetes (без доступа к `Secret`):
   ```bash
   kubectl apply -f deploy/k8s/sentinel-ro-rbac.yaml
   ```

---

## Тестирование
```bash
pytest -v
```
Проверяются: политика блокировки мутаций (`ssh` и `kubectl`), маскирование секретов, сжатие логов и экономия токенов, сквозной 4-агентный цикл + HITL-восстановление, MCP JSON-RPC 2.0 и FastAPI/SSE эндпоинты.
