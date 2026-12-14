# Отчёт о тестировании и бенчмарках SentinelOps v3

## 1. Экономия контекста LLM (реальный расчёт по схемам MCP-инструментов)
| Конфигурация | Подключённые схемы | Стартовый промпт (токены) | Экономия |
|---|---|---|---|
| Монолитный агент (полные JSON-схемы всех тулсетов × 6 шагов + нежатые логи/YAML) | Все 24+ MCP-тулы | **58 686** (`estimate_monolithic_baseline`) | базовая |
| **SentinelOps (`TriagePlanner` + `ContextBudgetManager`)** | 3 доменных MCP-слоя | **2 295 – 2 372** | **-96% (+56 314 – +56 391 tok)** |

## 2. Сквозной Benchmark (`POST /api/benchmarks`) — реальные замеры на `sentinel-01`
| Режим прогона | Модель / Движок | Сценарии | Верификация | Ср. расход (сумма шагов) | Ср. экономия базы | Время |
|---|---|---|---|---|---|---|
| **Replay (детерминированный)** | `deterministic-replay` | **7 / 7** | `all_verified: true` | `21 483 tok` | `+56 391 tok` | **10 962.82 ms (~10.96s)** |
| **Живой LLM (`opencode`)** | `opencode/deepseek-v4.1-flash-free` | **1 / 1** (`k8s_crashloop_db`) | `all_verified: true` | `11 900 tok` | `+56 314 tok` | **180 989.6 ms (~181.0s)** |

## 3. Живые контрольные прогоны на кластере `lab.rm.se` (Chaos Lab выключен)
1. **Аудит RAM/OOM и дисков на `obs-01` (`192.168.77.239`, `inc-1a145a56f7`):**
   - Источники: `VictoriaMetrics` (`topk(10, ...)` по нодам/подам/контейнерам cAdvisor), `K8s REST RO`, реальный `SSH sentinel-ro` (`df -h`, `du -xh /var /opt`, `ps --sort=-rss`, `dmesg`).
   - Выявлены реальные PID/RSS (`PID 96777 victoria-logs-p` 1 285 376 KB, `PID 96786 victoria-metric` 376 412 KB, `PID 97095 grafana` 352 512 KB), `approvals=0`, `blocks=0`, статус `resolved` (Strict Read-Only).
2. **Диагностика Rook-Ceph / CRD (`k8s-w-01`, `inc-dbe66b6bad`):**
   - Прямое чтение CRD `cephclusters` (`/apis/ceph.rook.io/v1/...`) + read-only `k8s-rest-exec` (`deploy/rook-ceph-tools -- ceph health detail`).
   - Обнаружен реальный алерт `HEALTH_WARN`: `BLUESTORE_SLOW_OP_ALERT` на `osd.0, osd.1, osd.2` (`apply_latency ≈ 9 ms` на `osd.0`), `approvals=0`, `blocks=0`.
3. **Прямой SSH на `k8s-w-02` (`192.168.77.246`, `inc-8d175e55b5`) без заглушек Chaos Lab:**
   - Выполнены `live-ssh-ro` (`df -h`, `du -xh`), `VictoriaMetrics` и `Kubernetes RO` без перехвата в `chaos-lab-*` (`tokens_used: 33 267`, остаток контекста сессии `97 805 / 131 072`).

## 4. Автоматизированное тестирование (`pytest`) и безопасность
- Внутри продакшен-контейнера `sentinelops` (`python:3.12-slim`): **`248 passed` за `110.64s`** (`0` ошибок).
- Локально в `.venv`: **`248 passed` за `46.43s`** (`0` ошибок).
- `RepositorySecretScanner`: `clean: True` по `184` файлам (`0` находок), строгий белый список Zero-Trust (`kubectl exec` ограничен только read-only `ceph` в `rook-ceph-tools`, `secrets` -> `403 Forbidden`, мутации в обычном режиме отключены).
- Zero-Trust SSH (`sentinel-ro`): развёрнут Ansible-плейбуком на **13 узлах** кластера `lab.rm.se` (`.233`–`.247`), имена хостов резолвятся автоматически.
