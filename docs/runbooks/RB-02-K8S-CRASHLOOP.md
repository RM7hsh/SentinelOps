# RB-02-K8S-CRASHLOOP: Расследование CrashLoopBackOff и HTTP 503 в Kubernetes

## Симптомы
- Под в `CrashLoopBackOff`, количество рестартов >= 3 за 15 минут.
- На Cilium Gateway / HAProxy растёт доля ответов `HTTP 503`.

## Автоматические шаги SentinelOps (Read-Only)
1. Опрос подов и Warning-событий через Read-Only `ClusterRole` (`sentinel-ro`, без доступа к `Secret`).
2. Корреляция с метриками `http_requests_503_rate` и логами зависимости (Valkey / PostgreSQL CNPG).
3. Поиск недавних изменений манифестов (`GitOpsChangeCorrelator`).

## HITL Устранение и верификация
- Предлагаемая команда: `kubectl rollout restart deployment/<name> -n <namespace>`.
- `VerifierAgent` подтверждает переход пода в `Running (1/1 Ready)` и падение 503 до 0%.
