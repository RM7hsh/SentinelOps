# RB-14: Kubernetes Gateway API / Ingress 502-503 & Cilium BGP Drop

## 1. Симптомы и триггеры
- Массовые 502/503 на внешнем Ingress / Envoy Gateway при работающих Deployments.
- Сессия Cilium BGP перешла из `Established` в `Active` или анонсирует `0` префиксов LoadBalancer VIP.
- Рост `SERVFAIL` или `p99 > 150ms` в CoreDNS (`ndots:5` амплификация).

## 2. Диагностика Read-Only
1. Проверить соответствие `Ingress`/`HTTPRoute` и `EndpointSlice` (наличие `Ready=true` эндпоинтов) через `POST /api/v2/diagnostics/k8s-traffic`.
2. Выполнить чтение BGP-пиров (`cilium bgp peers`) и статуса TLS-сертификатов.
3. Оценить `cache_hit_ratio` CoreDNS; при `< 65%` проверить развёртывание NodeLocal DNSCache.
