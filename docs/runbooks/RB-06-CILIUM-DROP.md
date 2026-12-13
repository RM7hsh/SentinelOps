# RB-06-CILIUM-DROP: Анализ сетевых отбросов Cilium eBPF и Hubble

## Симптомы
- Рост `cilium_drop_count_total` и ошибки `HTTP 503` между микросервисами.
- В потоках Hubble зафиксирован вердикт `DROPPED (Policy denied)`.

## Шаги расследования
1. Сбор вердиктов через `CiliumFlowAnalyzer.analyze_flows`.
2. Выявление пары `source -> destination:port` и заблокированного правила L3/L4/L7.
3. Проверка последних коммитов GitOps (`GitOpsChangeCorrelator`) для быстрого отката политики.
