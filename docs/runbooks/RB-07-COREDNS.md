# RB-07-COREDNS: Устранение сбоев CoreDNS и всплесков SERVFAIL

## Симптомы
- Рост `coredns_dns_responses_servfail_total` и задержки резолвинга > 2s.
- Ошибки `read udp -> i/o timeout` в логах CoreDNS.

## Шаги расследования
1. Проверка сокета `:53` через `ss -tuln` (`LinuxOutputParser.parse_ss_listeners`).
2. Проверка маршрутов (`NetworkDiagnosticAnalyzer.analyze_routes`) и апстримов DNS.
3. Перезапуск `coredns.service` через HITL и верификация снижения latency до < 5 ms.
