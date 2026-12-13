# Спецификация REST API и MCP JSON-RPC 2.0 (SentinelOps)

## REST API Endpoints
- `GET /` — 3-колоночная SRE Web Console (SPA без внешних CDN-зависимостей).
- `GET /api/health` — статус конфига, пробы VictoriaMetrics/VictoriaLogs/Alertmanager/Telegram и список Chaos-сценариев.
- `GET /api/incidents`, `POST /api/incidents`, `GET /api/incidents/{id}`, `DELETE /api/incidents/{id}` — CRUD инцидентов в SQLite WAL.
- `GET /api/incidents/{id}/stream` — Server-Sent Events (SSE) поток рассуждений агентов (`init`, `step`, `approval_required`, `completed`, `error`).
- `POST /api/approvals/{id}/decide` — принятие HITL-решения (`approved: true|false`) и автозапуск `VerifierAgent`.
- `POST /api/chaos/inject` — инъекция контролируемого сбоя (`oom_leak`, `k8s_crashloop_db`, `disk_log_storm`, `mysql_lock_storm`, `cilium_policy_drop`, `coredns_nxdomain`, `cpu_dstate_iowait`).
- `POST /api/webhooks/alertmanager`, `/api/webhooks/zabbix`, `/api/webhooks/grafana` — приём и нормализация алертов.
- `GET /api/topology`, `POST /api/analytics/correlate`, `POST /api/analytics/slo`, `POST /api/analytics/anomaly` — аналитический движок.
- `GET /api/security/posture`, `GET /api/audit` — аудит безопасности и журнал Zero-Trust.
- `GET /metrics` — экспортер метрик Prometheus/VictoriaMetrics.

## MCP JSON-RPC 2.0 (`stdio` и `POST /api/mcp/rpc`)
Поддерживаемые методы: `initialize`, `notifications/initialized`, `tools/list`, `tools/call`.
Доступные инструменты: `query_metrics`, `query_logs`, `get_active_alerts`, `run_ssh_readonly`, `check_tcp_port`, `inspect_kubernetes`, `search_runbooks`, `query_zabbix_problems`, `lookup_netbox`, `search_traces`, `correlate_alerts`, `detect_anomalies`, `evaluate_slo`.
