# RB-11: Vector Log Pipeline Backpressure & Drops

## 1. Симптомы и триггеры
- `vector_buffer_discarded_events_total > 0`
- Рост `vector_buffer_byte_size / vector_buffer_max_byte_size >= 0.90`
- Всплеск `vector_component_errors_total` на трансформациях VRL (`remap`) или sink-компонентах (`victoria_logs`, `elasticsearch`, `loki`).

## 2. Безопасная Read-Only диагностика
1. Получить внутренние метрики Vector: `curl -fsS http://127.0.0.1:9598/metrics`
2. Выполнить анализ топологии через SentinelOps API v2:
   ```bash
   curl -fsS -X POST http://192.168.77.248:8088/api/v2/diagnostics/vector \
     -H 'Content-Type: application/json' \
     -d '{"prometheus_metrics_text": "..."}'
   ```
3. Проверить дисковый буфер `/var/lib/vector` через `df -h /var/lib/vector` и журнал `journalctl -u vector -n 100 --no-pager`.

## 3. Типовые первопричины и меры (через HITL)
- **Slow Downstream Sink (`downstream_sink_backpressure`):**VictoriaLogs/ClickHouse испытывает высокий I/O wait или достигнут лимит соединений. Увеличить `batch.max_bytes`, переключить буфер на `disk_v2` и разгрузить медленные запросы.
- **VRL Transform Exception (`vrl_transform_error_drop`):** Неэкранированный `parse_json!()` сбрасывает невалидные JSON-события. Добавить `.parsed, err = parse_json(.message)` без `!` и маршрутизацию в DLQ.
- **Cardinality / Log Storm:** При циклических panic-логах (>35% доли одного шаблона) активировать `dedupe` или агрегацию по шаблону.
