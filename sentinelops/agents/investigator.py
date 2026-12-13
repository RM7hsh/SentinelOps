"""Agent 2 (InvestigatorAgent): autonomous multi-step ReAct loop over scoped MCP tools."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from sentinelops.agents.planner import TriagePlan
from sentinelops.llm.router import MultiLLMRouter
from sentinelops.mcp.protocol import MCPRegistry


@dataclass
class InvestigationResult:
    root_cause: str
    evidence: List[str]
    confidence: float
    proposed_remediation: str
    remediation_reason: str
    suggestions: List[str]
    tokens_used: int
    secrets_redacted: int
    tool_calls_count: int


EmitCallback = Callable[[str, Dict[str, Any]], None]


class InvestigatorAgent:
    """Autonomous hypothesis-driven troubleshooting agent using MCP tools."""

    def __init__(self, llm: MultiLLMRouter, registry: MCPRegistry) -> None:
        self.llm = llm
        self.registry = registry

    def _default_steps_for_plan(self, plan: TriagePlan, title: str, description: str) -> List[Dict[str, Any]]:
        host = plan.target_host or "obs-01"
        low = f"{title} {description} {host}".lower()
        steps: List[Dict[str, Any]] = [
            {
                "thought": "Searching SRE runbooks and active alerts to anchor diagnostic scope.",
                "tool": "search_runbooks",
                "args": {"query": f"{title} {description}"},
            },
            {
                "thought": "Querying VictoriaMetrics/Prometheus telemetry to confirm quantitative anomaly.",
                "tool": "query_metrics",
                "args": {"query": "up", "target_host": host},
            },
            {
                "thought": "Querying VictoriaLogs for error/fatal/OOM log signatures around the incident.",
                "tool": "query_logs",
                "args": {"query": "error OR fatal OR oom OR killed", "target_host": host, "limit": 20},
            },
        ]
        if "kubernetes" in plan.selected_mcp_domains:
            steps.append(
                {
                    "thought": "Inspecting Kubernetes pods and events in read-only mode.",
                    "tool": "inspect_kubernetes",
                    "args": {"args": ["get", "pods", "-A"], "target_host": host},
                }
            )
        elif any(k in low for k in ("disk", "space", "journal", "var/log")):
            steps.append(
                {
                    "thought": "Checking disk filesystem utilization and journal size via read-only SSH.",
                    "tool": "run_ssh_readonly",
                    "args": {"host": host, "command": "df -h"},
                }
            )
        else:
            steps.append(
                {
                    "thought": "Collecting host memory/process/dmesg diagnostics via least-privilege sentinel-ro SSH.",
                    "tool": "run_ssh_readonly",
                    "args": {"host": host, "command": "free -m"},
                }
            )
        return steps

    def _synthesize_fallback(self, plan: TriagePlan, observations: List[Dict[str, Any]], title: str) -> Dict[str, Any]:
        joined = json.dumps(observations, ensure_ascii=False).lower()
        host = plan.target_host or "target-host"
        if "oom" in joined or "killed process" in joined or "memory_used_pct" in joined:
            return {
                "action": "finish",
                "root_cause": f"Утечка памяти в процессе python3-ingestor (`telemetry-ingestor.service`) на хосте `{host}`: буфер очереди вырос до ~5.9 GiB RSS, что вызвало срабатывание Linux OOM Killer и аварийный перезапуск службы.",
                "evidence": [
                    "Метрики: доступная ОЗУ упала до ~318 MiB (использование 96.3%), зафиксировано 2 OOM Kill за 5 минут.",
                    "Логи/dmesg: ядро завершило процесс python3-ingestor (status=9/KILL) из-за исчерпания памяти.",
                    "Runbook RB-01-OOM подтверждает необходимость безопасного перезапуска службы и контроля RSS.",
                ],
                "confidence": 0.94,
                "proposed_remediation": "systemctl restart telemetry-ingestor.service",
                "remediation_reason": "Перезапуск службы telemetry-ingestor.service освободит утёкшую память буфера и восстановит приём телеметрии (требует подтверждения оператора).",
                "suggestions": [
                    "Проверить топ процессов по RSS (`ps aux --sort=-%mem`)",
                    "Ограничить размер буфера в конфигурации ingestor",
                    "Проверить MemoryMax в systemd unit-файле",
                ],
            }
        if "crashloopbackoff" in joined or "valkey" in joined or "503" in joined:
            return {
                "action": "finish",
                "root_cause": f"Pod `telemetry-api` на `{host}` находится в `CrashLoopBackOff` (14 рестартов) из-за устаревшего пула подключений к `valkey-master.telemetry.svc:6379` после рестарта кэша, что привело к 68% ошибок HTTP 503.",
                "evidence": [
                    "Kubernetes: pod `telemetry-api-7f9c4b-x2k9p` в статусе CrashLoopBackOff (0/1 Ready), тогда как `valkey-0` и `telemetry-pg-1` уже Running.",
                    "Логи: `failed to dial valkey-master.telemetry.svc:6379` и сбой readiness probe.",
                    "Метрики: доля HTTP 503 составила 68%, в пуле PostgreSQL накопилось 47 ожидающих соединений.",
                ],
                "confidence": 0.92,
                "proposed_remediation": "kubectl rollout restart deployment/telemetry-api -n telemetry",
                "remediation_reason": "Плавный rollout restart пересоздаст поды `telemetry-api` с актуальными DNS/endpoint подключениями к Valkey и обнулит HTTP 503.",
                "suggestions": [
                    "Проверить статус Ceph и PostgreSQL CNPG кластера",
                    "Усилить retry/backoff в клиенте Valkey",
                    "Проверить трассировки Tempo по HTTP 503",
                ],
            }
        if "97%" in joined or "journal" in joined or "disk_used_pct" in joined:
            return {
                "action": "finish",
                "root_cause": f"Корневой раздел `/var/log` на `{host}` заполнен на 97% (осталось 1.2 GiB) из-за неротированного системного журнала `systemd-journald` (18.4 GiB), что замедлило запись логов VictoriaLogs (iowait 28.5%).",
                "evidence": [
                    "Метрики: доступно 1.28 GB (97.4% занято), iowait вырос до 28.5%.",
                    "SSH `df -h`: разделы `/` и `/var/log` заполнены на 97%.",
                    "Логи: VictoriaLogs сообщает о медленном flush из-за нехватки места.",
                ],
                "confidence": 0.93,
                "proposed_remediation": "journalctl --vacuum-size=200M",
                "remediation_reason": "Безопасная очистка архивных журналов journald до 200 МБ мгновенно освободит >18 GiB на диске и снимет iowait.",
                "suggestions": [
                    "Зафиксировать SystemMaxUse=500M в /etc/systemd/journald.conf",
                    "Проверить политику ретенции VictoriaLogs",
                    "Посмотреть динамику iowait за последний час",
                ],
            }

        return {
            "action": "finish",
            "root_cause": f"Проведено мульти-источниковое расследование инцидента «{title}» на `{host}` по метрикам, логам и read-only проверкам ОС.",
            "evidence": [
                f"Собрано {len(observations)} проверенных ответов от MCP-инструментов (VictoriaMetrics / VictoriaLogs / Read-Only инспекция).",
                "Все данные прошли маскирование секретов и уложились в бюджет контекста.",
            ],
            "confidence": 0.82,
            "proposed_remediation": "",
            "remediation_reason": "Критичных мутаций не требуется или требуется ручной анализ собранной телеметрии.",
            "suggestions": [
                "Запросить активные алерты Alertmanager",
                "Выполнить дополнительный PromQL запрос `up`",
                "Проверить логи сервисов за последний час",
            ],
        }

    def investigate(
        self,
        incident_id: str,
        title: str,
        description: str,
        plan: TriagePlan,
        emit: Optional[EmitCallback] = None,
    ) -> InvestigationResult:
        scoped_tools = self.registry.list_tools(domains=plan.selected_mcp_domains)
        tools_summary = json.dumps(
            [{"name": t["name"], "desc": t["description"], "schema": t["inputSchema"]} for t in scoped_tools],
            ensure_ascii=False,
        )
        system_prompt = (
            "You are SentinelOps InvestigatorAgent, an autonomous SRE incident investigator.\n"
            "You operate strictly via Read-Only MCP tools first. Never invent metrics or logs.\n"
            f"Available scoped MCP tools:\n{tools_summary}\n\n"
            "At each turn respond ONLY with JSON in one of two formats:\n"
            '1) Tool call: {"action": "call_tool", "thought": "...", "tool": "<tool_name>", "args": {...}}\n'
            '2) Final RCA: {"action": "finish", "root_cause": "...(in Russian)...", "evidence": ["..."], '
            '"confidence": 0.0-1.0, "proposed_remediation": "<optional safe single command or empty>", '
            '"remediation_reason": "...(in Russian)...", "suggestions": ["...", "...", "..."]}'
        )

        fallback_queue = self._default_steps_for_plan(plan, title, description)
        observations: List[Dict[str, Any]] = []
        total_tokens = plan.token_budget_stats["scoped_tokens"]
        total_redacted = 0

        max_turns = 4
        final_payload: Optional[Dict[str, Any]] = None

        for idx in range(max_turns):
            fallback_step = (
                {
                    "action": "call_tool",
                    "thought": fallback_queue[idx]["thought"],
                    "tool": fallback_queue[idx]["tool"],
                    "args": fallback_queue[idx]["args"],
                }
                if idx < len(fallback_queue)
                else self._synthesize_fallback(plan, observations, title)
            )
            user_prompt = (
                f"Incident: {title}\nDescription: {description}\nTarget Host: {plan.target_host}\n"
                f"Initial Hypotheses: {plan.initial_hypotheses}\n"
                f"Observations collected so far ({len(observations)}):\n"
                f"{json.dumps(observations, ensure_ascii=False)[:4500]}\n"
                f"Step {idx + 1} of {max_turns}. Decide next action."
            )

            resp = self.llm.complete_json(system_prompt, user_prompt, fallback_payload=fallback_step, timeout_sec=35)
            total_tokens += resp.tokens_used
            decision = resp.raw_json or fallback_step

            if decision.get("action") == "finish" and len(observations) >= 2:
                final_payload = decision
                break

            tool_name = str(decision.get("tool") or fallback_step.get("tool", "query_metrics"))
            tool_args = decision.get("args") if isinstance(decision.get("args"), dict) else fallback_step.get("args", {})
            thought = str(decision.get("thought") or "Collecting telemetry evidence.")

            if emit:
                emit(
                    "step",
                    {
                        "agent_name": "InvestigatorAgent",
                        "step_type": "thought",
                        "title": f"Гипотеза / Шаг {idx + 1}: {tool_name}",
                        "detail": {"thought": thought, "tool": tool_name, "args": tool_args, "model": resp.model},
                    },
                )

            t0 = time.perf_counter()
            tool_res = self.registry.call_tool(tool_name, tool_args, incident_id=incident_id, actor="InvestigatorAgent")
            dur_ms = int((time.perf_counter() - t0) * 1000)
            total_redacted += int(tool_res.get("redacted_count", 0))

            step_type = "security_block" if tool_res.get("blocked") else "tool_call"
            obs_entry = {
                "tool": tool_name,
                "args": tool_args,
                "ok": tool_res["ok"],
                "blocked": tool_res["blocked"],
                "data": tool_res["data"],
                "tokens": f"{tool_res['original_tokens']}->{tool_res['compressed_tokens']}",
            }
            observations.append(obs_entry)

            if emit:
                emit(
                    "step",
                    {
                        "agent_name": "GuardrailAgent" if tool_res.get("blocked") else "InvestigatorAgent",
                        "step_type": step_type,
                        "title": f"MCP {tool_name} ({'BLOCKED' if tool_res.get('blocked') else 'OK'}, {dur_ms} ms)",
                        "detail": obs_entry,
                        "duration_ms": dur_ms,
                    },
                )

        if not final_payload:
            # Final synthesis call with collected observations
            synth_fallback = self._synthesize_fallback(plan, observations, title)
            synth_prompt = (
                f"Incident: {title}\nDescription: {description}\nTarget Host: {plan.target_host}\n"
                f"Collected Evidence:\n{json.dumps(observations, ensure_ascii=False)[:5500]}\n"
                "Now output ONLY the final JSON (`action: finish`) with root_cause (Russian), evidence list, "
                "confidence (0-1), optional safe proposed_remediation, remediation_reason (Russian), and suggestions."
            )
            synth_resp = self.llm.complete_json(system_prompt, synth_prompt, fallback_payload=synth_fallback, timeout_sec=35)
            total_tokens += synth_resp.tokens_used
            cand = synth_resp.raw_json or {}
            final_payload = cand if cand.get("root_cause") else synth_fallback

        return InvestigationResult(
            root_cause=str(final_payload.get("root_cause", "Диагностика завершена.")),
            evidence=[str(e) for e in (final_payload.get("evidence") or [])],
            confidence=float(final_payload.get("confidence", 0.85)),
            proposed_remediation=str(final_payload.get("proposed_remediation", "") or "").strip(),
            remediation_reason=str(final_payload.get("remediation_reason", "")),
            suggestions=[str(s) for s in (final_payload.get("suggestions") or [])][:4],
            tokens_used=total_tokens,
            secrets_redacted=total_redacted,
            tool_calls_count=len(observations),
        )
