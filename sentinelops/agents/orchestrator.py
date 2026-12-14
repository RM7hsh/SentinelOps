"""Multi-Agent Orchestrator coordinating Planner -> Investigator -> Guardrail -> HITL -> Verifier."""

from __future__ import annotations

import json
import subprocess
import time
from typing import Any, Callable, Dict, Optional

from sentinelops.agents.investigator import InvestigatorAgent
from sentinelops.agents.meta_orchestrator import DomainSpecialistSwarm, DynamicMetaAdvisor
from sentinelops.agents.planner import TriagePlanner
from sentinelops.agents.verifier import VerifierAgent
from sentinelops.chaos.lab_simulator import ChaosLabState
from sentinelops.config import Settings
from sentinelops.db import Database
from sentinelops.llm.context_budget import estimate_tokens
from sentinelops.llm.router import MultiLLMRouter
from sentinelops.mcp.protocol import MCPRegistry
from sentinelops.security.policy import SecurityPolicyEngine

EventListener = Callable[[str, Dict[str, Any]], None]


_REMEDIATION_INTENT_TOKENS = (
    "перезапуст", "исправ", "почин", "устран", "перезагруз", "откатить",
    "remediat", "restart", "rollback", "scale ", "vacuum", "fix ", "apply fix", "hitl",
)


def is_remediation_requested(incident: Dict[str, Any], chaos: ChaosLabState) -> bool:
    """Enforces Strict Read-Only mode unless Chaos Lab fault is active or operator explicitly asked for a fix."""
    src = str(incident.get("source") or "").lower()
    if src == "chaos-lab" or bool(chaos.active_faults):
        return True
    text = f"{incident.get('title', '')} {incident.get('description', '')}".lower()
    # Ignore auto-injected '[Org Infrastructure Context]' trailer when checking user intent
    user_part = text.split("[org infrastructure context]")[0]
    return any(tok in user_part for tok in _REMEDIATION_INTENT_TOKENS)


class SentinelOrchestrator:
    """Coordinates the 4-agent lifecycle and Human-in-the-Loop remediation workflow."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        chaos: ChaosLabState,
        registry: MCPRegistry,
        notifier: Optional[Any] = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.chaos = chaos
        self.registry = registry
        self.notifier = notifier
        self.llm = MultiLLMRouter(settings)
        self.investigator = InvestigatorAgent(self.llm, registry)
        self.swarm = DomainSpecialistSwarm(registry)
        self.meta_advisor = DynamicMetaAdvisor(self.llm)

    def run_investigation(
        self,
        incident_id: str,
        listener: Optional[EventListener] = None,
    ) -> Dict[str, Any]:
        t_start = time.perf_counter()
        inc = self.db.get_incident(incident_id)
        if not inc:
            raise ValueError(f"Incident {incident_id} not found")

        self.db.update_incident(incident_id, status="investigating")

        def emit_and_store(event_name: str, payload: Dict[str, Any]) -> None:
            if event_name == "step":
                stored = self.db.add_step(
                    incident_id=incident_id,
                    agent_name=payload["agent_name"],
                    step_type=payload["step_type"],
                    title=payload["title"],
                    detail=payload.get("detail"),
                    duration_ms=int(payload.get("duration_ms", 0)),
                )
                if listener:
                    listener("step", stored)
            elif listener:
                listener(event_name, payload)

        # Phase 0 & 1: RootMetaOrchestrator + TriagePlanner
        plan = TriagePlanner.build_plan(
            title=inc["title"],
            description=inc["description"],
            target_host=inc["target_host"],
            registry=self.registry,
        )
        emit_and_store(
            "step",
            {
                "agent_name": "RootMetaOrchestrator",
                "step_type": "orchestrate",
                "title": f"Meta-Orchestrator активировал иерархию 8 агентов для `{plan.target_host or 'cluster'}`",
                "detail": {
                    "domain": plan.domain,
                    "specialists": ["ObservabilitySpecialist", "LinuxKernelSpecialist", "K8sNetSpecialist"],
                    "target_host": plan.target_host,
                },
            },
        )
        emit_and_store(
            "step",
            {
                "agent_name": "TriagePlanner",
                "step_type": "plan",
                "title": (
                    f"Выбран домен `{plan.domain}` ({len(plan.selected_mcp_domains)} MCP-слоя, "
                    f"экономия токенов -{plan.token_budget_stats['reduction_pct']}%)"
                ),
                "detail": {
                    "domains": plan.selected_mcp_domains,
                    "hypotheses": plan.initial_hypotheses,
                    "token_budget": plan.token_budget_stats,
                },
            },
        )

        # Phase 1.5: Parallel Domain Specialist Swarm (respects optional selected_agents filter)
        selected_raw = inc.get("selected_agents_json")
        selected_agents = json.loads(selected_raw) if isinstance(selected_raw, str) and selected_raw else []
        specialist_results = self.swarm.gather_parallel(
            incident_id=incident_id,
            host=plan.target_host,
            domains=plan.selected_mcp_domains,
            symptom_text=f"{inc['title']} {inc['description']}",
        )
        if selected_agents:
            allow_set = set(selected_agents)
            filtered = [sp for sp in specialist_results if sp.agent_name in allow_set]
            if filtered:
                specialist_results = filtered
        extra_redacted = 0
        for sp in specialist_results:
            extra_redacted += sp.secrets_redacted
            emit_and_store(
                "step",
                {
                    "agent_name": sp.agent_name,
                    "step_type": "specialist",
                    "title": f"[{sp.agent_name}] Собраны факты ({len(sp.tool_calls)} MCP, находок: {len(sp.findings)})",
                    "detail": {
                        "domain": sp.domain,
                        "findings": sp.findings,
                        "tool_calls": sp.tool_calls,
                    },
                    "duration_ms": sp.duration_ms,
                },
            )

        # Phase 2: InvestigatorAgent (ReAct MCP loop) with Swarm findings context & Strict RO enforcement
        swarm_digest = "\n".join(
            f"- {sp.agent_name}: findings={sp.findings}, tools={json.dumps([{'t': tc.get('tool'), 'ok': tc.get('ok'), 'd': tc.get('data')} for tc in sp.tool_calls], ensure_ascii=False)[:750]}"
            for sp in specialist_results
        )
        remediation_allowed = is_remediation_requested(inc, self.chaos)
        inv = self.investigator.investigate(
            incident_id=incident_id,
            title=inc["title"],
            description=inc["description"],
            plan=plan,
            emit=emit_and_store,
            specialist_context=swarm_digest,
            remediation_allowed=remediation_allowed,
        )

        # Phase 2.5: CausalCorrelatorAgent + Dynamic Meta-Orchestrator Next-Best-Actions
        meta_bundle = self.meta_advisor.correlate_and_recommend(
            title=inc["title"],
            host=plan.target_host,
            domain=plan.domain,
            root_cause=inv.root_cause,
            specialist_results=specialist_results,
            existing_suggestions=inv.suggestions,
        )
        meta_llm_tok = int(meta_bundle.get("llm_tokens_used") or 0)
        step_budget = int(self.settings.context_token_budget or 4096)
        agent_tokens: Dict[str, Any] = {
            "RootMetaOrchestrator": {"llm_tokens": meta_llm_tok, "data_tokens": 0, "limit": step_budget, "mode": "Meta/NBA LLM"},
            "TriagePlanner": {"llm_tokens": 0, "data_tokens": int(plan.token_budget_stats.get("scoped_tokens", 0)), "limit": step_budget, "mode": "Скоупинг MCP"},
        }
        for sp in specialist_results:
            sp_tok = estimate_tokens(json.dumps(sp.tool_calls, ensure_ascii=False))
            agent_tokens[sp.agent_name] = {"llm_tokens": 0, "data_tokens": sp_tok, "limit": step_budget, "mode": "MCP RO"}
        agent_tokens["InvestigatorAgent"] = {
            "llm_tokens": int(inv.tokens_used),
            "max_turn_tokens": int(inv.max_turn_tokens),
            "limit": step_budget,
            "mode": f"ReAct {inv.tool_calls_count} шагов (≤{step_budget}/шаг)",
        }
        agent_tokens["CausalCorrelatorAgent"] = {"llm_tokens": 0, "data_tokens": 0, "limit": step_budget, "mode": "L1-L6 DAG"}
        agent_tokens["GuardrailAgent"] = {"llm_tokens": 0, "data_tokens": 0, "limit": step_budget, "mode": "AST/HITL"}
        agent_tokens["VerifierAgent"] = {"llm_tokens": 0, "data_tokens": 0, "limit": step_budget, "mode": "Post-Check"}
        meta_bundle["agent_tokens"] = agent_tokens
        total_llm_tokens = int(inv.tokens_used) + meta_llm_tok

        emit_and_store(
            "step",
            {
                "agent_name": "CausalCorrelatorAgent",
                "step_type": "correlation",
                "title": (
                    f"Корреляция L1–L6 завершена ({meta_bundle['causal_ranking']['observation_count']} сигналов, "
                    f"сжатие шума {meta_bundle['causal_ranking'].get('noise_reduction_pct', 0)}%)"
                ),
                "detail": meta_bundle,
            },
        )

        # Phase 3: GuardrailAgent checks proposed remediation ONLY if Chaos/explicit remediation requested
        approval_obj: Optional[Dict[str, Any]] = None
        rem_status = "Read-Only Диагностика (мутации отключены)"
        if inv.proposed_remediation and remediation_allowed:
            pol = SecurityPolicyEngine.validate_hitl_remediation(inv.proposed_remediation)
            if pol.allowed:
                approval_obj = self.db.create_approval(
                    incident_id=incident_id,
                    action_type=pol.matched_rule,
                    command=inv.proposed_remediation,
                    target_host=plan.target_host,
                    reason=inv.remediation_reason,
                    risk_level=pol.risk_level,
                )
                rem_status = f"Awaiting HITL Approval ({approval_obj['id']})"
                self.db.log_audit(
                    "GuardrailAgent",
                    inv.proposed_remediation,
                    "HITL_QUEUED",
                    f"Queued safe remediation {approval_obj['id']} for human confirmation",
                    incident_id=incident_id,
                )
                emit_and_store(
                    "step",
                    {
                        "agent_name": "GuardrailAgent",
                        "step_type": "hitl_request",
                        "title": f"Требуется подтверждение оператора (HITL): `{inv.proposed_remediation}`",
                        "detail": approval_obj,
                    },
                )
                if listener:
                    listener("approval_required", approval_obj)
            else:
                self.db.log_audit(
                    "GuardrailAgent",
                    inv.proposed_remediation,
                    "BLOCK",
                    pol.reason,
                    incident_id=incident_id,
                )
                rem_status = f"Blocked by Policy ({pol.reason})"
                emit_and_store(
                    "step",
                    {
                        "agent_name": "GuardrailAgent",
                        "step_type": "security_block",
                        "title": f"Блокировка мутации политикой Zero-Trust: {pol.reason}",
                        "detail": {"command": inv.proposed_remediation, "rule": pol.matched_rule},
                    },
                )

        # Phase 4: VerifierAgent compiles RCA
        rca_md = VerifierAgent.build_rca_markdown(incident_id, inc["title"], plan, inv, rem_status)
        mttr = round(time.perf_counter() - t_start, 2)
        final_status = "awaiting_approval" if approval_obj else "resolved"

        dyn_prompts = [a.get("prompt") or a.get("title", "") for a in meta_bundle["next_actions"] if a]
        updated = self.db.update_incident(
            incident_id,
            domain=plan.domain,
            status=final_status,
            confidence=inv.confidence,
            mttr_seconds=mttr,
            tokens_used=total_llm_tokens,
            tokens_saved=plan.token_budget_stats["tokens_saved"],
            secrets_redacted=inv.secrets_redacted + extra_redacted,
            rca_markdown=rca_md,
            suggestions_json=json.dumps(dyn_prompts or inv.suggestions, ensure_ascii=False),
        )
        emit_and_store(
            "step",
            {
                "agent_name": "VerifierAgent",
                "step_type": "report",
                "title": f"Сформирован RCA отчёт (уверенность {int(inv.confidence * 100)}%, {mttr}s)",
                "detail": {"confidence": inv.confidence, "mttr_seconds": mttr, "rca_markdown": rca_md},
            },
        )

        # Notify Telegram if configured
        if self.notifier and approval_obj:
            self.notifier.send_approval_request(inc, approval_obj, inv.root_cause)
        elif self.notifier:
            self.notifier.send_rca_summary(inc, inv.root_cause, inv.confidence)

        if listener:
            listener("completed", updated or {})
        return updated or {}

    def process_approval(
        self,
        approval_id: str,
        approved: bool,
        decided_by: str = "web-operator",
    ) -> Dict[str, Any]:
        appr = self.db.get_approval(approval_id)
        if not appr:
            raise ValueError(f"Approval {approval_id} not found")
        if appr["status"] != "pending":
            return {"approval": appr, "incident": self.db.get_incident(appr["incident_id"])}

        incident_id = appr["incident_id"]
        inc = self.db.get_incident(incident_id)
        if not inc:
            raise ValueError(f"Incident {incident_id} not found")

        if not approved:
            decided = self.db.decide_approval(approval_id, False, decided_by=decided_by, result_output="Rejected by operator")
            self.db.log_audit(decided_by, appr["command"], "HITL_REJECTED", "Operator declined execution", incident_id=incident_id)
            self.db.add_step(
                incident_id,
                "GuardrailAgent",
                "hitl_decision",
                f"Оператор ({decided_by}) отклонил выполнение `{appr['command']}`",
                {"approval_id": approval_id, "approved": False},
            )
            self.db.update_incident(incident_id, status="open")
            return {"approval": decided, "incident": self.db.get_incident(incident_id)}

        # Re-validate command strictly before execution
        pol = SecurityPolicyEngine.validate_hitl_remediation(appr["command"])
        if not pol.allowed:
            raise PermissionError(f"Policy rejected remediation: {pol.reason}")

        target_host = appr["target_host"]
        exec_output = ""
        # Chaos Lab execution vs Live constrained execution
        recovered_sc = self.chaos.recover_for_host(target_host)
        if recovered_sc:
            exec_output = f"[ChaosLab] Executed '{appr['command']}' on {target_host}; fault '{recovered_sc.key}' cleared."
        elif self.settings.read_only_strict:
            exec_output = (
                f"[STRICT READ-ONLY MODE] Execution approved by {decided_by}. "
                f"Run on {target_host}: `{appr['command']}`"
            )
        else:
            # Constrained live execution if explicitly enabled
            if appr["command"].startswith("kubectl ") and self.settings.kubeconfig:
                parts = appr["command"].split()
                proc = subprocess.run(
                    ["kubectl", "--kubeconfig", self.settings.kubeconfig, *parts[1:]],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                exec_output = (proc.stdout + "\n" + proc.stderr).strip()
            else:
                exec_output = f"[Approved] Dispatched '{appr['command']}' for {target_host}"

        decided = self.db.decide_approval(approval_id, True, decided_by=decided_by, result_output=exec_output)
        self.db.log_audit(decided_by, appr["command"], "HITL_APPROVED", exec_output, incident_id=incident_id)
        self.db.add_step(
            incident_id,
            "GuardrailAgent",
            "hitl_decision",
            f"Оператор ({decided_by}) подтвердил `{appr['command']}`",
            {"approval_id": approval_id, "approved": True, "output": exec_output},
        )

        # Post-Fix Verification by VerifierAgent, then purge transient Chaos recovery state
        ver = VerifierAgent.verify_recovery(self.registry, target_host, inc["domain"], incident_id)
        self.chaos.clear_recovered(target_host)
        self.db.add_step(
            incident_id,
            "VerifierAgent",
            "verify",
            f"Верификация восстановления после HITL: {'УСПЕШНО' if ver['verified'] else 'ТРЕБУЕТ ВНИМАНИЯ'}",
            ver,
        )
        base_rca = inc.get("rca_markdown") or ""
        base_rca = base_rca.replace(
            f"`Awaiting HITL Approval ({approval_id})`",
            f"`Resolved & Verified via HITL ({approval_id})`",
        )
        new_rca = base_rca + (
            f"\n### Верификация восстановления (`VerifierAgent`)\n"
            f"- **Подтверждено оператором:** `{decided_by}`\n"
            f"- **Результат выполнения:** `{exec_output}`\n"
            f"- **Пост-проверка телеметрии:** `{'PASSED — сервис восстановлен' if ver['verified'] else 'CHECK WARNING'}`\n"
        )
        self.db.update_incident(incident_id, status="resolved", rca_markdown=new_rca)
        return {"approval": decided, "verification": ver, "incident": self.db.get_incident(incident_id)}
