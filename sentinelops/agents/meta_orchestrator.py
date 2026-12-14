"""Hierarchical 8-Agent Meta-Orchestrator & Parallel Domain Specialists.

Architecture (8 specialized agent roles):
  0. RootMetaOrchestrator   - Supervises specialist delegation, L1-L6 synthesis & dynamic Next-Best-Actions
  1. TriagePlanner          - Classifies fault domain and scopes MCP JSON-RPC schemas (-96..-98% tokens)
  2. K8sNetSpecialist       - Probes Kubernetes pods, Gateway/Ingress, EndpointSlices, Cilium BGP, CoreDNS
  3. LinuxKernelSpecialist  - Probes host OS via sentinel-ro SSH, systemd PSI/OOM, df/free/ss
  4. ObservabilitySpecialist- Probes VictoriaMetrics PromQL, VictoriaLogs LogSQL, Alertmanager, Vector
  5. InvestigatorAgent      - Multi-step ReAct reasoning loop backed by LLM (DeepSeek / local OpenAI-compat)
  6. CausalCorrelatorAgent  - Propagates signals across L1-L6 Bayesian graph & ranks root cause probability
  7. GuardrailAgent         - Enforces AST/Regex Read-Only policy, SecretRedactor, and HITL queue
  8. VerifierAgent          - Computes Confidence Score, MTTR, and post-remediation verification
"""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from sentinelops.analytics.incident_correlation_matrix import (
    CausalFaultCorrelator,
    InfraLayer,
    SignalObservation,
)
from sentinelops.llm.router import MultiLLMRouter
from sentinelops.mcp.protocol import MCPRegistry


@dataclass
class SpecialistProbeResult:
    """Evidence bundle returned by a parallel domain specialist agent."""

    agent_name: str
    domain: str
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    observations: List[SignalObservation] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    duration_ms: int = 0
    secrets_redacted: int = 0


class DomainSpecialistSwarm:
    """Runs specialized read-only diagnostic agents in parallel before deep LLM ReAct synthesis."""

    def __init__(self, registry: MCPRegistry) -> None:
        self.registry = registry

    def _run_k8s_net_specialist(self, incident_id: str, host: str, domains: List[str], symptom_low: str = "") -> SpecialistProbeResult:
        t0 = time.perf_counter()
        res = SpecialistProbeResult(agent_name="K8sNetSpecialist", domain="kubernetes")
        if "kubernetes" not in domains:
            return res

        pods = self.registry.call_tool(
            "inspect_kubernetes",
            {"args": ["get", "pods", "-A"], "target_host": host},
            incident_id=incident_id,
            actor="K8sNetSpecialist",
        )
        res.secrets_redacted += int(pods.get("redacted_count", 0))
        res.tool_calls.append({"tool": "inspect_kubernetes:pods", "ok": pods.get("ok", False), "data": pods.get("data")})
        raw = json.dumps(pods.get("data") or {}, ensure_ascii=False).lower()

        if any(k in symptom_low or k in raw for k in ("ceph", "rook", "osd", "storage", "bluestore")):
            cc = self.registry.call_tool(
                "inspect_kubernetes",
                {"args": ["get", "cephclusters", "-n", "rook-ceph"], "target_host": host},
                incident_id=incident_id,
                actor="K8sNetSpecialist",
            )
            res.tool_calls.append({"tool": "inspect_kubernetes:cephclusters", "ok": cc.get("ok", False), "data": cc.get("data")})
            ceph_st = self.registry.call_tool(
                "inspect_kubernetes",
                {"args": ["-n", "rook-ceph", "exec", "deploy/rook-ceph-tools", "--", "ceph", "health", "detail"], "target_host": host},
                incident_id=incident_id,
                actor="K8sNetSpecialist",
            )
            res.tool_calls.append({"tool": "inspect_kubernetes:ceph_health_detail", "ok": ceph_st.get("ok", False), "data": ceph_st.get("data")})
            ceph_raw = json.dumps(ceph_st.get("data") or {}, ensure_ascii=False)
            if "HEALTH_WARN" in ceph_raw or "BLUESTORE_SLOW_OP_ALERT" in ceph_raw or "HEALTH_ERR" in ceph_raw:
                res.findings.append(f"Rook-Ceph health issue detected: {ceph_raw[:240]}")

        if any(k in raw for k in ("crashloopbackoff", "error", "oomkilled", "notready", "failed")):
            res.findings.append("Обнаружены сбойные поды/события в Kubernetes")
            res.observations.append(
                SignalObservation(
                    signal_id="k8s-pod-unhealthy",
                    layer=InfraLayer.L5_K8S_WORKLOADS,
                    component="kubernetes-pods",
                    host=host or "k8s-cluster",
                    category="k8s_crashloop" if "crashloop" in raw else "endpoint_blackhole",
                    severity_weight=0.88,
                    summary="Unhealthy Kubernetes pod readiness or CrashLoop state",
                )
            )
        if "503" in raw or "502" in raw:
            res.observations.append(
                SignalObservation(
                    signal_id="edge-503-signal",
                    layer=InfraLayer.L6_EDGE_USER_SLO,
                    component="ingress-gateway",
                    host=host or "edge",
                    category="http_502_503",
                    severity_weight=0.92,
                    summary="Edge HTTP 502/503 responses correlated with backend unavailability",
                )
            )
        res.duration_ms = int((time.perf_counter() - t0) * 1000)
        return res

    def _run_linux_kernel_specialist(self, incident_id: str, host: str, symptom_low: str) -> SpecialistProbeResult:
        t0 = time.perf_counter()
        res = SpecialistProbeResult(agent_name="LinuxKernelSpecialist", domain="linux_host")
        target = host.strip()
        if not target:
            # Avoid hardcoded fallback to obs-01 on cluster-wide prompts without an explicit target host
            res.findings.append("Хост не указан явно: LinuxKernelSpecialist ожидает конкретный узел из PromQL/K8s (исключён фоллбэк на obs-01)")
            res.duration_ms = int((time.perf_counter() - t0) * 1000)
            return res

        commands_to_run: List[str] = []
        if any(k in symptom_low for k in ("disk", "space", "journal", "var/log", "диск", "место", "df")):
            commands_to_run = [
                "df -h",
                "sudo -n du -xh --max-depth=2 /var /opt 2>/dev/null | sort -rh | head -n 15",
            ]
        elif any(k in symptom_low for k in ("oom", "mem", "ram", "rss", "памят", "утеч", "docker")):
            commands_to_run = [
                "ps -eo pid,ppid,user,%mem,%cpu,rss,comm --sort=-rss | head -n 15",
                'sudo -n dmesg -T | grep -i -E "oom|killed|out of memory" | tail -n 15',
                'sudo -n docker stats --no-stream --format "table {{.Name}}\\t{{.MemUsage}}\\t{{.MemPerc}}\\t{{.CPUPerc}}"',
            ]
        elif any(k in symptom_low for k in ("cpu", "load", "d-state", "iowait", "нагруз")):
            commands_to_run = [
                "ps -eo pid,ppid,user,%cpu,%mem,rss,comm --sort=-%cpu | head -n 15",
                "vmstat 1 2",
            ]
        else:
            commands_to_run = ["free -m", "df -h"]

        for cmd in commands_to_run:
            ssh_out = self.registry.call_tool(
                "run_ssh_readonly",
                {"host": target, "command": cmd},
                incident_id=incident_id,
                actor="LinuxKernelSpecialist",
            )
            res.secrets_redacted += int(ssh_out.get("redacted_count", 0))
            res.tool_calls.append({"tool": f"run_ssh_readonly:{cmd}", "ok": ssh_out.get("ok", False), "data": ssh_out.get("data")})
            raw = json.dumps(ssh_out.get("data") or {}, ensure_ascii=False).lower()
            if "97%" in raw or "98%" in raw or "99%" in raw or "100%" in raw:
                res.findings.append(f"Критическое заполнение ФС на {target}")
                res.observations.append(
                    SignalObservation(
                        signal_id="linux-disk-full",
                        layer=InfraLayer.L2_LINUX_KERNEL_OS,
                        component="filesystem",
                        host=target,
                        category="disk_full",
                        severity_weight=0.93,
                        summary="Root or /var/log filesystem utilization >= 97%",
                    )
                )
            elif "oom" in symptom_low or "killed" in raw:
                if "oom" in symptom_low or "killed process" in raw or "out of memory" in raw:
                    res.observations.append(
                        SignalObservation(
                            signal_id="linux-oom-kill",
                            layer=InfraLayer.L2_LINUX_KERNEL_OS,
                            component="kernel-oom",
                            host=target,
                            category="oom_kill",
                            severity_weight=0.94,
                            summary="Linux OOM Killer or severe memory pressure signal",
                        )
                    )
        res.duration_ms = int((time.perf_counter() - t0) * 1000)
        return res

    def _run_observability_specialist(self, incident_id: str, host: str, symptom_low: str = "") -> SpecialistProbeResult:
        t0 = time.perf_counter()
        res = SpecialistProbeResult(agent_name="ObservabilitySpecialist", domain="observability")
        alerts = self.registry.call_tool(
            "get_active_alerts",
            {},
            incident_id=incident_id,
            actor="ObservabilitySpecialist",
        )
        res.secrets_redacted += int(alerts.get("redacted_count", 0))
        res.tool_calls.append({"tool": "get_active_alerts", "ok": alerts.get("ok", False), "data": alerts.get("data")})

        if any(k in symptom_low for k in ("oom", "mem", "ram", "памят", "утеч", "cpu", "container", "контейнер", "под")):
            prom_queries = [
                ("mem_nodes_top10", "topk(10, 100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes))"),
                ("mem_pods_top10", 'topk(10, container_memory_working_set_bytes{container!="",container!="POD"})'),
                ("mem_docker_rss_top10", 'topk(10, container_memory_rss{name!="",pod=""})'),
            ]
            for lbl, pq in prom_queries:
                pm = self.registry.call_tool(
                    "query_metrics",
                    {"query": pq, "target_host": host},
                    incident_id=incident_id,
                    actor="ObservabilitySpecialist",
                )
                res.tool_calls.append({"tool": f"query_metrics:{lbl}", "ok": pm.get("ok", False), "data": pm.get("data")})

        raw_al = json.dumps(alerts.get("data") or {}, ensure_ascii=False).lower()
        if "ceph" in raw_al:
            res.findings.append("Активный алерт CephHealthNotOK в Alertmanager")
            res.observations.append(
                SignalObservation(
                    signal_id="am-ceph-degraded",
                    layer=InfraLayer.L1_HARDWARE_STORAGE,
                    component="rook-ceph",
                    host=host or "ceph-cluster",
                    category="ceph_osd_slow",
                    severity_weight=0.89,
                    summary="Ceph cluster health degraded alert active",
                )
            )
        if "postgres" in raw_al or "wal" in raw_al or "valkey" in raw_al:
            res.observations.append(
                SignalObservation(
                    signal_id="am-db-alert",
                    layer=InfraLayer.L4_DATA_ENGINES,
                    component="datastore",
                    host=host or "db",
                    category="postgres_wal_stall",
                    severity_weight=0.87,
                    summary="Datastore / Cache connectivity or replication alert firing",
                )
            )
        res.duration_ms = int((time.perf_counter() - t0) * 1000)
        return res

    def gather_parallel(
        self,
        incident_id: str,
        host: str,
        domains: List[str],
        symptom_text: str,
    ) -> List[SpecialistProbeResult]:
        """Executes domain specialists concurrently via ThreadPoolExecutor."""
        sym_low = symptom_text.lower()
        results: List[SpecialistProbeResult] = []
        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = [
                pool.submit(self._run_observability_specialist, incident_id, host, sym_low),
                pool.submit(self._run_linux_kernel_specialist, incident_id, host, sym_low),
                pool.submit(self._run_k8s_net_specialist, incident_id, host, domains, sym_low),
            ]
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    results.append(SpecialistProbeResult(agent_name="SpecialistFallback", domain="general", findings=[str(exc)]))
        return results


class DynamicMetaAdvisor:
    """Meta-Orchestrator synthesizer generating real context-aware SRE follow-up actions and UI recommendations."""

    def __init__(self, llm: MultiLLMRouter) -> None:
        self.llm = llm
        self.causal = CausalFaultCorrelator()

    def correlate_and_recommend(
        self,
        title: str,
        host: str,
        domain: str,
        root_cause: str,
        specialist_results: List[SpecialistProbeResult],
        existing_suggestions: List[str],
    ) -> Dict[str, Any]:
        """Runs L1-L6 Bayesian causal ranking and generates concrete dynamic SRE next actions."""
        all_obs: List[SignalObservation] = []
        for sr in specialist_results:
            all_obs.extend(sr.observations)

        causal_summary = self.causal.rank_root_causes(all_obs)

        # Build context-grounded fallback next actions if LLM times out or in replay mode
        fallback_actions: List[Dict[str, Any]] = []
        primary = causal_summary.get("primary_root_cause")
        if primary:
            fallback_actions.append(
                {
                    "title": f"Проверить корневой узел L{primary['layer'][:2]}: {primary['component']} ({primary['host']})",
                    "prompt": f"Глубокий аудит корневой причины `{primary['category']}` на узле {primary['host']}",
                    "tool_hint": "query_metrics" if "observability" in domain else "inspect_kubernetes",
                    "priority": "high",
                }
            )
        if existing_suggestions:
            for s in existing_suggestions[:3]:
                fallback_actions.append(
                    {
                        "title": s,
                        "prompt": f"{s} для хоста {host or 'cluster'} (контекст: {title[:45]})",
                        "tool_hint": "query_logs",
                        "priority": "medium",
                    }
                )
        fallback_actions.append(
            {
                "title": "Проверить матрицу ИБ FSTEC-239 & Zero-Trust",
                "prompt": f"Запустить аудит комплаенса FSTEC-239/CIS на целевом узле {host or 'cluster'}",
                "tool_hint": "evaluate_fstec_posture",
                "priority": "medium",
            }
        )

        # Ask LLM Meta-Orchestrator to generate live situation-specific interactive recommendations
        llm_tokens_used = 0
        if self.llm.settings.llm_provider in ("opencode", "openai_compat"):
            sys_p = (
                "You are SentinelOps RootMetaOrchestrator. Based strictly on the real telemetry findings and causal ranking, "
                "generate 4 actionable next-step investigations or verification prompts for the SRE web console UI.\n"
                'Respond ONLY with JSON: {"next_actions": [{"title": "...(short Russian button text)...", '
                '"prompt": "...(Russian SRE prompt to run next)...", "tool_hint": "<mcp_tool>", "priority": "high|medium"}]}'
            )
            usr_p = (
                f"Incident: {title}\nHost: {host}\nDomain: {domain}\nRoot Cause: {root_cause[:600]}\n"
                f"Causal Graph Top Hypothesis: {json.dumps(primary, ensure_ascii=False)[:900]}\n"
                f"Specialists findings: {json.dumps([s.findings for s in specialist_results], ensure_ascii=False)}"
            )
            resp = self.llm.complete_json(sys_p, usr_p, fallback_payload={"next_actions": fallback_actions}, timeout_sec=20)
            llm_tokens_used = int(resp.tokens_used or 0)
            raw_actions = (resp.raw_json or {}).get("next_actions")
            if isinstance(raw_actions, list) and len(raw_actions) >= 2:
                next_actions = raw_actions[:4]
                source = f"llm-meta-orchestrator ({resp.model})"
            else:
                next_actions = fallback_actions[:4]
                source = "causal-dag-synthesizer"
        else:
            next_actions = fallback_actions[:4]
            source = "causal-dag-synthesizer"

        return {
            "causal_ranking": causal_summary,
            "next_actions": next_actions,
            "synthesis_source": source,
            "specialists_invoked": [s.agent_name for s in specialist_results],
            "llm_tokens_used": llm_tokens_used,
        }
