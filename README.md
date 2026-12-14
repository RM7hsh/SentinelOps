# SentinelOps v3.0 — Hierarchical Multi-Agent AI SRE & Zero-Trust AIOps Platform

**SentinelOps** is a sovereign, zero-trust, **8+1 hierarchical multi-agent SRE & AIOps platform** designed for hybrid enterprise infrastructures (**Kubernetes**, **Linux / Astra Linux SE / RED OS / Alt Linux**, **VictoriaMetrics / VictoriaLogs / Prometheus / Zabbix**, **NetBox IPAM**, **Proxmox / Ceph / Bareos**, and **isolated enterprise networks**).

---

## Key Capabilities & Innovations (v3.0)

1. **8+1 Hierarchical Meta-Orchestrator (`RootMetaOrchestrator` + 8 Specialized Agents)**:
   - Interactive agent toggle pills in the Web Console let operators selectively enable/disable domain specialists (`TriagePlanner`, `ObservabilitySpecialist`, `LinuxKernelSpecialist`, `K8sNetSpecialist`, `InvestigatorAgent` ReAct with DeepSeek, `CausalCorrelatorAgent`, `GuardrailAgent`, `VerifierAgent`).
   - **Token Compression (`-96%` to `-98%`)**: `ContextBudgetManager` routes investigations through **domain-scoped MCP JSON-RPC 2.0 tools**, reducing initial prompt consumption from a computed monolithic baseline (`58,686` tokens across schemas + uncompacted logs) to 1,100–2,400 tokens.
   - **Strict Read-Only SRE Mode & Anti-Hallucination Grounding**: Standard investigations stay strictly Read-Only (`0` unsolicited mutations / HITL prompts unless remediation is requested or a Chaos scenario is active), cite PID/RSS/CRD/log evidence, and verify Chaos recovery via `VerifierAgent`.
2. **ChatGPT / Claude / Grafana-Style App Shell (`💬 AI Чат` + Multi-View Sidebar)**:
   - Persistent multi-turn SRE conversation threads stored in SQLite WAL with collapsible MCP tool-call drawers, inline Human-in-the-Loop (HITL) approval buttons, and automatic org infrastructure context injection.
3. **Multi-Organization Infrastructure & VLAN Knowledge Graph (`🗺️ Инфраструктура и VLAN`)**:
   - Multi-tenant SQLite CMDB covering **Organizations, Clusters, Servers, Subnets/VLANs, and Services** plus **1-click live auto-discovery** from VictoriaMetrics `up` targets and Kubernetes nodes.
   - Feeds a compact (`<350` token) topology & VLAN summary directly to AI agents before every investigation so the platform works seamlessly for **any organization**.
4. **UI Integrations & Masked Keys Hub (`🔌 Интеграции и Ключи`)**:
   - Configure, hot-reload, and 1-click probe **VictoriaMetrics, VictoriaLogs, Alertmanager, Zabbix 6.4/7.0, NetBox, Kubernetes RBAC, SSH `sentinel-ro`, Telegram HITL, and LLM Engine** (`DeepSeek` / `Ollama` / `vLLM`) directly from the Web UI with server-side secret masking.
5. **Zero-Trust Security by Design (FSTEC-239 & CIS Aligned)**:
   - Unprivileged **`sentinel-ro`** OS accounts (`sudoers` whitelisted to read-only diagnostic commands, no root SSH).
   - Kubernetes **`sentinel-ro` ClusterRole + scoped `rook-ceph` Role** reads CRDs (`cephclusters`, `httproutes`, `validatingpolicies`) and allows whitelisted read-only `ceph` diagnostics (`status`, `health detail`, `osd tree`, `df`, `crash ls`) in `rook-ceph-tools` only, while blocking general `pods/exec` and all `secrets` (`403 Forbidden`).
   - Dual-pass **`SecretRedactor`** + AST Command Policy Gate + Human-in-the-Loop approval via Web Console or **Telegram Bot** (`SENTINEL_TELEGRAM_CONNECT_IP` SNI bypass).

---

## Repository Layout

- `sentinelops/agents/` — `RootMetaOrchestrator`, `TriagePlanner`, Parallel Domain Swarm, `InvestigatorAgent`, `CausalCorrelatorAgent`, `GuardrailAgent`, `VerifierAgent`
- `sentinelops/core/` — `InfraAndChatStore` (Multi-Org CMDB/VLAN & Chat persistence), `ContextBudgetManager`, `SummaryIndex`, `SelfHealingSupervisor`
- `sentinelops/analytics/` — EWMA/Z-score anomalies, SLO burn rates, causal L1–L6 correlation, OLS/Holt capacity forecasting
- `sentinelops/api/` — FastAPI app, `/api/v3/*` workspace router, SSE stream, Grafana/ChatGPT-style Web Console UI
- `sentinelops/connectors/` — VictoriaMetrics, VictoriaLogs, Zabbix, Proxmox, Kubernetes Gateway/BGP, Linux sysfs parsers
- `sentinelops/diagnostics/` — Deep analyzers (Systemd PSI, Bareos DR, Vector pipeline, Kafka/OpenSearch, Ceph/ZFS, etcd, Nginx/Envoy L7, DB locks)
- `sentinelops/integrations/` — Resilient Telegram HITL Bot, Nextcloud Talk, Alertmanager/Grafana/Zabbix webhook normalizers, On-Call Router
- `sentinelops/mcp/` — JSON-RPC 2.0 protocol & 24 domain-scoped read-only diagnostic tools
- `sentinelops/security/` — Zero-Trust command policy, PII redactor, FSTEC-239 compliance matrix, sudoers linter, secret hygiene scanner
- `deploy/` — OpenTofu VM provisioning, idempotent Ansible roles (`sentinel_ro`, `sentinelops_server`), Helm Chart, Kustomize overlays, Grafana dashboards & vmalert rules
- `docs/` — ADRs, STRIDE Threat Model, Presentation (`SentinelOps_Presentation.html`), Voiceover script, 15 operational Runbooks (`RB-01`..`RB-15`)

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
curl -fsS http://127.0.0.1:8088/api/health
curl -fsS http://127.0.0.1:8088/api/v3/orgs
```

Run full automated verification locally (`248` tests):

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
```
