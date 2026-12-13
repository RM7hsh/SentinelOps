# SentinelOps — Autonomous Multi-Agent SRE & Zero-Trust AIOps Platform

**SentinelOps** is a lightweight, zero-trust, multi-agent SRE & DevOps diagnostics platform designed for hybrid enterprise infrastructures (**Kubernetes**, **Linux / Astra Linux SE / RED OS / Alt Linux**, **VictoriaMetrics / VictoriaLogs / Prometheus / Zabbix**, **Proxmox / Ceph / Bareos**, and **Russian/isolated enterprise networks**).

---

## Key Capabilities & Innovations

1. **Four-Agent Architecture (`Planner` → `Investigator` → `Verifier` → `HITL Remediator`)**:
   - **Token Compression (`-95%` to `-98%`)**: Instead of dumping massive raw cluster YAML/metrics into LLM context, `ContextBudgetManager` routes investigations through **domain-scoped MCP JSON-RPC 2.0 tools**.
   - **Anti-Hallucination Grounding**: `VerifierAgent` cross-checks every root-cause claim against real observed tool calls and evidence hashes before reporting confidence.
2. **Zero-Trust Security by Design (FSTEC-239 & CIS Aligned)**:
   - Runs as dedicated unprivileged **`sentinel-ro`** OS accounts (`sudoers` strictly whitelisted to read-only diagnostic binaries, no root SSH, no interactive shells).
   - Kubernetes **`sentinel-ro` ClusterRole** explicitly omits `secrets`, `pods/exec`, and write verbs.
   - Dual-pass **`SecretRedactor`** strips Bearer JWTs, PEM private keys, Telegram tokens, cloud keys (`AWS_SECRET_ACCESS_KEY`), and DB DSNs before any prompt leaves the host.
3. **Human-in-the-Loop (HITL) Safety + Resilient Telegram Bot**:
   - Remediation proposals never auto-execute. Operators approve or reject cryptographically bound action IDs via Web Console or interactive **Telegram Inline Buttons** (supports direct IP SNI bypass `SENTINEL_TELEGRAM_CONNECT_IP` for restricted ISP networks).
4. **Deep Full-Stack Diagnostic Modules**:
   - **Systemd & Cgroup v2 PSI**: `systemd_deep_units.py` (stall averages, OOM kills, restart loops, `systemd-analyze security` posture).
   - **Kubernetes Gateway API / Ingress / Cilium BGP / CoreDNS / etcd**: `k8s_gateway_and_istio.py`, `etcd_controlplane_analyzer.py`.
   - **Observability Pipeline Triage**: `vector_pipeline_analyzer.py` (Vector VRL drops, TSDB cardinality explosions, `vmagent` remote-write backpressure, log storm clustering).
   - **Storage, Backups & Databases**: `proxmox_ceph_deep.py`, `bareos_catalog_parser.py`, `database_deadlock_analyzer.py`, `kafka_opensearch_deep.py`.
   - **Mathematical SRE Analytics**: Multi-window Google SRE SLO burn rates (`14.4x`/`6x`/`3x`/`1x`), binomial N+K composite SLA (`sla_tracker.py`), OLS/Holt capacity exhaustion forecasting (`capacity_forecast_engine.py`), and Bayesian L1–L6 causal fault correlation (`incident_correlation_matrix.py`).
5. **Lightweight Containerized Runtime (`~512 MiB` RAM)**:
   - Built on `python:3.12-slim` + SQLite WAL + FastAPI SSE streaming with native `opencode/deepseek-v4.1-flash-free` CLI support or deterministic offline execution.

---

## Repository Layout

- `sentinelops/agents/` — Planner, Investigator, Verifier, Orchestrator
- `sentinelops/analytics/` — EWMA/Z-score anomalies, SLO burn rates, causal L1–L6 correlation, OLS/Holt capacity forecasting
- `sentinelops/api/` — FastAPI app, SSE investigation stream, `/api/v2/*` diagnostic endpoints, dark-mode Web Console UI
- `sentinelops/connectors/` — VictoriaMetrics, VictoriaLogs, Zabbix, Proxmox, Kubernetes Gateway/BGP, Linux sysfs parsers
- `sentinelops/diagnostics/` — Deep analyzers (Systemd PSI, Bareos DR, Vector pipeline, Kafka/OpenSearch, Ceph/ZFS, etcd, Nginx/Envoy L7, DB locks)
- `sentinelops/integrations/` — Resilient Telegram HITL Bot, Nextcloud Talk, Alertmanager/Grafana/Zabbix webhook normalizers, On-Call Router
- `sentinelops/mcp/` — JSON-RPC 2.0 protocol & 20+ domain-scoped read-only diagnostic tools
- `sentinelops/security/` — Zero-Trust command policy, PII redactor, FSTEC-239 compliance matrix, sudoers linter, secret hygiene scanner
- `deploy/` — OpenTofu VM provisioning, idempotent Ansible roles (`sentinel_ro`, `sentinelops_server`), Helm Chart, Kustomize overlays, Grafana dashboards & vmalert rules
- `docs/` — ADRs, STRIDE Threat Model, Presentation (`SentinelOps_Presentation.html`), 15 operational Runbooks (`RB-01`..`RB-15`)

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
curl -fsS http://127.0.0.1:8088/api/health
```

Run full automated verification locally:

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
```
