# STRIDE Threat Model & FSTEC Security Architecture — SentinelOps

## 1. Security Boundaries & Trust Zones
SentinelOps enforces strict architectural separation between untrusted/reasoning components (LLM inference & Web UI) and production target nodes (`linux_host`, `kubernetes`, `proxmox`):

1. **Zone A — Target Infrastructure (`lab.rm.se`)**: Hosts `sentinel-ro` unprivileged accounts and strict ClusterRole RBAC (`secrets` forbidden).
2. **Zone B — MCP Execution & Redaction Broker (`sentinelops/mcp/`, `sentinelops/security/`)**: Deterministic whitelist validator (`ReadOnlyCommandPolicy`) + two-pass regex/entropy PII scrubber (`SecretRedactor`).
3. **Zone C — External / Local LLM Reasoning (`sentinelops/llm/`)**: Receives **only** redacted, schema-compressed summaries (never raw `.env`, SSH keys, or Kubernetes Secret objects).
4. **Zone D — Human-in-the-Loop Gate (`TelegramHITLBot` + Web UI Approval)**: Cryptographically bound action IDs (`approval_id`) required for any state mutation.

## 2. STRIDE Control Matrix
| Threat Category | Attack Scenario | SentinelOps Mitigation Control | Code Module |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Forged Alertmanager webhook injecting malicious shell payloads in alert labels | Pydantic strict schema normalization + deterministic Read-Only allowlist (no shell interpolation) | `security/policy.py` |
| **Tampering** | Prompt injection hidden in container logs attempting `systemctl stop` or `rm -rf` | Planner/Investigator restricted exclusively to `ActionRisk.READ_ONLY` MCP tools; shell metacharacters (`;`, `&&`, `$(`, `` ` ``) rejected at AST/token boundary | `security/policy.py`, `mcp/protocol.py` |
| **Repudiation** | Unattributed incident resolution or undocumented emergency restart | Append-only SQLite WAL audit ledger logging actor, sanitized args, redaction counts, and HITL approver | `db.py`, `reporting/postmortem.py` |
| **Information Disclosure** | Leakage of JWTs, DB DSNs, or SSH keys inside pod env logs sent to external LLM | Dual-pass `SecretRedactor` scrubbing bearer tokens, PEM blocks, DSN passwords, PEM/API keys prior to LLM context construction | `security/redactor.py` |
| **Denial of Service** | Alert storm (`500` firing alerts) exhausting LLM rate limits and context window | `AlertStormCorrelator` + topology compression (-95% noise) + per-domain MCP tool budget (`context_budget.py`) | `analytics/correlator.py`, `llm/context_budget.py` |
| **Elevation of Privilege** | Compromise of `sentinel-ro` SSH account on Astra Linux / Ubuntu node | Non-root UID, password locked, `sudoers` pinned to exact read-only binaries (`journalctl`, `systemctl status`, `df`) validated by `visudo -cf` + optional Parsec MAC level | `deploy/ansible/roles/sentinel_ro/` |
