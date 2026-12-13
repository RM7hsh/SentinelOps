# Deployment & Benchmark Validation Guide — SentinelOps

## 1. Lightweight Remote VM Topology (`sentinel-01`)
SentinelOps is engineered to run completely off-laptop on an isolated Proxmox KVM control VM (`sentinel-01`, `192.168.77.248`, `2 vCPU / 4 GB RAM`, Debian Bookworm) using Docker Compose with strict `512 MiB` memory limit:

```
   ┌──────────────────────────────────────────────────────────────┐
   │ Proxmox KVM Hypervisor -> VM sentinel-01 (192.168.77.248)    │
   │  Docker Compose: sentinelops (python:3.12-slim + opencode)   │
   │   - Port 8088: FastAPI Web Console + SSE + MCP JSON-RPC 2.0  │
   │   - /app/secrets/:ro (sentinel_ro_ed25519, K8s SA token RO)  │
   │   - extra_hosts: api.telegram.org -> direct resilient IP     │
   └───────────────┬──────────────────────┬───────────────────────┘
                   │ Read-Only SSH        │ K8s RBAC (no secrets)
                   ▼                      ▼
          obs-01 (.77.239)       K8s Cluster (.77.232:6443)
   (VictoriaMetrics/Logs/AM)     (telemetry + workload pods)
```

## 2. Deployment Commands via Ansible (Idempotent)
Deploy both target `sentinel-ro` accounts and the `sentinelops` control stack:
```bash
ansible-playbook -i deploy/ansible/inventory.example.ini deploy/ansible/provision_sentinel_ro.yml
ansible-playbook -i deploy/ansible/inventory.example.ini deploy/ansible/site.yml
```
Run a second pass with `--check` to verify `changed=0` idempotency.

## 3. Self-Audit & Security Verification
Verify RBAC isolation, secret hygiene, and read-only OS enforcement:
```bash
sentinelops self-check
curl -fsS http://192.168.77.248:8088/api/health
curl -fsS http://192.168.77.248:8088/api/security/posture
```

## 4. Quantitative Benchmark Methodology
- **Token Compression Benchmark:** Measures raw cluster telemetry footprint vs. domain-scoped MCP investigation context sent to `opencode/deepseek-v4.1-flash-free` (`-97%` to `-98%` token reduction).
- **Alert Storm Deduplication:** Evaluates topology-aware parent/child suppression across multi-layer alerts (`L1`–`L6`) via `CausalFaultCorrelator` and `AlertStormCorrelator`.
- **Execution Time:** Compares deterministic/cached MCP multi-step triage (`< 15s`–`25s` MTTR to RCA) against manual SSH+PromQL+LogQL engineer investigation (`35+ min`).
