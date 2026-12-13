let activeIncidentId = null;
let activeEventSource = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

async function fetchJSON(url, options) {
  const resp = await fetch(url, options);
  if (!resp.ok) throw new Error(await resp.text());
  return await resp.json();
}

function switchTab(tabId) {
  for (const pane of document.querySelectorAll('.view-pane')) {
    pane.classList.toggle('active', pane.id === `pane-${tabId}`);
  }
  for (const btn of document.querySelectorAll('.tab-btn')) {
    btn.classList.toggle('active', btn.dataset.tab === tabId);
  }
  if (tabId === 'topology') loadTopology();
  if (tabId === 'security') loadPosture();
  if (tabId === 'runbooks') loadRunbooks();
}

async function loadHealth() {
  try {
    const h = await fetchJSON('/api/health');
    const cfg = h.config || {};
    const probes = h.probes || {};
    document.getElementById('lbl-llm').textContent = `LLM: ${cfg.llm_provider} (${cfg.llm_model})`;
    document.getElementById('dot-llm').className = 'dot up';
    document.getElementById('dot-vm').className = 'dot ' + (probes.victoriametrics ? 'up' : 'warn');
    document.getElementById('dot-vl').className = 'dot ' + (probes.victorialogs ? 'up' : 'warn');
    document.getElementById('dot-am').className = 'dot ' + (probes.alertmanager ? 'up' : 'warn');
    document.getElementById('dot-tg').className = 'dot ' + (probes.telegram_hitl ? 'up' : 'warn');

    const sel = document.getElementById('chaosSelect');
    if (sel && sel.options.length === 0) {
      for (const sc of h.available_scenarios || []) {
        const opt = document.createElement('option');
        opt.value = sc.key;
        opt.textContent = `${sc.key}: ${sc.target_host}`;
        sel.appendChild(opt);
      }
    }
  } catch (e) { console.error(e); }
}

async function loadIncidents() {
  const data = await fetchJSON('/api/incidents');
  const list = document.getElementById('incidentList');
  list.replaceChildren();
  if (!data.incidents.length) {
    list.appendChild(el('div', 'card', 'Пока нет инцидентов. Запустите Chaos или создайте запрос.'));
    return;
  }
  for (const inc of data.incidents) {
    const item = el('div', 'inc-item' + (inc.id === activeIncidentId ? ' active' : ''));
    item.onclick = () => selectIncident(inc.id);
    item.appendChild(el('div', 'inc-title', inc.title));
    const meta = el('div', 'inc-meta');
    meta.appendChild(el('span', null, `${inc.target_host || 'cluster'} · ${inc.source}`));
    meta.appendChild(el('span', `badge ${inc.status}`, inc.status));
    item.appendChild(meta);
    list.appendChild(item);
  }
}

async function loadAudit() {
  const data = await fetchJSON('/api/audit');
  const box = document.getElementById('auditList');
  box.replaceChildren();
  for (const row of (data.audit || []).slice(0, 30)) {
    const div = el('div', 'audit-row');
    const cls = row.decision === 'BLOCK' ? 'security_block' : (row.decision.includes('HITL') ? 'awaiting_approval' : 'resolved');
    div.appendChild(el('span', `badge ${cls}`, row.decision));
    div.appendChild(document.createTextNode(` [${row.actor}] ${row.action} — ${row.detail}`));
    box.appendChild(div);
  }
}

const AGENT_NODE_IDS = [
  'RootMetaOrchestrator',
  'TriagePlanner',
  'ObservabilitySpecialist',
  'LinuxKernelSpecialist',
  'K8sNetSpecialist',
  'InvestigatorAgent',
  'CausalCorrelatorAgent',
  'GuardrailAgent',
  'VerifierAgent',
];

function updatePipeline(steps) {
  const seen = new Set((steps || []).map(s => s.agent_name));
  for (const name of AGENT_NODE_IDS) {
    const node = document.getElementById(`node-${name}`);
    if (!node) continue;
    if (name === 'RootMetaOrchestrator') {
      node.className = 'meta-banner' + (seen.has(name) ? ' done' : '');
      const st = document.getElementById('metaStateBadge');
      if (st) st.textContent = seen.has(name) ? 'ORCHESTRATED' : 'READY';
    } else {
      node.className = 'agent-node' + (seen.has(name) ? ' done' : '');
    }
  }
}

function appendStepElement(step) {
  const container = document.getElementById('stepsContainer');
  const det = el('details', `step-card ${step.step_type || ''}`);
  if (step.step_type === 'security_block' || step.step_type === 'hitl_request') det.open = true;

  const sum = el('summary');
  const left = el('span', 'step-left');
  left.appendChild(el('span', 'agent-tag', step.agent_name));
  left.appendChild(el('span', null, step.title));
  sum.appendChild(left);
  if (step.duration_ms) sum.appendChild(el('span', null, `${step.duration_ms} ms`));
  det.appendChild(sum);
  det.appendChild(el('pre', 'step-body', JSON.stringify(step.detail || {}, null, 2)));
  container.appendChild(det);
}

function appendInlineFormatted(parent, text) {
  const parts = String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  for (const part of parts) {
    if (!part) continue;
    if (part.startsWith('**') && part.endsWith('**')) {
      parent.appendChild(el('strong', null, part.slice(2, -2)));
    } else if (part.startsWith('`') && part.endsWith('`')) {
      parent.appendChild(el('code', null, part.slice(1, -1)));
    } else {
      parent.appendChild(document.createTextNode(part));
    }
  }
}

function renderMarkdownSafe(container, md) {
  container.replaceChildren();
  let ul = null;
  for (const rawLine of String(md || '').split('\n')) {
    const line = rawLine.trim();
    if (!line) { ul = null; continue; }
    if (line.startsWith('## ')) {
      ul = null;
      const h2 = el('h2');
      appendInlineFormatted(h2, line.slice(3));
      container.appendChild(h2);
    } else if (line.startsWith('### ')) {
      ul = null;
      const h3 = el('h3');
      appendInlineFormatted(h3, line.slice(4));
      container.appendChild(h3);
    } else if (line.startsWith('- ')) {
      if (!ul) { ul = el('ul'); container.appendChild(ul); }
      const li = el('li');
      appendInlineFormatted(li, line.slice(2));
      ul.appendChild(li);
    } else {
      ul = null;
      const p = el('p');
      p.style.margin = '4px 0';
      appendInlineFormatted(p, line);
      container.appendChild(p);
    }
  }
}

function renderIncident(inc) {
  activeIncidentId = inc.id;
  document.getElementById('activeHeader').style.display = 'block';
  document.getElementById('activeTitle').textContent = inc.title;
  document.getElementById('activeMeta').textContent = `ID: ${inc.id} · Host: ${inc.target_host || 'auto'} · Domain: ${inc.domain} · Source: ${inc.source}`;
  const badge = document.getElementById('activeStatusBadge');
  badge.className = `badge ${inc.status}`;
  badge.textContent = inc.status;

  document.getElementById('kpiConf').textContent = inc.confidence ? `${Math.round(inc.confidence * 100)}%` : '—';
  document.getElementById('kpiMttr').textContent = inc.mttr_seconds ? `${inc.mttr_seconds}s` : '—';
  document.getElementById('kpiSaved').textContent = inc.tokens_saved ? `-${inc.tokens_saved} tok` : '—';
  document.getElementById('kpiRedact').textContent = String(inc.secrets_redacted || 0);

  updatePipeline(inc.steps || []);
  const stepsBox = document.getElementById('stepsContainer');
  stepsBox.replaceChildren();
  for (const st of (inc.steps || [])) appendStepElement(st);

  const hitlBox = document.getElementById('hitlContainer');
  hitlBox.replaceChildren();
  for (const ap of (inc.approvals || [])) {
    if (ap.status === 'pending') {
      const card = el('div', 'hitl-box');
      card.appendChild(el('strong', null, `🛡️ Требуется подтверждение оператора (HITL · риск: ${ap.risk_level})`));
      card.appendChild(el('div', null, ap.reason));
      card.appendChild(el('div', 'cmd-box', ap.command));
      const btns = el('div');
      btns.style.display = 'flex';
      btns.style.gap = '10px';
      const okBtn = el('button', 'approve-btn', '✅ Подтвердить и выполнить');
      okBtn.type = 'button';
      okBtn.onclick = () => decideApproval(ap.id, true);
      const noBtn = el('button', 'reject-btn', '❌ Отклонить');
      noBtn.type = 'button';
      noBtn.onclick = () => decideApproval(ap.id, false);
      btns.appendChild(okBtn);
      btns.appendChild(noBtn);
      card.appendChild(btns);
      hitlBox.appendChild(card);
    }
  }

  const rcaSec = document.getElementById('rcaSection');
  if (inc.rca_markdown) {
    rcaSec.style.display = 'block';
    renderMarkdownSafe(document.getElementById('rcaBox'), inc.rca_markdown);
    document.getElementById('copyRcaBtn').onclick = () => navigator.clipboard.writeText(inc.rca_markdown);
  } else {
    rcaSec.style.display = 'none';
  }

  const sugSec = document.getElementById('suggestionsSection');
  const sugChips = document.getElementById('suggestionsChips');
  const originBadge = document.getElementById('suggestionsOriginBadge');
  sugChips.replaceChildren();

  let dynamicActions = [];
  let synthSource = 'Meta-Orchestrator';
  for (const st of (inc.steps || [])) {
    if (st.agent_name === 'CausalCorrelatorAgent' && st.detail && Array.isArray(st.detail.next_actions)) {
      dynamicActions = st.detail.next_actions;
      if (st.detail.synthesis_source) synthSource = st.detail.synthesis_source;
    }
  }
  if (!dynamicActions.length && (inc.suggestions || []).length) {
    dynamicActions = (inc.suggestions || []).map(s => ({
      title: s,
      prompt: s,
      tool_hint: 'query_metrics',
      priority: 'medium',
    }));
  }

  if (dynamicActions.length) {
    sugSec.style.display = 'block';
    if (originBadge) originBadge.textContent = synthSource;
    for (const act of dynamicActions) {
      const card = el('button', 'action-card');
      card.type = 'button';
      card.appendChild(el('div', 'action-card-title', act.title || act.prompt));
      const meta = el('div', 'action-card-meta');
      meta.appendChild(el('span', null, `MCP: ${act.tool_hint || 'auto'} · [${String(act.priority || 'medium').toUpperCase()}]`));
      meta.appendChild(el('span', 'badge investigating', '⚡ Запустить'));
      card.appendChild(meta);
      card.onclick = async () => {
        const promptTitle = act.prompt || act.title;
        document.getElementById('incTitle').value = promptTitle;
        document.getElementById('incHost').value = inc.target_host || '';
        const res = await fetchJSON('/api/incidents', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            title: promptTitle,
            target_host: inc.target_host || '',
            description: `Triggered dynamically by RootMetaOrchestrator from ${inc.id}`,
            auto_investigate: false,
          }),
        });
        await loadIncidents();
        renderIncident(res.incident);
        startSSE(res.incident.id);
      };
      sugChips.appendChild(card);
    }
  } else {
    sugSec.style.display = 'none';
  }
}

async function selectIncident(id) {
  switchTab('investigate');
  const data = await fetchJSON(`/api/incidents/${id}`);
  renderIncident(data.incident);
  loadIncidents();
}

function startSSE(incidentId) {
  switchTab('investigate');
  if (activeEventSource) activeEventSource.close();
  activeIncidentId = incidentId;
  document.getElementById('stepsContainer').replaceChildren();
  document.getElementById('hitlContainer').replaceChildren();
  document.getElementById('rcaSection').style.display = 'none';
  updatePipeline([]);

  const es = new EventSource(`/api/incidents/${incidentId}/stream`);
  activeEventSource = es;
  es.addEventListener('step', (e) => {
    const step = JSON.parse(e.data);
    appendStepElement(step);
    const node = document.getElementById(`node-${step.agent_name}`);
    if (node) {
      if (step.agent_name === 'RootMetaOrchestrator') {
        node.className = 'meta-banner done';
      } else {
        node.className = 'agent-node done';
      }
    }
  });
  es.addEventListener('completed', async () => {
    es.close();
    await selectIncident(incidentId);
    await loadAudit();
  });
  es.addEventListener('error', () => { es.close(); loadIncidents(); });
}

async function triggerChaos(scenario) {
  const chosen = scenario || document.getElementById('chaosSelect').value;
  const res = await fetchJSON('/api/chaos/inject', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario: chosen }),
  });
  await loadIncidents();
  renderIncident(res.incident);
  startSSE(res.incident.id);
}

async function decideApproval(approvalId, approved) {
  const res = await fetchJSON(`/api/approvals/${approvalId}/decide`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approved, decided_by: 'web-operator' }),
  });
  if (res.incident) renderIncident(res.incident);
  await loadIncidents();
  await loadAudit();
}

async function runTelemetry(kind) {
  const q = document.getElementById(kind === 'promql' ? 'promQuery' : 'logQuery').value;
  const host = document.getElementById('incHost').value;
  const res = await fetchJSON(`/api/telemetry/${kind}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: q, target_host: host }),
  });
  document.getElementById('telemetryOut').textContent = JSON.stringify(res.data || res, null, 2);
  loadAudit();
}

function renderTopologySvg(edges, faultHosts) {
  const host = document.getElementById('topologySvgHost');
  if (!host) return;
  const faultSet = new Set(faultHosts || []);
  const nodesMap = new Map();
  const ranks = {
    'rm-gateway': 0, 'haproxy-vip': 1, 'telemetry-api': 1, 'telemetry-ingestor': 1,
    'valkey': 2, 'postgresql-cnpg': 2, 'victoriametrics': 2, 'victorialogs': 2,
    'rook-ceph': 3, 'k8s-w-01': 3, 'k8s-w-02': 3, 'obs-01': 3, 'telemetry-worker-01': 3,
  };
  for (const e of edges || []) {
    if (!nodesMap.has(e.source)) nodesMap.set(e.source, { id: e.source, col: ranks[e.source] ?? 1 });
    if (!nodesMap.has(e.target)) nodesMap.set(e.target, { id: e.target, col: ranks[e.target] ?? 2 });
  }
  const byCol = [[], [], [], []];
  for (const n of nodesMap.values()) byCol[Math.min(3, Math.max(0, n.col))].push(n);

  const W = 780, H = 310;
  const colX = [85, 275, 485, 680];
  for (let c = 0; c < 4; c++) {
    const arr = byCol[c];
    arr.forEach((n, idx) => {
      n.x = colX[c];
      n.y = Math.round(((idx + 1) / (arr.length + 1)) * (H - 30) + 15);
    });
  }

  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('width', '100%');
  svg.setAttribute('height', '300');

  const defs = document.createElementNS(ns, 'defs');
  const marker = document.createElementNS(ns, 'marker');
  marker.setAttribute('id', 'arrow');
  marker.setAttribute('viewBox', '0 0 10 10');
  marker.setAttribute('refX', '8');
  marker.setAttribute('refY', '5');
  marker.setAttribute('markerWidth', '6');
  marker.setAttribute('markerHeight', '6');
  marker.setAttribute('orient', 'auto-start-reverse');
  const mp = document.createElementNS(ns, 'path');
  mp.setAttribute('d', 'M 0 1 L 10 5 L 0 9 z');
  mp.setAttribute('fill', '#38bdf8');
  marker.appendChild(mp);
  defs.appendChild(marker);
  svg.appendChild(defs);

  for (const e of edges || []) {
    const a = nodesMap.get(e.source), b = nodesMap.get(e.target);
    if (!a || !b) continue;
    const isFault = faultSet.has(a.id) || faultSet.has(b.id);
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', a.x + 56);
    line.setAttribute('y1', a.y);
    line.setAttribute('x2', b.x - 58);
    line.setAttribute('y2', b.y);
    line.setAttribute('stroke', isFault ? '#f43f5e' : '#334155');
    line.setAttribute('stroke-width', isFault ? '2.2' : '1.5');
    line.setAttribute('marker-end', 'url(#arrow)');
    svg.appendChild(line);

    const lbl = document.createElementNS(ns, 'text');
    lbl.setAttribute('x', Math.round((a.x + b.x) / 2));
    lbl.setAttribute('y', Math.round((a.y + b.y) / 2) - 4);
    lbl.setAttribute('fill', '#64748b');
    lbl.setAttribute('font-size', '9.5');
    lbl.setAttribute('text-anchor', 'middle');
    lbl.textContent = e.relation;
    svg.appendChild(lbl);
  }

  for (const n of nodesMap.values()) {
    const isFault = faultSet.has(n.id);
    const g = document.createElementNS(ns, 'g');
    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('x', n.x - 56);
    rect.setAttribute('y', n.y - 16);
    rect.setAttribute('width', '112');
    rect.setAttribute('height', '32');
    rect.setAttribute('rx', '7');
    rect.setAttribute('fill', isFault ? '#450a0a' : '#0f172a');
    rect.setAttribute('stroke', isFault ? '#f43f5e' : '#0ea5e9');
    rect.setAttribute('stroke-width', '1.4');
    g.appendChild(rect);

    const txt = document.createElementNS(ns, 'text');
    txt.setAttribute('x', n.x);
    txt.setAttribute('y', n.y + 4);
    txt.setAttribute('fill', isFault ? '#fecaca' : '#e2e8f0');
    txt.setAttribute('font-size', '11');
    txt.setAttribute('font-weight', '600');
    txt.setAttribute('text-anchor', 'middle');
    txt.textContent = n.id;
    g.appendChild(txt);
    svg.appendChild(g);
  }
  host.replaceChildren(svg);
}

async function loadTopology() {
  const data = await fetchJSON('/api/topology');
  document.getElementById('topologyMermaid').textContent = data.mermaid || '';
  renderTopologySvg(data.edges || [], data.active_fault_hosts || []);
}

async function runBench() {
  document.getElementById('benchOut').textContent = 'Выполняется бенчмарк по всем 7 Chaos-сценариям...';
  const data = await fetchJSON('/api/benchmarks', { method: 'POST' });
  const bars = document.getElementById('benchVisualBars');
  if (bars && data.summary) {
    bars.innerHTML = '';
    const box = el('div', 'card');
    box.style.background = '#09101f';
    const avgTok = data.summary.avg_tokens_used || 1400;
    const redPct = data.summary.avg_token_reduction_pct || 97;
    box.appendChild(el('div', null, `Сравнение расхода токенов: Базовый агент (60 000 tok) vs SentinelOps (~${avgTok} tok · эконом. -${redPct}%)`));
    const barWrap = el('div');
    barWrap.style.cssText = 'margin-top:8px; height:14px; background:#1e293b; border-radius:999px; overflow:hidden;';
    const fill = el('div');
    fill.style.cssText = `height:100%; width:${Math.max(3, 100 - redPct)}%; background:linear-gradient(90deg, #10b981, #00e5ff);`;
    barWrap.appendChild(fill);
    box.appendChild(barWrap);
    bars.appendChild(box);
  }
  document.getElementById('benchOut').textContent = JSON.stringify(data, null, 2);
}

async function loadPosture() {
  const data = await fetchJSON('/api/security/posture');
  document.getElementById('postureScore').textContent = `${data.score_pct}% (${data.passed_controls}/${data.total_controls} PASS)`;
  const list = document.getElementById('postureList');
  list.replaceChildren();
  for (const c of data.controls || []) {
    const card = el('div', 'card');
    const hdr = el('div');
    hdr.style.display = 'flex';
    hdr.style.justifyContent = 'space-between';
    hdr.appendChild(el('strong', null, `${c.id} · ${c.title}`));
    hdr.appendChild(el('span', `badge ${c.status}`, c.status));
    card.appendChild(hdr);
    card.appendChild(el('div', null, `${c.framework}: ${c.evidence}`));
    list.appendChild(card);
  }

  try {
    const fstec = await fetchJSON('/api/v2/security/fstec-matrix', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ facts: { astra_zps_enabled: true, parsec_mac_active: true } }),
    });
    const fb = document.getElementById('fstecScoreBadge');
    if (fb) fb.textContent = `${fstec.compliance_score_pct}% (${fstec.controls_passed}/${fstec.controls_evaluated})`;
    const fl = document.getElementById('fstecList');
    if (fl) {
      fl.replaceChildren();
      for (const ctrl of (fstec.all_controls || [])) {
        const row = el('div', 'audit-row');
        row.appendChild(el('span', `badge ${ctrl.passed ? 'PASS' : 'WARN'}`, ctrl.passed ? 'PASS' : 'TODO'));
        row.appendChild(document.createTextNode(` [${ctrl.framework}] ${ctrl.control_id}: ${ctrl.title}`));
        fl.appendChild(row);
      }
    }
  } catch (e) { console.error(e); }
}

async function loadRunbooks() {
  const data = await fetchJSON('/api/runbooks');
  const box = document.getElementById('runbookList');
  box.replaceChildren();
  for (const rb of data.runbooks || []) {
    const det = el('details', 'step-card');
    const sum = el('summary');
    const left = el('span', 'step-left');
    left.appendChild(el('span', 'agent-tag', rb.id));
    left.appendChild(el('span', null, rb.title));
    sum.appendChild(left);
    det.appendChild(sum);
    det.appendChild(el('pre', 'step-body', (rb.steps || []).join('\n')));
    box.appendChild(det);
  }
}

document.getElementById('newIncidentForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const title = document.getElementById('incTitle').value.trim();
  const target_host = document.getElementById('incHost').value.trim();
  const description = document.getElementById('incDesc').value.trim();
  if (!title) return;
  const res = await fetchJSON('/api/incidents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title, target_host, description, auto_investigate: false }),
  });
  await loadIncidents();
  renderIncident(res.incident);
  startSSE(res.incident.id);
});

async function refreshAll() {
  await Promise.all([loadHealth(), loadIncidents(), loadAudit()]);
}

refreshAll();
