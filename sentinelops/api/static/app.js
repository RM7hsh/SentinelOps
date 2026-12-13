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

function updatePipeline(steps) {
  const seen = new Set((steps || []).map(s => s.agent_name));
  for (const name of ['TriagePlanner', 'InvestigatorAgent', 'GuardrailAgent', 'VerifierAgent']) {
    const node = document.getElementById(`node-${name}`);
    if (node) node.className = 'agent-node' + (seen.has(name) ? ' done' : '');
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
  sugChips.replaceChildren();
  if ((inc.suggestions || []).length) {
    sugSec.style.display = 'block';
    for (const s of inc.suggestions) {
      const chip = el('button', 'chip', s);
      chip.type = 'button';
      chip.onclick = () => {
        document.getElementById('incTitle').value = s;
        document.getElementById('incHost').value = inc.target_host || '';
      };
      sugChips.appendChild(chip);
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
    if (node) node.className = 'agent-node done';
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

async function loadTopology() {
  const data = await fetchJSON('/api/topology');
  document.getElementById('topologyMermaid').textContent = data.mermaid || '';
}

async function runBench() {
  document.getElementById('benchOut').textContent = 'Выполняется бенчмарк по всем Chaos-сценариям...';
  const data = await fetchJSON('/api/benchmarks', { method: 'POST' });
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
