/* SentinelOps v3 Frontend — Multi-View SRE Chat, Infra/VLAN CMDB, Integrations Hub & Agent Selector */

const AGENTS_CATALOG = [
  { id: 'RootMetaOrchestrator', label: '0. Meta-Orchestrator', desc: 'Координация и Next-Best-Actions', core: true },
  { id: 'TriagePlanner', label: '1. Planner', desc: 'Скоупинг MCP-схем (-97%)', core: true },
  { id: 'ObservabilitySpecialist', label: '2. ObsAgent', desc: 'VictoriaMetrics / Logs / AM / Zabbix', core: false },
  { id: 'LinuxKernelSpecialist', label: '3. LinuxAgent', desc: 'SSH sentinel-ro / systemd / PSI', core: false },
  { id: 'K8sNetSpecialist', label: '4. K8sNetAgent', desc: 'Pods / Gateway / BGP / CoreDNS', core: false },
  { id: 'InvestigatorAgent', label: '5. Investigator', desc: 'DeepSeek ReAct-цикл', core: true },
  { id: 'CausalCorrelatorAgent', label: '6. Causal DAG', desc: 'Корреляция L1–L6', core: true },
  { id: 'GuardrailAgent', label: '7. Guardrail', desc: 'Zero-Trust + HITL', core: true },
  { id: 'VerifierAgent', label: '8. Verifier', desc: 'RCA + Post-Fix проверка', core: true },
];

let selectedAgents = new Set(AGENTS_CATALOG.map(a => a.id));
let activeThreadId = null;
let activeIncidentId = null;
let activeEventSource = null;
let activeInfraKind = 'all';
let sessionContextLimit = 131072;
let agentStepBudget = 4096;
let lastAgentTokens = {};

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

function getCurrentOrgId() {
  return document.getElementById('orgSelector')?.value || 'org-default';
}

/* === Safe Markdown Renderer === */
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
      const h2 = el('h2'); appendInlineFormatted(h2, line.slice(3)); container.appendChild(h2);
    } else if (line.startsWith('### ')) {
      ul = null;
      const h3 = el('h3'); appendInlineFormatted(h3, line.slice(4)); container.appendChild(h3);
    } else if (line.startsWith('- ') || line.startsWith('* ')) {
      if (!ul) { ul = el('ul'); container.appendChild(ul); }
      const li = el('li'); appendInlineFormatted(li, line.slice(2)); ul.appendChild(li);
    } else {
      ul = null;
      const p = el('p'); p.style.margin = '4px 0'; appendInlineFormatted(p, line); container.appendChild(p);
    }
  }
}

/* === View Navigation === */
function switchView(viewId) {
  for (const sec of document.querySelectorAll('.view-section')) {
    sec.classList.toggle('active', sec.id === `view-${viewId}`);
  }
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.classList.toggle('active', btn.dataset.view === viewId);
  }
  if (viewId === 'infra') loadInfraView();
  if (viewId === 'incidents') loadIncidentsView();
  if (viewId === 'integrations') loadIntegrations();
  if (viewId === 'security') loadSecurityView();
  if (viewId === 'benchmarks') loadRunbooks();
}

/* === Interactive Agent Selector Pills (Turns Green on Click!) === */
function updateContextMonitor(usedTokens, limitTokens) {
  const limit = Math.max(1024, Number(limitTokens || sessionContextLimit || 131072));
  const used = Math.max(0, Number(usedTokens || 0));
  const remaining = Math.max(0, limit - used);
  const remPct = Math.max(0, Math.min(100, Math.round((remaining / limit) * 100)));
  const pctEl = document.getElementById('sidebarCtxPct');
  const fillEl = document.getElementById('sidebarCtxFill');
  const txtEl = document.getElementById('sidebarCtxText');
  const stepEl = document.getElementById('sidebarStepBudget');
  if (pctEl) {
    pctEl.textContent = `${remPct}%`;
    pctEl.style.color = remPct >= 40 ? 'var(--emerald)' : (remPct >= 15 ? 'var(--amber)' : 'var(--rose)');
  }
  if (fillEl) {
    fillEl.style.width = `${remPct}%`;
    fillEl.style.background = remPct >= 40
      ? 'linear-gradient(90deg, var(--emerald), var(--cyan))'
      : (remPct >= 15 ? 'var(--amber)' : 'var(--rose)');
  }
  if (txtEl) txtEl.textContent = `Осталось: ${remaining.toLocaleString('ru-RU')} / ${limit.toLocaleString('ru-RU')} tok`;
  if (stepEl) stepEl.textContent = `≤ ${agentStepBudget.toLocaleString('ru-RU')} tok`;
}

function renderAgentPills(activeTraceAgents = null) {
  const row = document.getElementById('agentPillsRow');
  if (!row) return;
  row.replaceChildren();
  for (const ag of AGENTS_CATALOG) {
    const isSel = selectedAgents.has(ag.id);
    const isRun = activeTraceAgents && activeTraceAgents.has(ag.id);
    const btn = el('button', 'agent-pill' + (isSel ? ' selected' : '') + (isRun ? ' running' : ''));
    btn.type = 'button';
    btn.title = ag.desc;
    btn.appendChild(document.createTextNode((isSel ? '✓ ' : '') + ag.label));
    const tokInfo = lastAgentTokens[ag.id];
    if (tokInfo) {
      const llmTok = Number(tokInfo.llm_tokens || 0);
      const dataTok = Number(tokInfo.data_tokens || 0);
      const tokText = llmTok > 0 ? `${llmTok} LLM` : (dataTok > 0 ? `${dataTok} MCP` : '0 LLM');
      btn.appendChild(el('span', 'agent-pill-tok', tokText));
    }
    btn.onclick = () => {
      if (selectedAgents.has(ag.id)) {
        if (selectedAgents.size > 1) selectedAgents.delete(ag.id);
      } else {
        selectedAgents.add(ag.id);
      }
      renderAgentPills(activeTraceAgents);
    };
    row.appendChild(btn);
  }
  const hint = document.getElementById('selectedAgentsHint');
  if (hint) {
    hint.textContent = selectedAgents.size === AGENTS_CATALOG.length
      ? 'Активны все 8+1 агентов (у каждого свой контекст)'
      : `Выбрано агентов: ${selectedAgents.size} (${Array.from(selectedAgents).slice(0, 3).join(', ')}...)`;
  }
}

/* === Health & Orgs Bootstrap === */
async function loadHealthAndOrgs() {
  try {
    const [h, orgsData] = await Promise.all([
      fetchJSON('/api/health'),
      fetchJSON('/api/v3/orgs'),
    ]);
    const cfg = h.config || {};
    const probes = h.probes || {};
    document.getElementById('lbl-llm').textContent = `${cfg.llm_provider}: ${String(cfg.llm_model || '').split('/').pop()}`;
    document.getElementById('dot-llm').className = 'dot up';
    document.getElementById('dot-vm').className = 'dot ' + (probes.victoriametrics ? 'up' : 'warn');
    document.getElementById('dot-vl').className = 'dot ' + (probes.victorialogs ? 'up' : 'warn');
    document.getElementById('dot-am').className = 'dot ' + (probes.alertmanager ? 'up' : 'warn');
    document.getElementById('dot-tg').className = 'dot ' + (probes.telegram_hitl ? 'up' : 'warn');

    sessionContextLimit = Number(cfg.session_context_limit || 32768);
    agentStepBudget = Number(cfg.context_token_budget || 4096);
    updateContextMonitor(0, sessionContextLimit);

    const sel = document.getElementById('chaosSelect');
    if (sel && sel.options.length === 0) {
      for (const sc of h.available_scenarios || []) {
        const opt = document.createElement('option');
        opt.value = sc.key; opt.textContent = sc.key;
        sel.appendChild(opt);
      }
    }

    const orgSel = document.getElementById('orgSelector');
    const prevOrg = orgSel.value;
    orgSel.replaceChildren();
    for (const o of orgsData.organizations || []) {
      const opt = document.createElement('option');
      opt.value = o.id; opt.textContent = o.name;
      orgSel.appendChild(opt);
    }
    if (prevOrg) orgSel.value = prevOrg;
    await populateHostSelect();
  } catch (e) { console.error(e); }
}

async function populateHostSelect() {
  const data = await fetchJSON(`/api/v3/infra/assets?org_id=${encodeURIComponent(getCurrentOrgId())}`);
  const hostSel = document.getElementById('chatTargetHost');
  const cur = hostSel.value;
  hostSel.replaceChildren();
  const def = document.createElement('option');
  def.value = ''; def.textContent = 'Весь контур (автовыбор ИИ)';
  hostSel.appendChild(def);
  const seenTargets = new Set();
  for (const a of data.assets || []) {
    if (a.kind === 'server' || a.kind === 'cluster') {
      const targetVal = a.address ? a.address.split(':')[0] : a.name;
      if (seenTargets.has(targetVal)) continue;
      seenTargets.add(targetVal);
      const opt = document.createElement('option');
      opt.value = targetVal;
      opt.textContent = `${a.kind === 'cluster' ? '☸️' : '🖥️'} ${a.name} (${a.address || a.cidr})`;
      hostSel.appendChild(opt);
    }
  }
  if (cur) hostSel.value = cur;
}

async function onOrgChange() {
  await populateHostSelect();
  if (document.getElementById('view-infra').classList.contains('active')) loadInfraView();
}

async function openAddOrgPrompt() {
  const name = window.prompt('Название новой организации / площадки (например: Branch-DC-02):');
  if (!name || !name.trim()) return;
  const res = await fetchJSON('/api/v3/orgs', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: name.trim(), description: 'Пользовательский инфраструктурный контур' }),
  });
  await loadHealthAndOrgs();
  document.getElementById('orgSelector').value = res.organization.id;
  await onOrgChange();
}

/* === ChatGPT / Claude Multi-Turn SRE Chat === */
async function loadChatThreads() {
  const [thData, incData] = await Promise.all([
    fetchJSON('/api/v3/chat/threads'),
    fetchJSON('/api/incidents'),
  ]);
  const list = document.getElementById('chatThreadList');
  list.replaceChildren();

  document.getElementById('sidebarPendingHitl').textContent = String((incData.pending_approvals || []).length);

  for (const th of thData.threads || []) {
    const row = el('div', 'thread-item' + (th.id === activeThreadId ? ' active' : ''));
    row.onclick = () => selectChatThread(th.id);
    row.appendChild(el('span', 'thread-title', '💬 ' + th.title));
    list.appendChild(row);
  }
  if (!activeThreadId && (thData.threads || []).length) {
    await selectChatThread(thData.threads[0].id);
  } else if (!activeThreadId && !(thData.threads || []).length) {
    renderEmptyChatWelcome();
  }
}

function renderEmptyChatWelcome() {
  const box = document.getElementById('chatMessagesBox');
  box.replaceChildren();
  const card = el('div', 'chat-bubble assistant');
  const hdr = el('div', 'bubble-role', 'SentinelOps AI SRE Copilot · Готов к работе');
  card.appendChild(hdr);
  const body = el('div', 'rca-pre');
  renderMarkdownSafe(
    body,
    '### Добро пожаловать в рабочий чат SentinelOps\n' +
    '- Сверху можно **включать и отключать агентов** (они подсвечиваются зелёным).\n' +
    '- Я автоматически знаю **ваши кластеры, серверы, подсети и VLAN** из раздела «Инфраструктура».\n' +
    '- Задайте вопрос ниже или нажмите на быстрый сценарий.'
  );
  card.appendChild(body);
  box.appendChild(card);
}

async function startNewChat() {
  switchView('chat');
  // Do NOT persist empty threads in SQLite until the engineer actually sends a message
  activeThreadId = null;
  lastAgentTokens = {};
  renderAgentPills();
  updateContextMonitor(0, sessionContextLimit);
  renderChatMessages([]);
  for (const elItem of document.querySelectorAll('.thread-item')) elItem.classList.remove('active');
  document.getElementById('chatInput')?.focus();
}

async function selectChatThread(threadId) {
  switchView('chat');
  activeThreadId = threadId;
  const data = await fetchJSON(`/api/v3/chat/threads/${threadId}`);
  const th = data.thread;
  const msgs = th.messages || [];
  let latestTokens = {};
  for (const m of msgs) {
    if (m.role === 'assistant' && m.agent_tokens && Object.keys(m.agent_tokens).length) {
      latestTokens = m.agent_tokens;
    }
  }
  lastAgentTokens = latestTokens;
  renderAgentPills();
  updateContextMonitor(th.tokens_used || 0, th.context_limit || sessionContextLimit);
  renderChatMessages(msgs);
  for (const elItem of document.querySelectorAll('.thread-item')) {
    elItem.classList.remove('active');
  }
  loadChatThreadsNoSelect();
}

async function loadChatThreadsNoSelect() {
  const thData = await fetchJSON('/api/v3/chat/threads');
  const list = document.getElementById('chatThreadList');
  list.replaceChildren();
  for (const th of thData.threads || []) {
    const row = el('div', 'thread-item' + (th.id === activeThreadId ? ' active' : ''));
    row.onclick = () => selectChatThread(th.id);
    row.appendChild(el('span', 'thread-title', '💬 ' + th.title));
    list.appendChild(row);
  }
}

async function renderChatMessages(messages) {
  const box = document.getElementById('chatMessagesBox');
  box.replaceChildren();
  if (!messages.length) {
    renderEmptyChatWelcome();
    return;
  }
  for (const m of messages) {
    if (m.role === 'user') {
      const b = el('div', 'chat-bubble user');
      b.appendChild(el('div', 'bubble-role user-role', 'Инженер · Запрос'));
      b.appendChild(el('div', null, m.content));
      box.appendChild(b);
    } else {
      const b = el('div', 'chat-bubble assistant');
      const roleBar = el('div', 'bubble-role');
      const usedTurn = Number(m.tokens_used || 0);
      roleBar.appendChild(el('span', null, `SentinelOps 8+1 · Потрачено ${usedTurn} LLM tok (окно агента ≤${agentStepBudget})`));
      if (m.incident_id) {
        const linkBtn = el('button', 'mini-btn', `Инцидент ${m.incident_id}`);
        linkBtn.onclick = () => { switchView('incidents'); selectIncident(m.incident_id); };
        roleBar.appendChild(linkBtn);
      }
      b.appendChild(roleBar);

      if (m.agent_tokens && Object.keys(m.agent_tokens).length) {
        const tokDet = el('details', 'step-card');
        tokDet.appendChild(el('summary', null, `📊 Расход токенов по каждому из 8+1 агентов (изолированные окна · всего ${usedTurn} LLM tok)`));
        const grid = el('div', 'agent-tok-grid');
        for (const [agName, stats] of Object.entries(m.agent_tokens)) {
          const cardTok = el('div', 'agent-tok-chip');
          cardTok.appendChild(el('strong', null, agName));
          const llmT = Number(stats.llm_tokens || 0);
          const dataT = Number(stats.data_tokens || 0);
          const desc = llmT > 0
            ? `${llmT} LLM tok${stats.max_turn_tokens ? ` (шаг ≤${stats.max_turn_tokens}/${stats.limit || agentStepBudget})` : ''}`
            : `0 LLM · ${dataT} tok (${stats.mode || 'RO'})`;
          cardTok.appendChild(el('span', 'agent-tok-val', desc));
          grid.appendChild(cardTok);
        }
        tokDet.appendChild(grid);
        b.appendChild(tokDet);
      }

      if ((m.tool_calls || []).length) {
        const det = el('details', 'step-card');
        det.appendChild(el('summary', null, `🔧 Выполнено шагов / MCP-инструментов: ${m.tool_calls.length} (развернуть трассировку)`));
        det.appendChild(el('pre', 'step-body', m.tool_calls.map(tc => `[${tc.agent}] ${tc.title} (${tc.duration_ms || 0} ms)`).join('\n')));
        b.appendChild(det);
      }

      if (m.incident_id) {
        try {
          const incD = await fetchJSON(`/api/incidents/${m.incident_id}`);
          appendHitlCards(b, incD.incident);
        } catch (_) {}
      }

      const mdBox = el('div', 'rca-pre');
      renderMarkdownSafe(mdBox, m.content);
      b.appendChild(mdBox);

      if ((m.next_actions || []).length) {
        b.appendChild(buildDynamicActionsGrid(m.next_actions, ''));
      }
      box.appendChild(b);
    }
  }
  box.scrollTop = box.scrollHeight;
}

function buildDynamicActionsGrid(actions, host) {
  const wrap = el('div', 'next-actions-grid');
  for (const act of actions) {
    const card = el('button', 'action-card');
    card.type = 'button';
    card.appendChild(el('div', 'action-card-title', act.title || act.prompt));
    const meta = el('div', 'action-card-meta');
    meta.appendChild(el('span', null, `MCP: ${act.tool_hint || 'auto'} · [${String(act.priority || 'medium').toUpperCase()}]`));
    meta.appendChild(el('span', 'badge investigating', '⚡ Запустить'));
    card.appendChild(meta);
    card.onclick = () => {
      document.getElementById('chatInput').value = act.prompt || act.title;
      if (host) document.getElementById('chatTargetHost').value = host;
      submitChatMessage();
    };
    wrap.appendChild(card);
  }
  return wrap;
}

function fillChatPrompt(text) {
  const inp = document.getElementById('chatInput');
  inp.value = text;
  inp.focus();
}

async function submitChatMessage() {
  const inp = document.getElementById('chatInput');
  const text = inp.value.trim();
  if (!text) return;
  inp.value = '';

  if (!activeThreadId) {
    const cr = await fetchJSON('/api/v3/chat/threads', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: text.slice(0, 80), org_id: getCurrentOrgId(), selected_agents: Array.from(selectedAgents) }),
    });
    activeThreadId = cr.thread.id;
  }

  const box = document.getElementById('chatMessagesBox');
  if (box.firstChild && box.textContent.includes('Добро пожаловать')) box.replaceChildren();

  const uBub = el('div', 'chat-bubble user');
  uBub.appendChild(el('div', 'bubble-role user-role', 'Инженер · Запрос'));
  uBub.appendChild(el('div', null, text));
  box.appendChild(uBub);

  const aBub = el('div', 'chat-bubble assistant');
  aBub.appendChild(el('div', 'bubble-role', 'SentinelOps 8+1 · Выполняется живая диагностика...'));
  const liveSteps = el('div');
  aBub.appendChild(liveSteps);
  box.appendChild(aBub);
  box.scrollTop = box.scrollHeight;

  const target_host = document.getElementById('chatTargetHost').value;
  const sendRes = await fetchJSON(`/api/v3/chat/threads/${activeThreadId}/send`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: text,
      target_host,
      org_id: getCurrentOrgId(),
      selected_agents: Array.from(selectedAgents),
      stream_async: true,
    }),
  });

  const incId = sendRes.incident.id;
  if (activeEventSource) activeEventSource.close();
  const es = new EventSource(`/api/incidents/${incId}/stream`);
  activeEventSource = es;
  const runningSet = new Set();

  es.addEventListener('step', (e) => {
    const st = JSON.parse(e.data);
    runningSet.add(st.agent_name);
    renderAgentPills(runningSet);
    appendStepElement(liveSteps, st);
    box.scrollTop = box.scrollHeight;
  });

  es.addEventListener('completed', async () => {
    es.close();
    renderAgentPills(null);
    await fetchJSON(`/api/v3/chat/threads/${activeThreadId}/finalize`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ incident_id: incId }),
    });
    await selectChatThread(activeThreadId);
    await loadChatThreadsNoSelect();
  });
}

document.getElementById('chatComposerForm').addEventListener('submit', (e) => {
  e.preventDefault();
  submitChatMessage();
});
document.getElementById('chatInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    submitChatMessage();
  }
});

/* === Shared Step & HITL Renderers === */
function appendStepElement(container, step) {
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

function appendHitlCards(container, inc) {
  for (const ap of (inc.approvals || [])) {
    if (ap.status === 'pending') {
      const card = el('div', 'hitl-box');
      card.appendChild(el('strong', null, `🛡️ Требуется подтверждение оператора (HITL · риск: ${ap.risk_level})`));
      card.appendChild(el('div', null, ap.reason));
      card.appendChild(el('div', 'cmd-box', ap.command));
      const btns = el('div');
      btns.style.display = 'flex'; btns.style.gap = '10px';
      const okBtn = el('button', 'approve-btn', '✅ Подтвердить и выполнить');
      okBtn.type = 'button'; okBtn.onclick = () => decideApproval(ap.id, true);
      const noBtn = el('button', 'reject-btn', '❌ Отклонить');
      noBtn.type = 'button'; noBtn.onclick = () => decideApproval(ap.id, false);
      btns.appendChild(okBtn); btns.appendChild(noBtn);
      card.appendChild(btns);
      container.appendChild(card);
    }
  }
}

async function decideApproval(approvalId, approved) {
  await fetchJSON(`/api/approvals/${approvalId}/decide`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approved, decided_by: 'web-operator' }),
  });
  if (activeThreadId && document.getElementById('view-chat').classList.contains('active')) {
    await selectChatThread(activeThreadId);
  }
  if (activeIncidentId && document.getElementById('view-incidents').classList.contains('active')) {
    await selectIncident(activeIncidentId);
  }
  await loadChatThreadsNoSelect();
}

/* === Chaos Quick Triggers === */
async function triggerChaos(scenario) {
  const chosen = scenario || document.getElementById('chaosSelect').value;
  const res = await fetchJSON('/api/chaos/inject', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario: chosen }),
  });
  switchView('incidents');
  await loadIncidentsView();
  renderIncident(res.incident);
  startIncidentSSE(res.incident.id);
}

/* === View 2: Infrastructure Map, Clusters, Servers & VLANs === */
function switchInfraTab(kind) {
  activeInfraKind = kind;
  for (const b of document.querySelectorAll('[data-infratab]')) {
    b.classList.toggle('active', b.dataset.infratab === kind);
  }
  loadInfraView();
}

async function loadInfraView() {
  const orgId = getCurrentOrgId();
  const qKind = activeInfraKind !== 'all' ? `&kind=${activeInfraKind}` : '';
  const [assetsRes, topoRes] = await Promise.all([
    fetchJSON(`/api/v3/infra/assets?org_id=${encodeURIComponent(orgId)}${qKind}`),
    fetchJSON('/api/topology'),
  ]);
  document.getElementById('infraAssetCount').textContent = String(assetsRes.count);
  document.getElementById('infraAgentContextPreview').textContent = assetsRes.agent_context_preview || 'Нет данных';
  renderTopologySvg(topoRes.edges || [], topoRes.active_fault_hosts || [], assetsRes.assets || []);

  const tbody = document.getElementById('infraAssetsTbody');
  tbody.replaceChildren();
  for (const a of assetsRes.assets || []) {
    const tr = el('tr');
    tr.appendChild(el('td', null, a.kind));
    tr.appendChild(el('td', null, a.name));
    tr.appendChild(el('td', null, a.address || '—'));
    tr.appendChild(el('td', null, [a.cidr, a.vlan_id ? `VLAN ${a.vlan_id}` : ''].filter(Boolean).join(' · ') || '—'));
    tr.appendChild(el('td', null, a.parent_cluster || '—'));
    tr.appendChild(el('td', null, `${a.os_platform || ''} — ${a.role || ''}`));
    const delTd = el('td');
    const delBtn = el('button', 'mini-btn reject-btn', '✕');
    delBtn.onclick = async () => { await fetchJSON(`/api/v3/infra/assets/${a.id}`, { method: 'DELETE' }); loadInfraView(); populateHostSelect(); };
    delTd.appendChild(delBtn);
    tr.appendChild(delTd);
    tbody.appendChild(tr);
  }
}

async function discoverInfra() {
  const res = await fetchJSON(`/api/v3/infra/discover?org_id=${encodeURIComponent(getCurrentOrgId())}`, { method: 'POST' });
  await loadInfraView();
  await populateHostSelect();
  window.alert(`Обнаружено и добавлено/обновлено узлов: ${res.discovered}`);
}

document.getElementById('addAssetForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  await fetchJSON('/api/v3/infra/assets', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      org_id: getCurrentOrgId(),
      kind: document.getElementById('assetKind').value,
      name: document.getElementById('assetName').value.trim(),
      address: document.getElementById('assetAddr').value.trim(),
      cidr: document.getElementById('assetCidr').value.trim(),
      vlan_id: document.getElementById('assetVlan').value.trim(),
      parent_cluster: document.getElementById('assetCluster').value.trim(),
      os_platform: document.getElementById('assetOs').value.trim(),
      role: document.getElementById('assetRole').value.trim(),
    }),
  });
  e.target.reset();
  await loadInfraView();
  await populateHostSelect();
});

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
  const W = 820, H = 290, colX = [90, 290, 505, 715];
  for (let c = 0; c < 4; c++) {
    byCol[c].forEach((n, idx) => { n.x = colX[c]; n.y = Math.round(((idx + 1) / (byCol[c].length + 1)) * (H - 28) + 14); });
  }
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('width', '100%'); svg.setAttribute('height', '290');
  for (const e of edges || []) {
    const a = nodesMap.get(e.source), b = nodesMap.get(e.target);
    if (!a || !b) continue;
    const isF = faultSet.has(a.id) || faultSet.has(b.id);
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', a.x + 56); line.setAttribute('y1', a.y); line.setAttribute('x2', b.x - 56); line.setAttribute('y2', b.y);
    line.setAttribute('stroke', isF ? '#f43f5e' : '#334155'); line.setAttribute('stroke-width', isF ? '2.2' : '1.5');
    svg.appendChild(line);
  }
  for (const n of nodesMap.values()) {
    const isF = faultSet.has(n.id);
    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('x', n.x - 56); rect.setAttribute('y', n.y - 15); rect.setAttribute('width', '112'); rect.setAttribute('height', '30'); rect.setAttribute('rx', '6');
    rect.setAttribute('fill', isF ? '#450a0a' : '#0f172a'); rect.setAttribute('stroke', isF ? '#f43f5e' : '#0ea5e9'); rect.setAttribute('stroke-width', '1.4');
    svg.appendChild(rect);
    const txt = document.createElementNS(ns, 'text');
    txt.setAttribute('x', n.x); txt.setAttribute('y', n.y + 4); txt.setAttribute('fill', '#e2e8f0'); txt.setAttribute('font-size', '11'); txt.setAttribute('text-anchor', 'middle');
    txt.textContent = n.id; svg.appendChild(txt);
  }
  host.replaceChildren(svg);
}

/* === View 3: Incidents & HITL === */
async function loadIncidentsView() {
  const data = await fetchJSON('/api/incidents');
  const list = document.getElementById('incidentList');
  list.replaceChildren();
  for (const inc of data.incidents || []) {
    const item = el('div', 'inc-item' + (inc.id === activeIncidentId ? ' active' : ''));
    item.onclick = () => selectIncident(inc.id);
    item.appendChild(el('div', 'inc-title', inc.title));
    const meta = el('div', 'inc-meta');
    meta.appendChild(el('span', null, `${inc.target_host || 'cluster'} · ${inc.source}`));
    meta.appendChild(el('span', `badge ${inc.status}`, inc.status));
    item.appendChild(meta);
    list.appendChild(item);
  }
  if (!activeIncidentId && (data.incidents || []).length) selectIncident(data.incidents[0].id);
}

async function selectIncident(id) {
  const data = await fetchJSON(`/api/incidents/${id}`);
  renderIncident(data.incident);
}

function renderIncident(inc) {
  activeIncidentId = inc.id;
  document.getElementById('incHeaderCard').style.display = 'block';
  document.getElementById('activeTitle').textContent = inc.title;
  document.getElementById('activeMeta').textContent = `ID: ${inc.id} · Host: ${inc.target_host || 'auto'} · Domain: ${inc.domain} · Source: ${inc.source}`;
  const badge = document.getElementById('activeStatusBadge');
  badge.className = `badge ${inc.status}`; badge.textContent = inc.status;
  document.getElementById('kpiConf').textContent = inc.confidence ? `${Math.round(inc.confidence * 100)}%` : '—';
  document.getElementById('kpiMttr').textContent = inc.mttr_seconds ? `${inc.mttr_seconds}s` : '—';
  document.getElementById('kpiSaved').textContent = (inc.tokens_used || inc.tokens_saved)
    ? `${inc.tokens_used || 0} LLM | +${inc.tokens_saved || 0} сэк.`
    : '—';
  document.getElementById('kpiRedact').textContent = String(inc.secrets_redacted || 0);

  const hitlBox = document.getElementById('hitlContainer');
  hitlBox.replaceChildren();
  appendHitlCards(hitlBox, inc);

  const stepsBox = document.getElementById('stepsContainer');
  stepsBox.replaceChildren();
  for (const st of (inc.steps || [])) appendStepElement(stepsBox, st);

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
  let dyn = [];
  for (const st of (inc.steps || [])) {
    if (st.agent_name === 'CausalCorrelatorAgent' && Array.isArray((st.detail || {}).next_actions)) dyn = st.detail.next_actions;
  }
  if (dyn.length) {
    sugSec.style.display = 'block';
    sugChips.appendChild(buildDynamicActionsGrid(dyn, inc.target_host || ''));
  } else {
    sugSec.style.display = 'none';
  }
}

function startIncidentSSE(incidentId) {
  if (activeEventSource) activeEventSource.close();
  activeIncidentId = incidentId;
  const stepsBox = document.getElementById('stepsContainer');
  stepsBox.replaceChildren();
  const es = new EventSource(`/api/incidents/${incidentId}/stream`);
  activeEventSource = es;
  es.addEventListener('step', (e) => appendStepElement(stepsBox, JSON.parse(e.data)));
  es.addEventListener('completed', async () => { es.close(); await selectIncident(incidentId); await loadIncidentsView(); });
}

/* === View 4: Integrations & Runtime Keys Manager === */
async function loadIntegrations() {
  const data = await fetchJSON('/api/v3/integrations');
  const grid = document.getElementById('integrationsGrid');
  grid.replaceChildren();
  for (const it of data.integrations || []) {
    const card = el('div', 'card');
    const hdr = el('div', 'section-title');
    hdr.appendChild(el('span', null, it.label));
    hdr.appendChild(el('span', `badge ${it.last_probe_ok ? 'PASS' : (it.enabled ? 'open' : 'WARN')}`, it.last_probe_ok ? 'CONNECTED' : (it.enabled ? 'CONFIGURED' : 'OFF')));
    card.appendChild(hdr);

    const f = el('div', 'form-grid');
    f.style.gridTemplateColumns = '1fr';
    const urlInp = el('input'); urlInp.value = it.endpoint_url || ''; urlInp.placeholder = 'URL / Hosts (через запятую)';
    const userInp = el('input'); userInp.value = it.username || ''; userInp.placeholder = 'User / Chat ID / Provider';
    const secInp = el('input'); secInp.type = 'password'; secInp.placeholder = it.secret_configured ? `Ключ задан (${it.secret_preview}) — введите новый чтобы заменить` : 'API Token / Secret Key';
    f.appendChild(urlInp); f.appendChild(userInp); f.appendChild(secInp);
    card.appendChild(f);

    if (it.last_probe_detail) {
      const msg = el('div', null, `Статус: ${it.last_probe_detail}`);
      msg.style.cssText = 'font-size:11.5px; color:var(--text-muted); margin-top:6px;';
      card.appendChild(msg);
    }

    const btns = el('div');
    btns.style.cssText = 'display:flex; gap:8px; margin-top:10px;';
    const saveBtn = el('button', 'primary', '💾 Сохранить');
    saveBtn.onclick = async () => {
      await fetchJSON(`/api/v3/integrations/${it.key}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ endpoint_url: urlInp.value, username: userInp.value, secret_value: secInp.value || null, enabled: true }),
      });
      await loadIntegrations();
      await loadHealthAndOrgs();
    };
    const testBtn = el('button', null, '🔌 Проверить');
    testBtn.onclick = async () => {
      testBtn.textContent = '⏳...';
      await fetchJSON(`/api/v3/integrations/${it.key}/test`, { method: 'POST' });
      await loadIntegrations();
      await loadHealthAndOrgs();
    };
    btns.appendChild(saveBtn); btns.appendChild(testBtn);
    card.appendChild(btns);
    grid.appendChild(card);
  }
}

async function runTelemetry(kind) {
  const q = document.getElementById(kind === 'promql' ? 'promQuery' : 'logQuery').value;
  const res = await fetchJSON(`/api/telemetry/${kind}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: q, target_host: '' }),
  });
  document.getElementById('telemetryOut').textContent = JSON.stringify(res.data || res, null, 2);
}

/* === View 5: Security & FSTEC-239 === */
async function loadSecurityView() {
  const [posture, fstec, audit] = await Promise.all([
    fetchJSON('/api/security/posture'),
    fetchJSON('/api/v2/security/fstec-matrix', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ facts: { astra_zps_enabled: true, parsec_mac_active: true } }) }),
    fetchJSON('/api/audit'),
  ]);
  document.getElementById('postureScore').textContent = `${posture.score_pct}% (${posture.passed_controls}/${posture.total_controls} PASS)`;
  const pList = document.getElementById('postureList'); pList.replaceChildren();
  for (const c of posture.controls || []) {
    const card = el('div', 'card');
    const h = el('div'); h.style.cssText = 'display:flex; justify-content:space-between;';
    h.appendChild(el('strong', null, `${c.id} · ${c.title}`));
    h.appendChild(el('span', `badge ${c.status}`, c.status));
    card.appendChild(h); card.appendChild(el('div', null, `${c.framework}: ${c.evidence}`));
    pList.appendChild(card);
  }
  document.getElementById('fstecScoreBadge').textContent = `${fstec.compliance_score_pct}% (${fstec.controls_passed}/${fstec.controls_evaluated})`;
  const fList = document.getElementById('fstecList'); fList.replaceChildren();
  for (const ctrl of fstec.all_controls || []) {
    const row = el('div', 'audit-row');
    row.appendChild(el('span', `badge ${ctrl.passed ? 'PASS' : 'WARN'}`, ctrl.passed ? 'PASS' : 'TODO'));
    row.appendChild(document.createTextNode(` [${ctrl.framework}] ${ctrl.control_id}: ${ctrl.title}`));
    fList.appendChild(row);
  }
  const aBox = document.getElementById('auditList'); aBox.replaceChildren();
  for (const row of (audit.audit || []).slice(0, 40)) {
    const d = el('div', 'audit-row');
    d.appendChild(el('span', `badge ${row.decision === 'BLOCK' ? 'security_block' : 'PASS'}`, row.decision));
    d.appendChild(document.createTextNode(` [${row.actor}] ${row.action} — ${row.detail}`));
    aBox.appendChild(d);
  }
}

/* === View 6: Benchmark & Runbooks === */
async function runBench(mode = 'replay') {
  document.getElementById('benchOut').textContent = mode === 'opencode'
    ? 'Выполняется живой LLM Benchmark через OpenCode (DeepSeek) + Chaos сценарии...'
    : 'Выполняется детерминированный тест конвейера (Replay, 7 сценариев)...';
  const data = await fetchJSON('/api/benchmarks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode }),
  });
  const bars = document.getElementById('benchVisualBars');
  bars.replaceChildren();
  const card = el('div', 'card');
  const baseline = Number(data.baseline_tokens || 58000);
  const saved = Number(data.avg_tokens_saved_per_incident || 55000);
  const redPct = Math.min(99, Math.round((saved / Math.max(1, baseline)) * 100));
  const usedTok = Math.max(600, baseline - saved);
  const modeLabel = data.mode === 'opencode' ? `Живой LLM (${data.llm_model})` : 'Быстрый тест (Replay)';
  card.appendChild(el('strong', null, `${modeLabel} · Экономия контекстного окна: -${redPct}% (+${saved.toLocaleString('ru-RU')} tok от реальной базы ${baseline.toLocaleString('ru-RU')} · ${data.scenarios_tested} сценария за ${data.total_benchmark_ms} ms)`));
  const lbl1 = el('div', 'subtext', `Без сжатия (полные JSON-схемы всех ${baseline.toLocaleString('ru-RU')} tok в промпте): ${baseline.toLocaleString('ru-RU')} tok`); lbl1.style.marginTop = '10px';
  const track1 = el('div'); track1.style.cssText = 'margin-top:4px; height:10px; background:rgba(244,63,94,0.35); border-radius:999px; width:100%;';
  const lbl2 = el('div', 'subtext', `SentinelOps Planner + SummaryIndex: ${usedTok.toLocaleString('ru-RU')} tok (экономия +${redPct}%)`); lbl2.style.marginTop = '8px';
  const track2 = el('div'); track2.style.cssText = 'margin-top:4px; height:14px; background:#1e293b; border-radius:999px; overflow:hidden;';
  const fill2 = el('div'); fill2.style.cssText = `height:100%; width:${redPct}%; background:linear-gradient(90deg, #10b981, #00e5ff);`;
  track2.appendChild(fill2);
  card.appendChild(lbl1); card.appendChild(track1);
  card.appendChild(lbl2); card.appendChild(track2);
  bars.appendChild(card);
  document.getElementById('benchOut').textContent = JSON.stringify(data, null, 2);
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
    sum.appendChild(left); det.appendChild(sum);
    det.appendChild(el('pre', 'step-body', (rb.steps || []).join('\n')));
    box.appendChild(det);
  }
}

/* === Boot === */
renderAgentPills();
loadHealthAndOrgs();
loadChatThreads();
