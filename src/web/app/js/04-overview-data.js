// ---------- tenants + datasets ----------
function modelStatusLabel(s) {
  if (!s.exists) return 'not trained';
  if (!s.valid) return 'unreadable';
  if (s.stale) return 'stale';
  return 'trained';
}
function updateContextBar() {
  const modelsEl = $('ctxModels');
  if (!modelsEl) return;
  const lastEl = $('ctxLast'), schedEl = $('ctxSched');
  if (!state.tenant) {
    modelsEl.textContent = 'models: -'; modelsEl.title = '';
    lastEl.textContent = 'last run: -'; lastEl.title = '';
    schedEl.textContent = 'schedules: -'; schedEl.title = '';
    return;
  }
  if (state.modelsError) modelsEl.textContent = 'models: unavailable';
  else if (!state.models) modelsEl.textContent = 'models: loading...';
  else {
    const byKind = new Map(state.models.map((m) => [m.kind, m]));
    const parts = [['host', 'host'], ['logline', 'log-line'], ['proto', 'protocol']].map(([kind, label]) => {
      const m = byKind.get(kind);
      return `${label} ${m ? modelStatusLabel(m) : 'unknown'}`;
    });
    modelsEl.textContent = `models: ${parts.join(' · ')}`;
    modelsEl.title = state.models.filter((m) => !m.exists || !m.valid || m.stale)
      .map((m) => `${m.label}: ${modelStatusLabel(m)}${m.staleReason ? ` (${m.staleReason})` : ''}`).join('; ');
  }
  if (state.running && state.running.label === state.datasetLabel) {
    lastEl.textContent = 'last run: running...'; lastEl.title = '';
  } else if (!state.lastRun) {
    lastEl.textContent = 'last run: never'; lastEl.title = '';
  } else {
    const lr = state.lastRun;
    const bits = [`${lr.findings ?? 0} queued`];
    if (lr.skipped) bits.push(`${lr.skipped} skipped`);
    if (lr.errors) bits.push(`${lr.errors} errors`);
    lastEl.textContent = `last run: ${age(lr.at)} · ${bits.join(' · ')}`;
    lastEl.title = lr.at;
  }
  const rows = schedules.rows || [];
  if (!rows.length) {
    schedEl.textContent = 'schedules: none'; schedEl.title = '';
  } else {
    const done = rows.filter((s) => s.lastRunAt).sort((a, b) => Date.parse(b.lastRunAt) - Date.parse(a.lastRunAt));
    if (!done.length) {
      schedEl.textContent = `schedules: ${rows.length} · none run yet`; schedEl.title = '';
    } else {
      const last = done[0];
      schedEl.textContent = `schedules: ${rows.length} · last ${last.lastStatus === 'ok' ? 'ok' : 'error'} ${age(last.lastRunAt)}`;
      schedEl.title = `${last.hunt}: ${last.lastMessage || last.lastStatus || ''}`;
    }
  }
}

function overviewStepHtml(num, title, status, body, actions = '') {
  const cls = status.cls ? ` ${status.cls}` : '';
  const actionHtml = actions ? `<div class="ov-actions">${actions}</div>` : '';
  return `<li class="ov-step"><div class="ov-step-head"><span class="ov-num" aria-hidden="true">${num}</span><h2>${title}</h2><span class="ov-state${cls}">${esc(status.text)}</span></div><p>${body}</p>${actionHtml}</li>`;
}
function overviewModelsHtml() {
  if (state.modelsError) return '<span class="bad">unavailable</span>';
  if (!state.models) return '<span class="hint">loading...</span>';
  const notReady = state.models.filter((m) => !m.exists || !m.valid || m.stale);
  const ready = state.models.length - notReady.length;
  const cls = notReady.length ? 'warn' : 'good';
  const label = `${ready}/${state.models.length} ready`;
  if (!notReady.length) return `<span class="${cls}">${esc(label)}</span>`;
  const names = notReady.map((m) => `${m.label} (${modelStatusLabel(m)})`).join(', ');
  return `<span class="${cls}">${esc(label)}</span><div class="hint">not ready: ${esc(names)}</div>`;
}
function overviewRecentRuns() {
  const runs = [];
  if (state.lastRun && state.datasetLabel) {
    const lr = state.lastRun;
    const bits = [`${Number(lr.findings || 0)} queued`];
    if (lr.skipped) bits.push(`${lr.skipped} skipped`);
    if (lr.errors) bits.push(`${lr.errors} errors`);
    runs.push({ at: lr.at, hunt: 'all hunts', dataset: state.datasetLabel, source: 'this browser', status: lr.errors ? 'error' : 'ok', detail: bits.join(' · ') });
  }
  for (const s of schedules.rows || []) {
    if (!s.lastRunAt) continue;
    runs.push({ at: s.lastRunAt, hunt: s.hunt, dataset: s.lastDataset || s.label || '(latest)', source: 'schedule', status: s.lastStatus === 'ok' ? 'ok' : 'error', detail: s.lastMessage || (s.lastTotal != null ? `${s.lastTotal} finding(s)` : '') });
  }
  return runs.filter((r) => r.at && !Number.isNaN(Date.parse(r.at)))
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, 6);
}
function renderOverview() {
  const out = $('overviewOut');
  if (!out || !$('tab-overview') || $('tab-overview').hidden) return;
  if (!state.tenant) {
    setHtml(out, '<div class="empty">no tenants yet - load the demo tenant or import your first dataset on the Data &amp; models tab</div>'
      + '<div class="toolbar"><button type="button" class="primary" data-load-demo>Load demo tenant</button><button type="button" data-goto="data">Open Data &amp; models</button></div>');
    return;
  }
  const datasets = state.datasets || [];
  const events = datasets.filter((d) => d.kind === 'events');
  const dns = datasets.filter((d) => d.kind === 'dns');
  const prefixes = datasets.filter((d) => d.kind === 'prefixes');
  const sumRows = (arr) => arr.reduce((n, d) => n + Number(d.row_count || 0), 0);
  const active = state.datasetLabel;
  const activeDs = events.find((d) => d.label === active) || null;
  const lr = state.lastRun && active ? state.lastRun : null;
  const running = state.running && state.running.label === active;
  const notesN = book.notes.size;
  const viewsN = book.views.length;
  let step1Status, step1Body;
  if (!datasets.length) {
    step1Status = { text: 'start here', cls: 'warn' };
    step1Body = `No datasets for tenant <b>${esc(state.tenant)}</b> yet. Import Zeek logs, a SIEM CSV, DNS baselines, prefix sets or inventory.`;
  } else {
    const kinds = [];
    if (events.length) kinds.push(`${events.length} events (${sumRows(events).toLocaleString()} rows)`);
    if (dns.length) kinds.push(`${dns.length} DNS (${sumRows(dns).toLocaleString()} rows)`);
    if (prefixes.length) kinds.push(`${prefixes.length} prefix (${sumRows(prefixes).toLocaleString()} rows)`);
    if (!activeDs) {
      step1Status = { text: 'needs events', cls: 'warn' };
      step1Body = `${kinds.join(' · ')}. No events dataset yet - hunts need Zeek logs or a SIEM export.`;
    } else {
      step1Status = { text: 'imported', cls: 'good' };
      step1Body = `${kinds.join(' · ')}. Active events dataset: <b>${esc(activeDs.label)}</b> (${activeDs.row_count.toLocaleString()} rows, imported ${esc(age(activeDs.imported_at))}).`;
    }
  }
  const step1Actions = (datasets.length ? '' : '<button type="button" class="primary" data-load-demo>Load demo tenant</button>')
    + `<button type="button"${datasets.length ? ' class="primary"' : ''} data-goto="data">Open Data &amp; models</button>`;
  let step2Status, step2Body, step2Actions;
  if (!activeDs) {
    step2Status = { text: 'waiting', cls: 'warn' };
    step2Body = 'Import an events dataset first; hunts only run on events datasets.';
    step2Actions = '';
  } else if (running) {
    step2Status = { text: 'running', cls: 'warn' };
    step2Body = `Hunting <b>${esc(active)}</b> now...`;
    step2Actions = '<button type="button" disabled>Running...</button>';
  } else if (lr) {
    step2Status = { text: 'done', cls: 'good' };
    const bits = [`${Number(lr.findings || 0).toLocaleString()} queued`, `${lr.skipped || 0} skipped`];
    if (lr.errors) bits.push(`${lr.errors} errors`);
    step2Body = `Last run ${esc(age(lr.at))} on <b>${esc(active)}</b>: ${bits.join(' · ')}.`;
    step2Actions = '<button type="button" data-run-hunts>Run hunts again</button><button type="button" data-goto="hunts">Open hunts</button>';
  } else {
    step2Status = { text: 'to do', cls: 'warn' };
    step2Body = `No run recorded for <b>${esc(active)}</b> in this browser yet. Run all hunts to rank findings from every ready detector.`;
    step2Actions = '<button type="button" class="primary" data-run-hunts>Run all hunts</button>';
  }
  let step3Status, step3Body, step3Actions;
  if (!activeDs) {
    step3Status = { text: 'waiting', cls: '' };
    step3Body = 'Import an events dataset and run hunts first; notes and saved views stay in the hunting book.';
    step3Actions = '';
  } else if (!lr) {
    step3Status = { text: 'waiting', cls: '' };
    step3Body = `Run hunts to populate the queue. Hunting book: ${notesN} note(s), ${viewsN} saved view(s).`;
    step3Actions = '<button type="button" data-goto="hunts">Open hunts</button>';
  } else if (Number(lr.findings || 0) > 0) {
    step3Status = { text: 'ready', cls: 'good' };
    step3Body = `<b>${Number(lr.findings || 0).toLocaleString()}</b> finding(s) queued for <b>${esc(active)}</b>. Hunting book: ${notesN} note(s), ${viewsN} saved view(s). Review, note and mark feedback in the queue.`;
    step3Actions = '<button type="button" class="primary" data-goto="hunts">Open triage queue</button><button type="button" data-goto="book">Hunting book</button>';
  } else {
    step3Status = { text: 'clear', cls: 'good' };
    step3Body = `Last run queued no findings for <b>${esc(active)}</b>. Check detector tables below or import a longer window. Hunting book: ${notesN} note(s).`;
    step3Actions = '<button type="button" data-goto="hunts">Open hunts</button>';
  }
  const runs = overviewRecentRuns();
  const runsHtml = runs.length ? `<ul class="ov-list ov-runs">${runs.map((r) => {
    let statusCls = 'bad';
    if (r.status === 'ok') statusCls = 'good';
    const detail = r.detail ? `${esc(r.detail)} · ${esc(age(r.at))}` : esc(age(r.at));
    return `<li><div><b>${esc(r.hunt)}</b><div class="hint">${esc(r.dataset)} · ${esc(r.source)}</div></div><div><span class="${statusCls}">${esc(r.status)}</span><div class="hint">${detail}</div></div></li>`;
  }).join('')}</ul>` : '<div class="empty">no runs recorded yet - run all hunts or run a schedule</div>';
  const healthHtml = `<ul class="ov-list">
    <li><span>Events datasets</span><span>${events.length ? `${events.length} · ${sumRows(events).toLocaleString()} rows` : '<span class="hint">none</span>'}</span></li>
    <li><span>DNS baselines</span><span>${dns.length ? `${dns.length} · ${sumRows(dns).toLocaleString()} rows` : '<span class="hint">none</span>'}</span></li>
    <li><span>Prefix sets</span><span>${prefixes.length ? `${prefixes.length} · ${sumRows(prefixes).toLocaleString()} rows` : '<span class="hint">none</span>'}</span></li>
    <li><span>Active dataset</span><span>${activeDs ? `${esc(activeDs.label)} · ${activeDs.row_count.toLocaleString()} rows · imported ${esc(age(activeDs.imported_at))}` : '<span class="hint">none</span>'}</span></li>
    <li><span>Models</span><span>${overviewModelsHtml()}</span></li>
    <li><span>Hunting book</span><span>${notesN} note(s) · ${viewsN} saved view(s)</span></li>
  </ul>`;
  const links = [
    ['data', 'Data &amp; models'],
    ['book', `Hunting book (${notesN})`],
    ['schedules', `Schedules (${(schedules.rows || []).length})`],
    ['allow', 'Triage rules'],
    ['intel', 'Intel'],
    ['coverage', 'Coverage'],
  ];
  setHtml(out, `
    <ol class="ov-steps">
      ${overviewStepHtml(1, 'Import data', step1Status, step1Body, step1Actions)}
      ${overviewStepHtml(2, 'Run hunts', step2Status, step2Body, step2Actions)}
      ${overviewStepHtml(3, 'Triage findings', step3Status, step3Body, step3Actions)}
    </ol>
    <div class="ov-grid">
      <section class="ov-panel" aria-labelledby="ovRunsHead">
        <h2 id="ovRunsHead">Recent runs</h2>
        ${runsHtml}
      </section>
      <section class="ov-panel" aria-labelledby="ovHealthHead">
        <h2 id="ovHealthHead">Dataset health</h2>
        ${healthHtml}
        <h2 class="ov-sub">Quick links</h2>
        <div class="ov-links">${links.map(([id, label]) => `<button type="button" data-goto="${id}">${label}</button>`).join('')}</div>
      </section>
    </div>`);
}

async function loadTenants(tenantOverride = null) {
  const tenants = await api('/api/tenants');
  state.tenants = tenants.map((t) => t.tenant);
  const sel = $('tenant');
  setHtml(sel, tenants.map((t) => `<option>${esc(t.tenant)}</option>`).join(''));
  setHtml($('tenantOpts'), tenants.map((t) => `<option value="${esc(t.tenant)}">`).join(''));
  if (tenants.length === 0) {
    setHtml(sel, '<option value="">no tenants yet</option>');
    sel.disabled = true;
    state.tenant = null;
    state.datasets = [];
    state.datasetLabel = '';
    state.models = null;
    state.modelsError = false;
    state.lastRun = null;
    state.running = null;
    schedules.tenant = '';
    schedules.rows = [];
    schedules.expanded.clear();
    schedules.history.clear();
    jobs.tenant = '';
    jobs.rows = [];
    if (jobs.timer) { clearTimeout(jobs.timer); jobs.timer = null; }
    renderJobs();
    clearQueue();
    renderDsList([]);
    fillDiffSelect($('diffFrom'), [], [], '');
    fillDiffSelect($('diffTo'), [], [], '');
    fillSelect($('huntDs'), []);
    fillSelect($('trainDs'), []);
    fillSelect($('linesTrainDs'), []);
    fillSelect($('protoTrainDs'), []);
    fillSelect($('protoScanDs'), []);
    fillSelect($('intelDs'), []);
    fillSelect($('iobDs'), []);
    fillSelect($('evDs'), []);
    resetIobForm();
    for (const id of ['diffOut', 'diffExportOut', 'huntOut', 'briefOut', 'netOut', 'baselineOut', 'driftOut', 'coverageOut', 'invOut', 'evOut', 'intelListOut', 'intelScanOut', 'intelOut', 'iobListOut', 'iobEvalOut', 'iobOut', 'protoTrainOut', 'protoScanOut', 'modelStatusOut', 'trainOut', 'linesTrainOut']) setHtml($(id), '');
    restoreEventFilters();
    $('trainForm').querySelector('button').disabled = true;
    $('linesTrainForm').querySelector('button').disabled = true;
    $('protoTrainForm').querySelector('button').disabled = true;
    $('protoScanForm').querySelector('button').disabled = true;
    updateContextBar();
    showTab('data', { restoring: true });
    setHtml($('ingestOut'), '<div class="empty">no tenants yet - load the demo tenant or type a tenant name above to import your first dataset</div>');
    return;
  }
  sel.disabled = false;
  const route = readRoute();
  const valid = (t) => typeof t === 'string' && tenants.some((x) => x.tenant === t);
  const pick = [tenantOverride, route.tenant, state.tenant, localStorage.getItem('tenant')].find(valid) || tenants[0].tenant;
  sel.value = pick;
  try { localStorage.setItem('tenant', pick); } catch { /* storage unavailable */ }
  sel.onchange = () => {
    try { localStorage.setItem('tenant', sel.value); } catch { /* storage unavailable */ }
    loadDatasets().then(() => syncRoute('push')).catch(bootFail);
  };
  await loadDatasets();
}

async function loadDatasets(preferredLabel = null) {
  const gen = ++renderGen;
  state.tenant = $('tenant').value;
  state.models = null;
  state.modelsError = false;
  state.lastRun = null;
  state.running = null;
  state.datasetLabel = '';
  schedules.rows = [];
  clearQueue();
  resetFinding();
  diffPair = null;
  $('diffExport').disabled = true;
  updateContextBar();
  const datasets = await api('/api/datasets');
  if (gen !== renderGen) return; // a newer tenant switch superseded this load
  state.datasets = datasets;
  const dns = datasets.filter((d) => d.kind === 'dns');
  const events = datasets.filter((d) => d.kind === 'events');
  const prefixes = datasets.filter((d) => d.kind === 'prefixes');
  const activeLabel = pickActiveLabel(events, preferredLabel);
  // baseline defaults to the oldest, incoming to the newest (DNS preferred when both kinds exist)
  const diffDef = dns.length ? dns : events;
  fillDiffSelect($('diffFrom'), dns, events, diffDef.length ? diffDef[diffDef.length - 1].label : '');
  fillDiffSelect($('diffTo'), dns, events, diffDef.length ? diffDef[0].label : '');
  $('diffFrom').onchange = () => syncDiffSelects('from');
  $('diffTo').onchange = () => syncDiffSelects('to');
  fillSelect($('huntDs'), events, () => activeLabel);
  fillSelect($('trainDs'), events, () => activeLabel);
  fillSelect($('linesTrainDs'), events, () => activeLabel);
  fillSelect($('protoTrainDs'), prefixes, (a) => a[0].label);
  fillSelect($('protoScanDs'), prefixes, (a) => a[0].label);
  fillSelect($('evDs'), events, () => activeLabel);
  fillSelect($('iobDs'), events, () => activeLabel);
  for (const id of ['diffOut', 'diffExportOut', 'huntOut', 'briefOut', 'netOut', 'baselineOut', 'driftOut', 'coverageOut', 'invOut', 'evOut', 'intelOut', 'intelScanOut', 'iobOut', 'iobEvalOut', 'trainOut', 'linesTrainOut', 'protoScanOut', 'modelStatusOut']) setHtml($(id), '');
  renderScheduleLabelOptions(events.map((d) => d.label));
  $('trainForm').querySelector('button').disabled = !events.length;
  $('linesTrainForm').querySelector('button').disabled = !events.length;
  $('protoTrainForm').querySelector('button').disabled = !prefixes.length;
  $('protoScanForm').querySelector('button').disabled = !prefixes.length;
  setHtml($('protoTrainOut'), '');
  if (!dns.length && !events.length) setHtml($('diffOut'), '<div class="empty">no datasets for this tenant yet - import a DNS baseline CSV or Zeek logs on the Data tab</div>');
  state.datasetLabel = activeLabel;
  if (activeLabel) { try { localStorage.setItem(datasetKey(), activeLabel); } catch { /* storage unavailable */ } }
  state.lastRun = readLastRun(activeLabel);
  book.notes.clear();
  book.views = [];
  book.editor = null;
  book.opener = null;
  feedback.rules = [];
  setHtml($('huntOut'), events.length
    ? '<div class="empty">run all hunts to triage the selected dataset, or open <button type="button" class="link-btn" data-goto="overview">Overview</button> for a guided start</div>'
    : '<div class="empty">no events datasets yet - import Zeek logs or a SIEM export on the Data tab</div>');
  renderDsList(datasets);
  fillIntelDatasets();
  syncDatasetPickers(activeLabel);
  syncDiffSelects('to');
  restoreEventFilters();
  updateContextBar();
  renderOverview();
  loadHuntCatalog();
  loadSuppressions();
  loadThresholds();
  loadFeedback();
  loadBook();
  loadIntel();
  loadIobs();
  loadSchedules();
  loadJobs();
  loadModels();
  if (state.tab === 'diagnostics') loadDiagnostics();
}

function modelDetail(s) {
  if (!s.valid) return s.error || '';
  if (s.kind === 'host') return `${s.samples ?? '?'} hosts, ${s.epochs ?? '?'} epochs`;
  if (s.kind === 'logline') return `${s.samples ?? '?'} lines, vocab ${s.vocab ?? '?'}`;
  return `${(s.classes || []).join(', ')} (${s.samples ?? '?'} samples)`;
}

async function loadModels() {
  const out = $('modelStatusOut');
  if (!state.tenant) { state.models = null; setHtml(out, ''); updateContextBar(); return; }
  const gen = renderGen;
  try {
    const r = await api('/api/models');
    if (gen !== renderGen) return;
    state.models = Array.isArray(r.models) ? r.models : [];
    state.modelsError = false;
    const rows = state.models.map((s) => {
      let status;
      if (!s.exists) status = '<span class="hint">not trained</span>';
      else if (!s.valid) status = '<span class="bad">unreadable</span>';
      else if (s.stale) status = '<span class="warn">stale</span>';
      else status = '<span class="good">trained</span>';
      const trainedOn = s.trainedOn
        ? esc(s.trainedOn) + (s.staleReason ? `<div class="hint">${esc(s.staleReason)}</div>` : '')
        : '<span class="hint">-</span>';
      const saved = s.savedAt ? `<span class="hint" title="${esc(s.savedAt)}">${esc(age(s.savedAt))}</span>` : '<span class="hint">-</span>';
      return `<tr><td><b>${esc(s.label)}</b></td><td>${status}</td><td>${trainedOn}</td><td>${esc(modelDetail(s))}</td><td>${saved}</td></tr>`;
    }).join('');
    setHtml(out, `<div class="ds-scroll"><table><tr><th>model</th><th>status</th><th>trained on</th><th>details</th><th>saved</th></tr>${rows}</table></div>`);
    updateContextBar();
    renderOverview();
  } catch (err) {
    if (gen !== renderGen) return;
    state.models = null;
    state.modelsError = true;
    showError(out, err);
    updateContextBar();
    renderOverview();
  }
}

function renderDsList(dss) {
  if (!dss.length) {
    setHtml($('dsListOut'), '<div class="empty">nothing imported for this tenant yet</div>');
    return;
  }
  setHtml($('dsListOut'), `<div class="ds-scroll"><table><tr><th>label</th><th>kind</th><th class="num">rows</th><th>imported</th><th></th></tr>
    ${dss.map((d) => `<tr><td><b>${esc(d.label)}</b></td><td>${esc(d.kind)}</td><td class="num">${d.row_count.toLocaleString()}</td><td class="hint">${age(d.imported_at)}</td><td><button type="button" class="ds-del" data-label="${esc(d.label)}" aria-label="remove dataset ${esc(d.label)}">remove</button></td></tr>`).join('')}</table></div>`);
  for (const b of $('dsListOut').querySelectorAll('.ds-del')) b.onclick = async () => {
    if (!state.tenant) return;
    const label = b.dataset.label;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing dataset ${label}`);
      return;
    }
    setBusy(b, true);
    try {
      const r = await apiPost('/api/datasets/delete', { tenant: state.tenant, label });
      for (const id of ['diffOut', 'huntOut', 'briefOut', 'netOut', 'baselineOut', 'driftOut', 'invOut', 'coverageOut', 'trainOut', 'linesTrainOut', 'evOut', 'intelOut', 'intelScanOut', 'iobOut', 'iobEvalOut']) setHtml($(id), '');
      await loadTenants();
      syncRoute('replace');
      setHtml($('dsMsg'), `<div class="ok">removed dataset '${esc(r.label)}' (${r.rows.toLocaleString()} rows, kind ${esc(r.kind)})</div>`);
    } catch (err) {
      setBusy(b, false);
      showError($('dsMsg'), err);
    }
  };
}
