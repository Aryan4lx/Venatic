// ---------- schedules ----------
const schedules = { rows: [], expanded: new Set(), history: new Map(), tenant: '' };
function renderScheduleLabelOptions(labels) {
  const sel = $('schedLabel');
  if (!sel) return;
  const cur = sel.value;
  setHtml(sel, '<option value="">latest events dataset</option>' + labels.map((l) => `<option value="${esc(l)}">${esc(l)}</option>`).join(''));
  sel.value = labels.includes(cur) ? cur : '';
}
function scheduleHistoryHtml(s) {
  if (!schedules.expanded.has(s.id)) return '';
  const h = schedules.history.get(s.id);
  let body = '<div class="hint">loading history...</div>';
  if (h && h.error) body = `<div class="bad">${esc(h.error)}</div>`;
  else if (h && h.runs) {
    const total = h.total ?? h.runs.length;
    const limit = h.limit ?? 10;
    const offset = h.offset ?? 0;
    const table = h.runs.length
      ? `<table class="sched-history"><tr><th>run at</th><th>status</th><th>dataset</th><th class="num">findings</th><th>result</th></tr>
        ${h.runs.map((r) => `<tr><td class="hint">${esc(r.runAt)}</td><td><span class="${r.status === 'ok' ? 'ok' : 'bad'}">${esc(r.status)}</span></td><td>${esc(r.dataset || '-')}</td><td class="num">${r.total ?? '-'}</td><td class="hint">${esc(r.message)}</td></tr>`).join('')}</table>`
      : '';
    const pager = total > limit || offset > 0
      ? `<div class="pager"><button type="button" class="sched-hist-page" data-id="${s.id}" data-offset="${Math.max(0, offset - limit)}" ${offset <= 0 ? 'disabled' : ''}>previous</button><span class="hint">rows ${offset + 1}-${offset + h.runs.length} of ${total}</span><button type="button" class="sched-hist-page" data-id="${s.id}" data-offset="${offset + limit}" ${offset + h.runs.length >= total ? 'disabled' : ''}>next</button></div>`
      : '';
    body = !total ? '<div class="hint">no runs recorded yet</div>' : table + pager;
  }
  return `<tr class="sched-history-row" id="sched-hist-${s.id}"><td colspan="5">${body}</td></tr>`;
}
function renderSchedules() {
  const out = $('schedOut');
  updateContextBar();
  if (!out) return;
  if (!schedules.rows.length) {
    setHtml(out, '<div class="empty">no scheduled hunts for this tenant yet - save one above</div>');
    return;
  }
  setHtml(out, `<div class="book-scroll"><table>
    <tr><th>hunt</th><th>dataset</th><th class="num">every</th><th>last result</th><th></th></tr>
    ${schedules.rows.map((s) => {
      const last = s.lastRunAt
        ? `<span class="${s.lastStatus === 'ok' ? 'ok' : 'bad'}">${esc(s.lastStatus === 'ok' ? 'ok' : 'error')}</span> <span class="hint">${esc(s.lastMessage || '')} &middot; ${esc(s.lastRunAt)}</span>`
        : '<span class="hint">never run</span>';
      const open = schedules.expanded.has(s.id);
      return `<tr><td><b>${esc(s.hunt)}</b></td><td>${esc(s.label || '(latest)')}</td><td class="num">${s.everyMinutes}m</td><td>${last}</td><td><button type="button" class="sched-history-btn" data-id="${s.id}" aria-expanded="${open}" aria-controls="sched-hist-${s.id}">history</button> <button type="button" class="sched-run" data-id="${s.id}" aria-label="run schedule ${s.id} ${esc(s.hunt)} now">run now</button> <button type="button" class="sched-del" data-id="${s.id}" data-hunt="${esc(s.hunt)}" aria-label="remove schedule ${s.id} ${esc(s.hunt)}">remove</button></td></tr>${scheduleHistoryHtml(s)}`;
    }).join('')}</table></div>`);
  for (const b of out.querySelectorAll('.sched-hist-page')) b.onclick = async () => {
    if (!state.tenant) return;
    setBusy(b, true);
    await loadScheduleHistory(Number(b.dataset.id), Number(b.dataset.offset));
  };
  for (const b of out.querySelectorAll('.sched-history-btn')) b.onclick = async () => {
    const id = Number(b.dataset.id);
    if (schedules.expanded.has(id)) {
      schedules.expanded.delete(id);
      renderSchedules();
      const btn = $('schedOut')?.querySelector(`.sched-history-btn[data-id="${id}"]`);
      if (btn) btn.focus();
      return;
    }
    schedules.expanded.add(id);
    await loadScheduleHistory(id);
  };
  for (const b of out.querySelectorAll('.sched-run')) b.onclick = async () => {
    if (!state.tenant) return;
    const id = Number(b.dataset.id);
    setBusy(b, true);
    setHtml($('schedMsg'), '<div class="hint">queuing schedule...</div>');
    try {
      const r = await apiPost('/api/schedules/run', { tenant: state.tenant, id });
      const job = await trackJob(r.job, $('schedMsg'));
      setHtml($('schedMsg'), `<div class="${job.status === 'ok' ? 'ok' : 'bad'}">#${id} schedule job #${job.id} ${esc(job.status)}: ${esc(job.error || job.message || '')}</div>`);
      schedules.expanded.add(id);
      schedules.history.delete(id);
      await loadSchedules();
      await loadScheduleHistory(id);
      await loadJobs();
    } catch (err) {
      setBusy(b, false);
      showError($('schedMsg'), err);
    }
  };
  for (const b of out.querySelectorAll('.sched-del')) b.onclick = async () => {
    if (!state.tenant) return;
    const id = Number(b.dataset.id);
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing schedule ${id} ${b.dataset.hunt || ''}`);
      return;
    }
    setBusy(b, true);
    try {
      await apiPost('/api/schedules/delete', { tenant: state.tenant, id });
      schedules.rows = schedules.rows.filter((s) => s.id !== id);
      schedules.expanded.delete(id);
      schedules.history.delete(id);
      renderSchedules();
      setHtml($('schedMsg'), `<div class="ok">schedule #${id} removed</div>`);
    } catch (err) {
      setBusy(b, false);
      showError($('schedMsg'), err);
    }
  };
}
async function loadScheduleHistory(id, offset = 0) {
  if (!state.tenant) return;
  const gen = renderGen;
  schedules.history.set(id, { loading: true });
  renderSchedules();
  try {
    const page = await api('/api/schedule-runs', { scheduleId: id, limit: 10, offset });
    if (gen !== renderGen) return;
    if (!schedules.expanded.has(id)) return;
    schedules.history.set(id, { runs: page.rows, total: page.total, limit: page.limit, offset: page.offset });
  } catch (err) {
    if (gen !== renderGen) return;
    schedules.history.set(id, { error: err instanceof Error ? err.message : String(err) });
  }
  renderSchedules();
  const btn = $('schedOut')?.querySelector(`.sched-history-btn[data-id="${id}"]`);
  if (btn && schedules.expanded.has(id)) btn.focus();
}
const activity = { offset: 0, limit: 25 };
async function loadActivity(offset = 0) {
  const out = $('activityOut');
  if (!out) return;
  setHtml($('activityMsg'), '');
  if (!state.tenant) {
    setHtml(out, '<div class="empty">select a tenant to see local activity</div>');
    return;
  }
  const gen = renderGen;
  activity.offset = offset;
  setHtml(out, '<div class="empty">loading local activity...</div>');
  try {
    const page = await api('/api/activity', { tenant: state.tenant, limit: activity.limit, offset });
    if (gen !== renderGen) return;
    const rows = page.items || [];
    if (!rows.length) {
      setHtml(out, '<div class="empty">no activity recorded yet - imports, hunts and scheduled runs will appear here</div>');
      return;
    }
    const table = `<div class="ds-scroll"><table>
      <tr><th>started</th><th>kind</th><th>name</th><th>dataset</th><th>status</th><th class="num">duration</th><th class="num">rows</th><th class="num">skipped</th><th>message</th></tr>
      ${rows.map((r) => {
        const status = `<span class="${r.status === 'ok' ? 'good' : 'bad'}">${esc(r.status)}</span>`;
        const detail = r.status === 'error' ? (r.error || r.message || 'failed') : (r.message || '');
        const rowCount = r.rows === null || r.rows === undefined ? '-' : esc(r.rows);
        return `<tr><td class="hint" title="${esc(r.startedAt)}">${esc(age(r.startedAt))}</td><td>${esc(r.kind)}</td><td><b>${esc(r.name)}</b></td><td>${esc(r.dataset || '-')}</td><td>${status}</td><td class="num">${esc(r.durationMs)} ms</td><td class="num">${rowCount}</td><td class="num">${esc(r.skipped ?? 0)}</td><td class="hint">${esc(detail)}</td></tr>`;
      }).join('')}
    </table></div>`;
    const total = page.total ?? rows.length;
    const pager = total > page.limit || page.offset > 0
      ? `<div class="pager"><button type="button" class="activity-page" data-offset="${Math.max(0, page.offset - page.limit)}" ${page.offset <= 0 ? 'disabled' : ''}>previous</button><span class="hint">rows ${page.offset + 1}-${page.offset + rows.length} of ${total}</span><button type="button" class="activity-page" data-offset="${page.offset + page.limit}" ${page.offset + rows.length >= total ? 'disabled' : ''}>next</button></div>`
      : '';
    setHtml(out, table + pager);
    for (const b of out.querySelectorAll('.activity-page')) b.onclick = async () => {
      setBusy(b, true);
      await loadActivity(Number(b.dataset.offset));
    };
  } catch (err) {
    if (gen !== renderGen) return;
    showError(out, err);
  }
}
async function loadDiagnostics() {
  const out = $('diagOut');
  if (!out) return;
  void loadActivity(0);
  setHtml($('diagMsg'), '');
  setHtml(out, '<div class="empty">checking database integrity, models and disk usage...</div>');
  try {
    const r = await api('/api/diagnostics');
    const schemaOk = r.schemaVersion === r.expectedSchemaVersion;
    const integrity = r.integrityOk ? '<span class="good">ok</span>' : `<span class="bad">${esc(r.integrity)}</span>`;
    const disk = r.disk || {};
    const st = r.staging || {};
    const c = r.counts || {};
    const modelRows = (r.models || []).map((m) => {
      let status;
      if (!m.exists) status = '<span class="hint">not trained</span>';
      else if (!m.valid) status = '<span class="bad">invalid</span>';
      else if (m.stale) status = '<span class="warn">stale</span>';
      else status = '<span class="good">trained</span>';
      const detail = !m.exists ? '-' : !m.valid ? esc(m.error || 'unreadable') : m.stale ? esc(m.staleReason || 'dataset changed since training') : m.classes?.length ? `classes: ${esc(m.classes.join('/'))}` : m.vocab !== undefined ? `${m.vocab} tokens` : m.samples !== undefined ? `${m.samples} events, ${m.epochs ?? 0} epochs` : '-';
      const trainedOn = m.trainedOn ? esc(m.trainedOn) : '<span class="hint">-</span>';
      const saved = m.savedAt ? `<span class="hint" title="${esc(m.savedAt)}">${esc(age(m.savedAt))}</span>` : '<span class="hint">-</span>';
      return `<tr><td>${esc(m.tenant)}</td><td><b>${esc(m.label)}</b></td><td>${status}</td><td>${trainedOn}</td><td>${detail}</td><td>${saved}</td></tr>`;
    }).join('');
    setHtml(out, `
      <div class="ds-scroll"><table>
        <tr><th>check</th><th>value</th></tr>
        <tr><td>database</td><td>${esc(r.dbPath)}</td></tr>
        <tr><td>schema version</td><td>v${esc(r.schemaVersion)} ${schemaOk ? '<span class="good">matches expected</span>' : `<span class="bad">expected v${esc(r.expectedSchemaVersion)}</span>`}</td></tr>
        <tr><td>SQLite integrity</td><td>${integrity}</td></tr>
        <tr><td>checked at</td><td>${esc(r.checkedAt)}</td></tr>
      </table></div>
      <h2>Data counts</h2>
      <div class="ds-scroll"><table>
        <tr><th>item</th><th class="num">count</th></tr>
        <tr><td>tenants</td><td class="num">${esc(c.tenants)}</td></tr>
        <tr><td>datasets (dns / events / prefixes)</td><td class="num">${esc(c.datasets)} (${esc(c.dnsDatasets)} / ${esc(c.eventsDatasets)} / ${esc(c.prefixesDatasets)})</td></tr>
        <tr><td>events</td><td class="num">${Number(c.events || 0).toLocaleString()}</td></tr>
        <tr><td>hosts</td><td class="num">${Number(c.hosts || 0).toLocaleString()}</td></tr>
        <tr><td>assets</td><td class="num">${Number(c.assets || 0).toLocaleString()}</td></tr>
        <tr><td>schedules / jobs</td><td class="num">${esc(c.schedules)} / ${esc(c.jobs)}</td></tr>
      </table></div>
      <h2>Disk usage</h2>
      <div class="ds-scroll"><table>
        <tr><th>location</th><th class="num">size</th></tr>
        <tr><td>database</td><td class="num">${fmtBytes(disk.databaseBytes)}</td></tr>
        <tr><td>WAL / SHM</td><td class="num">${fmtBytes(disk.walBytes)} / ${fmtBytes(disk.shmBytes)}</td></tr>
        <tr><td>models</td><td class="num">${fmtBytes(disk.modelsBytes)}</td></tr>
        <tr><td>staged uploads (${esc(st.uploads)} uploads, ${esc(st.staleUploads)} stale)</td><td class="num">${fmtBytes(disk.stagingBytes)} (${fmtBytes(st.staleBytes)} stale)</td></tr>
        <tr><td>staging root</td><td><span class="hint">${esc(st.root || '-')}</span></td></tr>
      </table></div>
      <h2>Model inventory</h2>
      ${modelRows
        ? `<div class="ds-scroll"><table><tr><th>tenant</th><th>model</th><th>status</th><th>trained on</th><th>details</th><th>saved</th></tr>${modelRows}</table></div>`
        : '<div class="empty">no tenants or datasets yet</div>'}
    `);
  } catch (err) {
    showError(out, err);
  }
}

async function loadSchedules() {
  const out = $('schedOut');
  if (!out) return;
  if (schedules.tenant !== (state.tenant || '')) {
    schedules.tenant = state.tenant || '';
    schedules.expanded.clear();
    schedules.history.clear();
  }
  if (!state.tenant) { schedules.rows = []; renderSchedules(); renderOverview(); return; }
  const gen = renderGen;
  try {
    const rows = await api('/api/schedules');
    if (gen !== renderGen) return;
    schedules.rows = rows;
    renderSchedules();
    renderOverview();
  } catch (err) { if (gen === renderGen) { showError($('schedMsg'), err); renderOverview(); } }
}
$('refreshSchedules').onclick = () => loadSchedules();
$('refreshDiagnostics').onclick = () => loadDiagnostics();
$('schedForm').onsubmit = async (ev) => {
  ev.preventDefault();
  if (!state.tenant) return;
  const every = Number($('schedEvery').value);
  if (!Number.isInteger(every) || every < 1 || every > 10080) {
    setHtml($('schedMsg'), '<div class="bad">interval must be a whole number of minutes between 1 and 10080</div>');
    $('schedEvery').focus();
    return;
  }
  try {
    const r = await apiPost('/api/schedules', {
      tenant: state.tenant,
      hunt: $('schedHunt').value,
      label: $('schedLabel').value || undefined,
      everyMinutes: every,
    });
    setHtml($('schedMsg'), `<div class="ok">schedule #${r.schedule.id} saved: ${esc(r.schedule.hunt)} every ${r.schedule.everyMinutes}m</div>`);
    await loadSchedules();
  } catch (err) { showError($('schedMsg'), err); }
};
