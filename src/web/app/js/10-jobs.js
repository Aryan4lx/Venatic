// ---------- background jobs ----------
const JOB_ACTIVE = new Set(['queued', 'running']);
const jobs = { rows: [], timer: null, tenant: '', limit: 30, offset: 0, total: 0 };
function jobKindLabel(kind) {
  return ({ import: 'import', import_preview: 'preview', ml_train: 'host model', ml_lines_train: 'log-line model', ml_proto_train: 'protocol model', run_all: 'run all hunts', schedule: 'schedule run' })[kind] || kind;
}
function jobStatusHtml(j) {
  const pct = Math.max(0, Math.min(100, Number(j.progress) || 0));
  const cls = j.status === 'ok' ? 'ok' : j.status === 'error' || j.status === 'timeout' ? 'bad' : j.status === 'cancelled' ? 'warn' : '';
  const detail = j.error && j.error !== j.message ? `${j.message || ''} - ${j.error}` : (j.message || '');
  return `<span class="bar job" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100" aria-label="job ${j.id} progress"><i style="width:${pct}%"></i></span> ${pct}% <span class="${cls}">${esc(j.status)}</span>${detail ? ` <span class="hint">${esc(detail)}</span>` : ''}`;
}
function jobFailure(j) {
  return new Error(j.error || `${jobKindLabel(j.kind)} job #${j.id} ${j.status}: ${j.message || 'no detail'}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function pollJob(id, tenant, onUpdate) {
  let job = await api('/api/job', { id, tenant });
  for (;;) {
    if (onUpdate) onUpdate(job);
    if (!JOB_ACTIVE.has(job.status)) return job;
    await sleep(500);
    job = await api('/api/job', { id, tenant });
  }
}
async function trackJob(job, out, tenant = state.tenant) {
  const gen = renderGen;
  let cur = job;
  const draw = () => {
    if (gen !== renderGen) return;
    const cancel = JOB_ACTIVE.has(cur.status)
      ? ` <button type="button" class="job-cancel" data-id="${cur.id}" aria-label="cancel job ${cur.id}">cancel</button>`
      : '';
    setHtml(out, `<div class="jobline">job #${cur.id} ${esc(jobKindLabel(cur.kind))}: ${jobStatusHtml(cur)}${cancel}</div>`);
    const b = out.querySelector('.job-cancel');
    if (b) b.onclick = async () => {
      b.disabled = true;
      try { await apiPost('/api/jobs/cancel', { tenant, id: cur.id }); }
      catch (err) { showError(out, err); }
    };
  };
  draw();
  while (JOB_ACTIVE.has(cur.status) && gen === renderGen) {
    await sleep(500);
    cur = await api('/api/job', { id: cur.id, tenant });
    draw();
  }
  if (state.tab === 'schedules') void loadJobs();
  return cur;
}
function renderJobs() {
  const out = $('jobsOut');
  if (!out) return;
  if (!state.tenant) { setHtml(out, '<div class="empty">select a tenant to see background jobs</div>'); return; }
  const rows = jobs.rows || [];
  if (!rows.length) { setHtml(out, '<div class="empty">no background jobs for this tenant yet</div>'); return; }
  const pager = jobs.total > jobs.limit || jobs.offset > 0
    ? `<div class="pager"><button type="button" class="jobs-page" data-offset="${Math.max(0, jobs.offset - jobs.limit)}" ${jobs.offset <= 0 ? 'disabled' : ''}>previous</button><span class="hint">rows ${jobs.offset + 1}-${jobs.offset + rows.length} of ${jobs.total}</span><button type="button" class="jobs-page" data-offset="${jobs.offset + jobs.limit}" ${jobs.offset + rows.length >= jobs.total ? 'disabled' : ''}>next</button></div>`
    : '';
  setHtml(out, `<div class="book-scroll"><table><tr><th class="num">#</th><th>job</th><th>target</th><th>status</th><th>created</th><th></th></tr>
    ${rows.map((j) => {
      const target = j.refId ? `#${j.refId}` : j.kind === 'run_all' ? 'all hunts' : '-';
      const actions = [];
      if (JOB_ACTIVE.has(j.status)) actions.push(`<button type="button" class="job-cancel" data-id="${j.id}" aria-label="cancel job ${j.id}">cancel</button>`);
      else if (j.status !== 'ok') actions.push(`<button type="button" class="job-retry" data-id="${j.id}" aria-label="retry job ${j.id}">retry</button>`);
      return `<tr><td class="num">${j.id}</td><td>${esc(jobKindLabel(j.kind))}</td><td>${esc(target)}</td><td>${jobStatusHtml(j)}</td><td class="hint">${esc(j.createdAt)}</td><td>${actions.join(' ')}</td></tr>`;
    }).join('')}</table></div>${pager}`);
  for (const b of out.querySelectorAll('.jobs-page')) b.onclick = async () => {
    setBusy(b, true);
    await loadJobs(Number(b.dataset.offset));
  };
  for (const b of out.querySelectorAll('.job-cancel')) b.onclick = async () => {
    if (!state.tenant) return;
    setBusy(b, true);
    try { await apiPost('/api/jobs/cancel', { tenant: state.tenant, id: Number(b.dataset.id) }); await loadJobs(); }
    catch (err) { showError($('jobsMsg'), err); }
  };
  for (const b of out.querySelectorAll('.job-retry')) b.onclick = async () => {
    if (!state.tenant) return;
    setBusy(b, true);
    try { await apiPost('/api/jobs/retry', { tenant: state.tenant, id: Number(b.dataset.id) }); await loadJobs(); }
    catch (err) { showError($('jobsMsg'), err); }
  };
}
async function loadJobs(offset = jobs.offset) {
  if (jobs.timer) { clearTimeout(jobs.timer); jobs.timer = null; }
  const out = $('jobsOut');
  if (!out) return;
  if (!state.tenant) { jobs.rows = []; jobs.total = 0; jobs.offset = 0; jobs.tenant = ''; renderJobs(); return; }
  const gen = renderGen;
  const tenant = state.tenant;
  const tenantChanged = jobs.tenant !== tenant;
  if (tenantChanged) { jobs.tenant = tenant; jobs.rows = []; jobs.total = 0; jobs.offset = 0; renderJobs(); }
  const wantOffset = tenantChanged ? 0 : offset;
  try {
    const page = await api('/api/jobs', { limit: jobs.limit, offset: wantOffset });
    if (gen !== renderGen || tenant !== state.tenant) return;
    jobs.rows = page.rows;
    jobs.total = page.total;
    jobs.limit = page.limit;
    jobs.offset = page.offset;
    renderJobs();
    if (state.tab === 'schedules' && page.rows.some((j) => JOB_ACTIVE.has(j.status))) jobs.timer = setTimeout(() => { void loadJobs(); }, 1000);
  } catch (err) { if (gen === renderGen) showError($('jobsMsg'), err); }
}
$('refreshJobs').onclick = () => { setHtml($('jobsMsg'), ''); void loadJobs(); };
