// ---------- tabs ----------
function showWorkspace(ws) {
  if (ws === 'overview') { showTab('overview'); return; }
  const cfg = WORKSPACES[ws];
  if (!cfg) return;
  showTab(workspaceLast[ws] || cfg.defaultTab);
}
function showTab(name, opts = {}) {
  if (!TAB_NAMES.has(name)) name = 'overview';
  state.tab = name;
  const ws = workspaceForTab(name);
  if (ws !== 'overview') workspaceLast[ws] = name;
  for (const b of document.querySelectorAll('.wstab')) {
    const on = b.dataset.ws === ws;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  }
  const subnav = $('subnav');
  subnav.hidden = ws === 'overview';
  const views = ws === 'overview' ? [] : WORKSPACES[ws].views;
  for (const b of document.querySelectorAll('.tab')) {
    b.hidden = !views.includes(b.dataset.tab);
    const on = b.dataset.tab === name;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
  }
  for (const p of document.querySelectorAll('.tabpane')) p.hidden = p.id !== `tab-${name}`;
  if (name === 'overview') renderOverview();
  if (name === 'finding') renderFindingView();
  if (name === 'correlation') loadCorrelation();
  if (name === 'allow') { loadSuppressions(); loadThresholds(); loadFeedback(); }
  if (name === 'book') loadBook();
  if (name === 'schedules') { loadSchedules(); loadJobs(); }
  if (name === 'diagnostics') loadDiagnostics();
  if (name === 'data') scrollToDataSection(state.section, false, state.section === 'import' ? 'nearest' : 'start');
  syncA11y();
  if (!opts.restoring) syncRoute('push');
}
function fmtBytes(n) {
  if (n === null || n === undefined) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}
function fmtDuration(ms) {
  const h = Math.floor(ms / 3600000), m = Math.floor((ms % 3600000) / 60000), s = Math.floor((ms % 60000) / 1000);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}
function age(iso) {
  const mins = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  if (mins < 60) return `${mins}m ago`;
  if (mins < 1440) return `${Math.round(mins / 60)}h ago`;
  return `${Math.round(mins / 1440)}d ago`;
}
function scoreBar(v) {
  const cls = v >= 70 ? 'hi' : v >= 40 ? 'md' : 'lo';
  return `<span class="bar ${cls}"><i style="width:${Math.min(100, v)}%"></i></span> ${v}`;
}
function dsMeta(d) { return `${esc(d.label)} (${d.row_count.toLocaleString()} rows, imported ${age(d.imported_at)})`; }
function fillSelect(sel, items, pick) {
  setHtml(sel, '');
  if (!items.length) {
    const o = document.createElement('option');
    o.textContent = 'none available';
    sel.appendChild(o);
  }
  for (const d of items) {
    const o = document.createElement('option');
    o.value = d.label;
    o.textContent = `${d.label} - ${d.row_count.toLocaleString()} rows, ${age(d.imported_at)}`;
    sel.appendChild(o);
  }
  sel.disabled = items.length === 0;
  if (pick !== undefined && items.length) sel.value = pick(items);
}
function showError(container, err) {
  setHtml(container, `<div class="error">${esc(err.message || err)}</div>`);
}
function setBusy(btn, on) {
if (!btn) return;
btn.setAttribute('aria-busy', on ? 'true' : 'false');
// disabled also blocks keyboard activation, not just pointer
btn.disabled = on;
}
