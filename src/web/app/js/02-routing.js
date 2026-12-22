// ---------- routing + global context ----------
function readRoute() {
  const p = new URLSearchParams(location.hash.replace(/^#/, ''));
  return { tab: p.get('tab'), tenant: p.get('tenant'), ds: p.get('ds'), sec: p.get('sec') };
}
function routeHash() {
  const p = new URLSearchParams();
  if (state.tab) p.set('tab', state.tab);
  if (state.tenant) p.set('tenant', state.tenant);
  if (state.datasetLabel) p.set('ds', state.datasetLabel);
  if (state.tab === 'data' && state.section) p.set('sec', state.section);
  return `#${p.toString()}`;
}
function syncRoute(mode = 'push') {
  const next = routeHash();
  if (location.hash === next) return;
  if (mode === 'replace') history.replaceState(null, '', next);
  else history.pushState(null, '', next);
}
const DATA_SECTIONS = ['import', 'search', 'models', 'datasets'];
function scrollToDataSection(sec, smooth = false, align = 'start') {
  if (!DATA_SECTIONS.includes(sec)) sec = 'import';
  state.section = sec;
  for (const b of document.querySelectorAll('[data-data-section]')) {
    const on = b.dataset.dataSection === sec;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'true');
    else b.removeAttribute('aria-current');
  }
  const el = document.getElementById(`data-${sec}`);
  if (el) el.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: align });
}
const datasetKey = () => `venatic.dataset.${encodeURIComponent(state.tenant || '')}`;
const filterKey = (scope) => `venatic.filters.${encodeURIComponent(state.tenant || '')}.${encodeURIComponent(state.datasetLabel || '')}.${scope}`;
const lastRunKey = (label) => `venatic.lastRun.${encodeURIComponent(state.tenant || '')}.${encodeURIComponent(label || '')}`;
function readLastRun(label) {
  if (!state.tenant || !label) return null;
  try {
    const v = JSON.parse(localStorage.getItem(lastRunKey(label)) || 'null');
    return v && typeof v === 'object' && v.at ? v : null;
  } catch { return null; }
}
function pickActiveLabel(events, preferred) {
  if (!events.length) return '';
  const route = readRoute();
  const saved = localStorage.getItem(datasetKey());
  const candidates = [preferred, route.tenant === state.tenant ? route.ds : null, saved, events[0].label];
  for (const label of candidates) if (typeof label === 'string' && events.some((d) => d.label === label)) return label;
  return events[0].label;
}
function syncDatasetPickers(label) {
  for (const id of ['huntDs', 'evDs', 'trainDs', 'linesTrainDs', 'intelDs', 'diffTo', 'schedLabel']) {
    const sel = $(id);
    if (sel && [...sel.options].some((o) => o.value === label)) sel.value = label;
  }
}
function selectActiveDataset(label, opts = {}) {
  if (!state.tenant) return;
  if (![...$('huntDs').options].some((o) => o.value === label)) return;
  const prev = state.datasetLabel;
  state.datasetLabel = label;
  try { localStorage.setItem(datasetKey(), label); } catch { /* storage unavailable */ }
  syncDatasetPickers(label);
  if (prev !== label) {
    state.lastRun = readLastRun(label);
    state.running = null;
    clearQueue();
    resetFinding();
    diffPair = null;
    $('diffExport').disabled = true;
    setHtml($('diffExportOut'), '');
    setHtml($('diffOut'), '');
    setHtml($('huntOut'), '<div class="empty">run all hunts to triage the selected dataset, or open <button type="button" class="link-btn" data-goto="overview">Overview</button> for a guided start</div>');
    setHtml($('briefOut'), '');
    corrLoadedKey = '';
    if (state.tab === 'correlation') loadCorrelation(true);
    renderBook();
    renderOverview();
    setHtml($('evOut'), '');
    restoreEventFilters();
    updateContextBar();
    renderOverview();
  }
  if (!opts.silent) syncRoute('push');
}
const EV_FILTER_FIELDS = ['evSrc', 'evDst', 'evPort', 'evProto', 'evAction', 'evApp', 'evRule', 'evUser', 'evFileHash', 'evFrom', 'evTo', 'evQ'];
function saveEventFilters() {
  if (!state.tenant || !state.datasetLabel) return;
  const data = {};
  for (const id of EV_FILTER_FIELDS) { const el = $(id); if (el) data[id] = el.value; }
  try { localStorage.setItem(filterKey('events'), JSON.stringify(data)); } catch { /* storage unavailable */ }
}
function restoreEventFilters() {
  let saved = null;
  if (state.tenant && state.datasetLabel) {
    try { saved = JSON.parse(localStorage.getItem(filterKey('events')) || 'null'); } catch { saved = null; }
  }
  for (const id of EV_FILTER_FIELDS) {
    const el = $(id);
    if (!el) continue;
    el.value = saved && typeof saved[id] === 'string' ? saved[id] : '';
  }
}
function saveQueueFilters() {
  if (!state.tenant || !state.datasetLabel || !$('qSev')) return;
  try {
    localStorage.setItem(filterKey('queue'), JSON.stringify({
      sev: $('qSev').value, det: $('qDet').value, sort: $('qSort').value,
      search: $('qSearch').value, grouped: $('qGroup').checked,
    }));
  } catch { /* storage unavailable */ }
}
function restoreQueueFilters() {
  if (!state.tenant || !state.datasetLabel || !$('qSev')) return;
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(filterKey('queue')) || 'null'); } catch { saved = null; }
  if (!saved) return;
  if (['all', 'high', 'medium', 'low'].includes(saved.sev)) $('qSev').value = saved.sev;
  if (['score', 'subject', 'detector'].includes(saved.sort)) $('qSort').value = saved.sort;
  const det = typeof saved.det === 'string' && saved.det ? saved.det : 'all';
  if (det !== 'all') ensureOption($('qDet'), det);
  $('qDet').value = det;
  $('qSearch').value = typeof saved.search === 'string' ? saved.search : '';
  $('qGroup').checked = saved.grouped !== false;
}
