'use strict';
const $ = (id) => document.getElementById(id);
const state = { tenant: null, tenants: [], datasets: [], datasetLabel: '', tab: 'hunts', section: 'import', models: null, lastRun: null, running: null, huntCatalog: [], contracts: null };
const WORKSPACES = {
  triage: { views: ['hunts', 'finding'], defaultTab: 'hunts' },
  investigate: { views: ['events', 'correlation', 'net', 'diff', 'book'], defaultTab: 'events' },
  environment: { views: ['baseline', 'coverage', 'intel', 'allow'], defaultTab: 'baseline' },
  operations: { views: ['data', 'schedules', 'diagnostics'], defaultTab: 'data' },
};
const workspaceLast = {};
function workspaceForTab(tab) {
  for (const [ws, cfg] of Object.entries(WORKSPACES)) {
    if (cfg.views.includes(tab)) return ws;
  }
  return 'overview';
}
const TAB_NAMES = new Set(['overview', ...[...document.querySelectorAll('.tab')].map((b) => b.dataset.tab)]);
// generation token: switching tenant/dataset invalidates in-flight renders from the old scope
let renderGen = 0;
let diffPair = null;

function applyHuntCatalog(catalog) {
  if (!Array.isArray(catalog) || !catalog.length) return;
  state.huntCatalog = catalog;
  const fill = (sel, opts = {}) => {
    if (!sel) return;
    const cur = sel.value;
    const rows = catalog.filter((h) => (!opts.scoredOnly || h.supportsThresholds) && !(opts.exclude ?? []).includes(h.id));
    const all = opts.all ? '<option value="*">all hunts (*)</option>' : '';
    setHtml(sel, all + rows.map((h) => `<option value="${esc(h.id)}" title="${esc(h.label)} - ${esc(h.purpose)}">${esc(h.id)}</option>`).join(''));
    if ([...sel.options].some((o) => o.value === cur)) sel.value = cur;
  };
  fill($('suppHunt'), { all: true });
  fill($('fbHunt'), { all: true });
  fill($('threshHunt'), { scoredOnly: true });
  fill($('schedHunt'));
  fill($('iobHunt'), { exclude: ['ensemble', 'dns-clusters'] });
}

async function loadHuntCatalog() {
  if (!state.tenant) return;
  try {
    const r = await api('/api/hunt-catalog');
    if (Array.isArray(r.hunts)) applyHuntCatalog(r.hunts);
  } catch { /* selectors stay empty until the catalog is reachable */ }
}

async function loadContracts() {
  const r = await api('/api/contracts');
  state.contracts = r;
  return r;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
// innerHTML assignment without script execution - all dynamic values are esc()'d upstream
function setHtml(el, html) {
  el.replaceChildren(...new DOMParser().parseFromString(html, 'text/html').body.childNodes);
}
async function api(path, params = {}) {
  const qs = new URLSearchParams(Object.entries({ tenant: state.tenant, ...params }).filter(([, v]) => v !== null && v !== undefined)).toString();
  const res = await fetch(qs ? `${path}?${qs}` : path, { headers: tokenHeaders() });
  if (res.status === 401) { promptToken(); throw new Error('dashboard is locked - enter the password to continue'); }
  const body = await res.json();
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}
async function apiPost(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json', ...tokenHeaders() }, body: JSON.stringify(body) });
  if (res.status === 401) { promptToken(); throw new Error('dashboard is locked - enter the password to continue'); }
  const b = await res.json();
  if (!res.ok) throw new Error(b.error || res.statusText);
  return b;
}
function tokenHeaders() {
  const t = sessionStorage.getItem('venatic-token');
  return t ? { 'x-venatic-token': t } : {};
}
function promptToken() {
  $('lock').hidden = false;
  $('lockPw').focus();
}
