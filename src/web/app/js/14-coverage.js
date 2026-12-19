// ---------- coverage audit ----------
const COV_FINDING_LABELS = {
  'dns-dark': 'DNS-dark range', 'narrow-coverage': 'narrow coverage',
  'range-funnel': 'egress funnel', 'bypasser': 'funnel bypasser', 'dark-hop': 'dark hop',
  'undeclared-ip': 'undeclared host', 'declared-never-seen': 'declared, never seen', 'server-never-serving': 'server never served',
};
function findingTable(rows) {
  if (!rows.length) return '<div class="empty">none</div>';
  return `<table><tr><th>score</th><th>kind</th><th>subject</th><th>detail</th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(COV_FINDING_LABELS[r.kind] ?? r.kind)}</td>
      <td><b>${esc(r.subject ?? r.ip ?? r.range ?? '-')}</b></td><td class="hint">${esc(r.detail)}</td></tr>`).join('')}</table>`;
}

function renderCoverageMatrix(p) {
  if (!p) return '';
  if (p.note) return `<h2>Coverage matrix</h2><div class="empty">${esc(p.note)}</div>`;
  const flagged = new Set(p.findings.map((f) => f.range));
  return `<h2>Coverage matrix (${p.matrix.length})</h2>
    <p class="hint">what each internal range looks like across every imported source; dimmed rows carry blind-spot findings below.</p>
    <table><tr><th>range</th><th>origin</th><th>capabilities</th><th class="num">hosts</th><th class="num">conns</th><th>seen by</th></tr>
    ${p.matrix.map((r) => `<tr${flagged.has(r.range) ? ' style="opacity:.55"' : ''}>
      <td><b>${esc(r.range)}</b></td><td class="hint">${esc(r.origin)}</td>
      <td>${r.capabilities.map((c) => `<span class="cap">${esc(c)}</span>`).join('')}</td>
      <td class="num">${r.hosts}</td><td class="num">${r.conns}</td>
      <td class="hint">${esc(r.datasets.join(', '))}</td></tr>`).join('')}</table>
    <h2>Blind-spot findings (${p.findings.length})</h2>${findingTable(p.findings)}`;
}

function renderChokepoints(p) {
  if (!p) return '';
  if (p.note) return `<h2>Egress chokepoints</h2><div class="empty">${esc(p.note)}</div>`;
  const fun = (r) => (r.funnelHop ? `${esc(r.funnelHop)} (${Math.round(r.funnelRatio * 100)}%)` : '-');
  return `<h2>Egress paths per range</h2>
    <p class="hint">how each range reaches the outside: directly, or through an inferred proxy/NAT hop. A range funneled through one hop means losing that box takes the visibility with it.</p>
    <table><tr><th>range</th><th class="num">ext hosts</th><th class="num">direct</th><th class="num">via hop</th><th class="num">no egress seen</th><th>funnel</th></tr>
    ${p.ranges.map((r) => `<tr><td><b>${esc(r.range)}</b></td><td class="num">${r.extHosts}</td><td class="num">${r.direct}</td>
      <td class="num">${r.viaHop}</td><td class="num">${r.noEgressSeen}</td><td class="hint">${fun(r)}</td></tr>`).join('')}</table>
    <h2>Inferred hops (${p.hops.length})</h2>
    ${p.hops.length ? `<table><tr><th>ip</th><th>kind</th><th class="num">clients</th><th class="num">ext targets</th></tr>
      ${p.hops.map((h) => `<tr><td><b>${esc(h.ip)}</b></td><td>${esc(h.kind)}</td><td class="num">${h.clients}</td><td class="num">${h.extTargets}</td></tr>`).join('')}</table>
      <p class="hint">heuristic gates (proxy-port fan-in, NAT-style fan-out) - likely path, not proven routing; verify before acting.</p>` : '<div class="empty">no proxy/NAT hop inferred</div>'}
    ${p.resolverHops.length ? `<p class="hint">DNS-resolver-shaped hubs excluded from funnel analysis: ${p.resolverHops.map(esc).join(', ')}</p>` : ''}
    <h2>Chokepoint findings (${p.findings.length})</h2>${findingTable(p.findings)}`;
}

function renderReconciliation(p) {
  if (!p) return '';
  if (p.note) return `<h2>Inventory reconciliation</h2><div class="empty">${esc(p.note)}</div>`;
  const s = p.summary;
  return `<h2>Inventory reconciliation</h2>
    <p class="hint">declared assets (imported .xlsx) vs observed traffic and Zeek assets: unknown devices, dead inventory rows, servers that never served.</p>
    <div class="chips">
      <div class="chip"><b>${s.hosts}</b><small>host assets</small></div>
      <div class="chip"><b>${s.ranges}</b><small>range assets</small></div>
      <div class="chip"><b>${s.nameOnly}</b><small>name-only</small></div>
      <div class="chip"><b>${s.observedIps}</b><small>observed ips</small></div>
      <div class="chip"><b>${s.undeclared}</b><small>undeclared</small></div>
    </div>
    <h2>Reconciliation findings (${p.findings.length})</h2>${findingTable(p.findings)}`;
}

function renderAssets(a) {
  if (!a.assets.length) return '<h2>Stored assets</h2><div class="empty">no inventory imported yet - the audit runs on auto-derived ranges alone</div>';
  const shown = a.assets.slice(0, 50);
  return `<h2>Stored assets (${a.assets.length})</h2>${a.assets.length > shown.length ? `<span class="hint">showing first ${shown.length}</span>` : ''}
    <table><tr><th>kind</th><th>name</th><th>ip / cidr</th><th>site</th><th>role</th><th>owner</th></tr>
    ${shown.map((r) => `<tr><td>${esc(r.kind)}</td><td>${esc(r.name ?? '-')}</td>
      <td>${esc(r.ip ?? r.cidr ?? '-')}</td><td class="hint">${esc(r.site ?? '-')}</td>
      <td class="hint">${esc(r.role ?? '-')}</td><td class="hint">${esc(r.owner ?? '-')}</td></tr>`).join('')}</table>`;
}

async function runCoverage() {
  const out = $('coverageOut');
  if (!state.tenant) return;
  const gen = renderGen;
  setBusy($('runCoverage'), true);
  out.innerHTML = '<div class="empty">auditing...</div>';
  try {
    // allSettled: a tenant with no events data yet fails all three hunts with the same honest message
    const settled = await Promise.allSettled(['coverage', 'chokepoints', 'inventory'].map((n) => api('/api/hunt', { hunt: n })));
    if (gen !== renderGen) { if (out.querySelector('.empty') && out.children.length === 1) out.innerHTML = ''; return; }
    const vals = settled.map((s) => (s.status === 'fulfilled' ? s.value : null));
    const errs = [...new Set(settled.filter((s) => s.status === 'rejected').map((s) => s.reason?.message ?? 'failed'))];
    const assets = await api('/api/assets');
    if (gen !== renderGen) return;
    const hidden = vals.reduce((n, v) => n + (v && v.suppressed ? v.suppressed : 0), 0);
    const hiddenBelow = vals.reduce((n, v) => n + (v && v.belowThreshold ? v.belowThreshold : 0), 0);
    setHtml(out, `
      ${errs.length ? `<div class="error">${esc(errs.join('; '))}</div>` : ''}
      ${hidden ? `<div class="meta">${hidden} finding(s) hidden by the tenant suppression rules</div>` : ''}
      ${hiddenBelow ? `<div class="meta">${hiddenBelow} finding(s) hidden below severity thresholds</div>` : ''}
      ${renderCoverageMatrix(vals[0])}
      ${renderChokepoints(vals[1])}
      ${renderReconciliation(vals[2])}
      ${renderAssets(assets)}`);
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runCoverage'), false); }
}

$('runCoverage').onclick = runCoverage;
$('invForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('invOut');
  if (!state.tenant) return;
  const path = $('invPath').value.trim();
  if (!path) return;
  try {
    const r = await apiPost('/api/import-inventory', { tenant: state.tenant, path, replace: $('invReplace').checked });
    setHtml(out, `<div class="meta">imported: ${r.added} added, ${r.updated} updated, ${r.skipped} skipped</div>${r.note ? `<div class="hint">${esc(r.note)}</div>` : ''}`);
    await runCoverage();
  } catch (err) { showError(out, err); }
};
