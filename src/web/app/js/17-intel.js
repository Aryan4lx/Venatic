// ---------- intel ----------
function intelRowsHtml(hits) {
  return `<div class="supp-scroll"><table><tr><th>indicator</th><th>kind</th><th>matched</th><th>via</th><th class="num">rows</th><th class="num">first</th><th class="num">last</th><th>clients</th><th>note</th></tr>
    ${hits.map((h) => `<tr><td><code>${esc(h.indicator)}</code></td><td>${esc(h.kind)}</td><td><b>${esc(h.matched)}</b></td><td>${esc(h.via)}</td><td class="num">${h.count}</td><td class="num">${fmtStamp(h.firstTs)}</td><td class="num">${fmtStamp(h.lastTs)}</td><td class="hint">${esc((h.clients ?? []).join(', ') || '-')}</td><td class="hint">${esc(h.note || '-')}</td></tr>`).join('')}</table></div>`;
}
function renderIntelHits(hits) {
  if (!hits?.length) return '';
  return huntSection(`Known-bad indicator hits (${hits.length})`, `
    <p class="hint">traffic and DNS names matching this tenant's intel indicators: hostnames match exact and subdomains, IPs/CIDRs match source, destination and DNS answer records (T1071 / T1583). Verify shared infrastructure before escalating.</p>
    ${intelRowsHtml(hits)}`);
}
function renderIntelList(indicators) {
  const out = $('intelListOut');
  if (!indicators.length) {
    setHtml(out, '<div class="empty">no intel indicators for this tenant yet</div>');
    return;
  }
  setHtml(out, `<h2>Active indicators (${indicators.length})</h2>
    <div class="supp-scroll"><table><tr><th class="num">#</th><th>kind</th><th>indicator</th><th>note</th><th>created</th><th></th></tr>
    ${indicators.map((r) => `<tr><td class="num">${r.id}</td><td>${esc(r.kind)}</td><td><code>${esc(r.value)}</code></td><td class="hint">${esc(r.note || '-')}</td><td class="hint">${esc(r.createdAt)}</td><td><button type="button" class="intel-del" data-id="${r.id}" aria-label="remove indicator ${esc(r.value)}">remove</button></td></tr>`).join('')}</table></div>`);
  for (const b of out.querySelectorAll('.intel-del')) b.onclick = async () => {
    if (!state.tenant) return;
    try {
      await apiPost('/api/intel/delete', { tenant: state.tenant, id: Number(b.dataset.id) });
      await loadIntel();
    } catch (err) { showError($('intelOut'), err); }
  };
}
function fillIntelDatasets() {
  const ds = state.datasets.filter((d) => d.kind === 'events' || d.kind === 'dns');
  const sel = $('intelDs');
  const keep = sel.value;
  setHtml(sel, '');
  for (const d of ds) {
    const o = document.createElement('option');
    o.value = d.label;
    o.textContent = `${d.label} (${d.kind}, ${d.row_count.toLocaleString()} rows)`;
    sel.appendChild(o);
  }
  sel.disabled = ds.length === 0;
  if (!ds.length) {
    const o = document.createElement('option');
    o.textContent = 'none available';
    sel.appendChild(o);
  } else if (ds.some((d) => d.label === keep)) sel.value = keep;
  else sel.value = (ds.find((d) => d.kind === 'events') ?? ds[0]).label;
}
async function loadIntel() {
  if (!state.tenant) return;
  const gen = renderGen;
  try {
    const indicators = await api('/api/intel');
    if (gen !== renderGen) return;
    renderIntelList(indicators);
  } catch (err) { if (gen === renderGen) showError($('intelOut'), err); }
}
async function runIntel() {
  const out = $('intelScanOut');
  if (!state.tenant) return;
  const label = $('intelDs').value;
  if (!label) { showError(out, new Error('no dataset to scan - import a DNS baseline or events dataset first')); return; }
  const gen = renderGen;
  setBusy($('runIntel'), true);
  out.innerHTML = '<div class="empty">scanning...</div>';
  try {
    const r = await api('/api/hunt', { hunt: 'intel', label });
    if (gen !== renderGen) return;
    const hits = r.findings ?? [];
    const suppressed = r.suppressed ? `<div class="meta">${r.suppressed} finding(s) hidden by the tenant suppression rules</div>` : '';
    const below = r.belowThreshold ? `<div class="meta">${r.belowThreshold} finding(s) hidden below severity thresholds</div>` : '';
    if (!r.indicatorCount) setHtml(out, '<div class="empty">no intel indicators for this tenant yet - add one above</div>');
    else if (!hits.length) setHtml(out, `${suppressed}${below}<div class="empty">no matches across ${r.indicatorCount} indicator(s) in ${esc(label)}</div>`);
    else setHtml(out, `<div class="meta">${hits.length} hit(s) across ${r.indicatorCount} indicator(s) in ${esc(label)}</div>${suppressed}${below}${intelRowsHtml(hits)}`);
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runIntel'), false); }
}
$('intelForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('intelOut');
  if (!state.tenant) return;
  const value = $('intelValue').value.trim();
  const kind = $('intelKind').value;
  const note = $('intelNote').value.trim();
  try {
    const body = { tenant: state.tenant, value, note };
    if (kind) body.kind = kind;
    const r = await apiPost('/api/intel', body);
    $('intelValue').value = '';
    $('intelNote').value = '';
    setHtml(out, `<div class="ok">indicator #${r.indicator.id} added: ${esc(r.indicator.kind)} ${esc(r.indicator.value)}</div>`);
    await loadIntel();
    if ($('intelDs').value) await runIntel();
  } catch (err) { showError(out, err); }
};
$('runIntel').onclick = runIntel;
$('refreshIntel').onclick = () => { loadIntel(); if ($('intelDs').value) runIntel(); };
