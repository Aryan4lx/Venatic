// ---------- intel ----------
function intelRowsHtml(hits) {
  return `<div class="supp-scroll"><table><tr><th>indicator</th><th>kind</th><th>matched</th><th>via</th><th class="num">rows</th><th class="num">first</th><th class="num">last</th><th>clients</th><th>note</th></tr>
    ${hits.map((h) => `<tr><td><code>${esc(h.indicator)}</code></td><td>${esc(h.kind)}</td><td><b>${esc(h.matched)}</b></td><td>${esc(h.via)}</td><td class="num">${h.count}</td><td class="num">${fmtStamp(h.firstTs)}</td><td class="num">${fmtStamp(h.lastTs)}</td><td class="hint">${esc((h.clients ?? []).join(', ') || '-')}</td><td class="hint">${esc(h.note || '-')}</td></tr>`).join('')}</table></div>`;
}
function renderIntelHits(hits) {
  if (!hits?.length) return '';
  return huntSection(`Known-bad indicator hits (${hits.length})`, `
    <p class="hint">traffic and DNS names matching this tenant's intel indicators: hostnames match exact and subdomains, IPs/CIDRs match source, destination and DNS answer records, SHA-256 hashes match file_hash (T1071 / T1583). Verify shared infrastructure before escalating.</p>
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

// ---------- behavior indicators (IOB) ----------
let iobRows = [];
let iobEditId = null;
function resetIobForm() {
  iobEditId = null;
  $('iobForm').reset();
  $('iobEnabled').checked = true;
  $('iobSave').textContent = 'Add behavior indicator';
  $('iobCancel').hidden = true;
}
function renderIobList(iobs) {
  iobRows = iobs;
  if (iobEditId !== null && !iobs.some((r) => r.id === iobEditId)) resetIobForm();
  const out = $('iobListOut');
  if (!iobs.length) {
    setHtml(out, '<div class="empty">no behavior indicators for this tenant yet</div>');
    return;
  }
  setHtml(out, `<h2>Active behavior indicators (${iobs.length})</h2>
    <div class="supp-scroll"><table><tr><th class="num">#</th><th>name</th><th>hunt</th><th>params</th><th class="num">min score</th><th>enabled</th><th>updated</th><th></th></tr>
    ${iobs.map((r) => `<tr><td class="num">${r.id}</td><td><b>${esc(r.name)}</b><div class="hint">${esc(r.description)}${r.references.length ? ` [${esc(r.references.join(', '))}]` : ''}</div></td><td>${esc(r.hunt)}</td><td>${Object.keys(r.params).length ? `<code>${esc(JSON.stringify(r.params))}</code>` : '<span class="hint">defaults</span>'}</td><td class="num">${r.minScore ?? '-'}</td><td>${r.enabled ? 'yes' : 'no'}</td><td class="hint">${esc(r.updatedAt)}</td><td><button type="button" class="iob-edit" data-id="${r.id}" aria-label="edit behavior indicator ${esc(r.name)}">edit</button> <button type="button" class="iob-del" data-id="${r.id}" aria-label="remove behavior indicator ${esc(r.name)}">remove</button></td></tr>`).join('')}</table></div>`);
  for (const b of out.querySelectorAll('.iob-edit')) b.onclick = () => {
    const r = iobRows.find((x) => x.id === Number(b.dataset.id));
    if (!r) return;
    iobEditId = r.id;
    $('iobName').value = r.name;
    $('iobHunt').value = r.hunt;
    $('iobParams').value = Object.keys(r.params).length ? JSON.stringify(r.params) : '';
    $('iobMinScore').value = r.minScore ?? '';
    $('iobDescription').value = r.description;
    $('iobRefs').value = r.references.join(', ');
    $('iobEnabled').checked = r.enabled;
    $('iobSave').textContent = 'Save changes';
    $('iobCancel').hidden = false;
    $('iobForm').scrollIntoView({ block: 'start' });
    $('iobName').focus();
  };
  for (const b of out.querySelectorAll('.iob-del')) b.onclick = async () => {
    if (!state.tenant) return;
    const r = iobRows.find((x) => x.id === Number(b.dataset.id));
    if (!r) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing behavior indicator ${r.name}`);
      return;
    }
    setBusy(b, true);
    try {
      await apiPost('/api/iobs/delete', { tenant: state.tenant, id: r.id });
      if (iobEditId === r.id) resetIobForm();
      setHtml($('iobOut'), `<div class="ok">behavior indicator #${r.id} removed: ${esc(r.name)}</div>`);
      await loadIobs();
      if ($('iobDs').value && $('iobEvalOut').children.length) await runIobEval();
    } catch (err) {
      setBusy(b, false);
      showError($('iobOut'), err);
    }
  };
}
async function loadIobs() {
  if (!state.tenant) return;
  const gen = renderGen;
  try {
    const r = await api('/api/iobs');
    if (gen !== renderGen) return;
    renderIobList(r.iobs ?? []);
  } catch (err) { if (gen === renderGen) showError($('iobOut'), err); }
}
async function runIobEval() {
  const out = $('iobEvalOut');
  if (!state.tenant) return;
  const label = $('iobDs').value;
  if (!label) { showError(out, new Error('no event dataset to evaluate - import an events dataset first')); return; }
  const gen = renderGen;
  setBusy($('runIobEval'), true);
  setHtml(out, '<div class="empty">evaluating behavior indicators...</div>');
  try {
    const r = await apiPost('/api/iobs/evaluate', { tenant: state.tenant, label });
    if (gen !== renderGen) return;
    const results = r.results ?? [];
    const findings = r.findings ?? [];
    const belowMin = results.reduce((n, x) => n + (x.counts?.belowMinScore ?? 0), 0);
    const meta = `<div class="meta">${results.length} indicator(s) evaluated against ${esc(r.dataset.label)} (${r.dataset.row_count.toLocaleString()} rows) at ${esc(r.generatedAt)}: ${findings.length} matching finding(s)${belowMin ? `, ${belowMin} dropped below min score` : ''}</div>`;
    const summary = results.length ? `<div class="supp-scroll"><table><tr><th>indicator</th><th>hunt</th><th class="num">findings</th><th class="num">below min score</th><th class="num">suppressed</th><th class="num">below threshold</th><th>error</th></tr>
      ${results.map((x) => `<tr><td><b>${esc(x.iob.name)}</b></td><td>${esc(x.iob.hunt)}</td><td class="num">${x.counts.findings}</td><td class="num">${x.counts.belowMinScore}</td><td class="num">${x.counts.suppressed}</td><td class="num">${x.counts.belowThreshold}</td><td class="hint">${x.error ? `<span class="error">${esc(x.error)}</span>` : '-'}</td></tr>`).join('')}</table></div>` : '<div class="empty">no enabled behavior indicators for this tenant - add one above</div>';
    const list = findings.length ? `<h2>Matching findings (${findings.length})</h2><div class="supp-scroll"><table><tr><th>hunt</th><th>subject</th><th class="num">score</th><th>behavior indicators</th></tr>
      ${findings.map((f) => `<tr><td>${esc(f.hunt)}</td><td>${esc(f.subject)}</td><td class="num">${f.score}</td><td>${f.iobs.map((t) => esc(t.name)).join(', ')}</td></tr>`).join('')}</table></div>` : '';
    setHtml(out, `${meta}${summary}${list}`);
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runIobEval'), false); }
}
$('iobForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('iobOut');
  if (!state.tenant) return;
  let params = {};
  const paramsRaw = $('iobParams').value.trim();
  if (paramsRaw) {
    try { params = JSON.parse(paramsRaw); } catch { showError(out, new Error('params must be a valid JSON object, e.g. {"min-conns": 10}')); return; }
    if (!params || typeof params !== 'object' || Array.isArray(params)) { showError(out, new Error('params must be a JSON object')); return; }
  }
  const minRaw = $('iobMinScore').value.trim();
  const editing = iobEditId !== null;
  const body = {
    tenant: state.tenant,
    name: $('iobName').value.trim(),
    hunt: $('iobHunt').value,
    params,
    minScore: minRaw === '' ? null : Number(minRaw),
    description: $('iobDescription').value.trim(),
    references: $('iobRefs').value.split(',').map((s) => s.trim()).filter(Boolean),
    enabled: $('iobEnabled').checked,
  };
  if (editing) body.id = iobEditId;
  setBusy($('iobSave'), true);
  try {
    const r = await apiPost('/api/iobs', body);
    resetIobForm();
    setHtml(out, `<div class="ok">behavior indicator #${r.iob.id} ${editing ? 'updated' : 'added'}: ${esc(r.iob.name)}</div>`);
    await loadIobs();
    if ($('iobDs').value && $('iobEvalOut').children.length) await runIobEval();
  } catch (err) { showError(out, err); }
  finally { setBusy($('iobSave'), false); }
};
$('iobCancel').onclick = () => { resetIobForm(); setHtml($('iobOut'), ''); };
$('runIobEval').onclick = runIobEval;
$('refreshIob').onclick = async () => {
  await loadIobs();
  if ($('iobDs').value && $('iobEvalOut').children.length) await runIobEval();
};
$('iobExportBtn').onclick = async () => {
  if (!state.tenant) return;
  const out = $('iobOut');
  setBusy($('iobExportBtn'), true);
  try {
    const bundle = await apiPost('/api/iobs/export', { tenant: state.tenant });
    const blob = new Blob([JSON.stringify(bundle, null, 2) + '\n'], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${String(state.tenant).replace(/[^a-z0-9._-]+/gi, '-')}-iobs.stix.json`;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setHtml(out, `<div class="ok">STIX bundle exported: ${bundle.objects.length} object(s)</div>`);
  } catch (err) { showError(out, err); }
  finally { setBusy($('iobExportBtn'), false); }
};
$('iobImportBtn').onclick = () => $('iobImportFile').click();
$('iobImportFile').onchange = async () => {
  const input = $('iobImportFile');
  const file = input.files && input.files[0];
  if (!file || !state.tenant) return;
  const out = $('iobOut');
  setBusy($('iobImportBtn'), true);
  try {
    const text = await file.text();
    let doc;
    try { doc = JSON.parse(text); } catch { throw new Error('STIX file is not valid JSON'); }
    const r = await apiPost('/api/iobs/import', { tenant: state.tenant, doc });
    await loadIobs();
    const errors = Array.isArray(r.errors) && r.errors.length ? `<ul>${r.errors.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : '';
    setHtml(out, `<div class="ok">STIX IOB import: ${r.added} added, ${r.updated} updated, ${r.skipped} skipped${errors}</div>`);
  } catch (err) { showError(out, err); }
  finally { setBusy($('iobImportBtn'), false); input.value = ''; }
};

