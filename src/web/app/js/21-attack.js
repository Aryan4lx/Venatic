// ---------- ATT&CK coverage map ----------
function attackHuntCell(h) {
  const state = h.runnable ? '<span class="good">runnable</span>' : `<span class="bad">not runnable</span> <span class="hint">${esc(h.reason ?? '')}</span>`;
  return `<b>${esc(h.label)}</b> <span class="cap">${esc(h.basis)}</span> ${state}`;
}
function renderAttackCoverage(r) {
  const out = $('attackOut');
  if (!out) return;
  const s = r.summary;
  const statusCell = (t) => {
    if (t.status === 'covered') return '<span class="good">covered</span>';
    if (t.status === 'blind') return '<span class="bad">blind</span>';
    return '<span class="hint">untested</span>';
  };
  const sources = `<h3>Data sources (${r.sources.filter((x) => x.available).length} of ${r.sources.length} available)</h3>
    <table><tr><th>source</th><th>available</th><th>detail</th></tr>
    ${r.sources.map((src) => `<tr><td>${esc(src.label)} <span class="cap">${esc(src.id)}</span></td>
      <td>${src.available ? '<span class="good">yes</span>' : '<span class="bad">no</span>'}</td>
      <td class="hint">${esc(src.detail)}</td></tr>`).join('')}</table>`;
  const techniques = `<h3>Techniques (${r.techniques.length})</h3>
    <table><tr><th>technique</th><th>status</th><th>basis</th><th>detectors</th><th>visibility</th></tr>
    ${r.techniques.map((t) => `<tr>
      <td><b>${esc(t.id)}</b> ${esc(t.name)}<div class="hint">${esc(t.tactics.join(', '))}</div></td>
      <td>${statusCell(t)}</td>
      <td class="hint">${esc(t.basis ?? '-')}</td>
      <td>${t.hunts.length ? t.hunts.map((h) => attackHuntCell(h)).join('<br>') : '<span class="hint">no detector mapped</span>'}</td>
      <td class="hint">${esc(t.reason)}</td></tr>`).join('')}</table>`;
  const supporting = `<h3>Supporting hunts (not counted as technique coverage)</h3>
    <table><tr><th>hunt</th><th>ready</th><th>purpose</th></tr>
    ${r.supportingHunts.map((h) => `<tr><td><b>${esc(h.label)}</b> <span class="cap">${esc(h.id)}</span></td>
      <td>${h.ready ? '<span class="good">ready</span>' : `<span class="hint">${esc(h.reason ?? 'not ready')}</span>`}</td>
      <td class="hint">${esc(h.purpose)}</td></tr>`).join('')}</table>`;
  setHtml(out, `
    <div class="meta">tenant ${esc(r.tenant)} - ${r.dataset ? `dataset ${esc(r.dataset.label)}` : 'no events dataset'} - ATT&amp;CK mapping is dataset-scoped</div>
    <div class="chips">
      <div class="chip"><b>${s.covered}</b><small>covered</small></div>
      <div class="chip"><b>${s.blind}</b><small>blind</small></div>
      <div class="chip"><b>${s.untested}</b><small>untested</small></div>
      <div class="chip"><b>${s.evidence}</b><small>with evidence</small></div>
      <div class="chip"><b>${s.inferenceOnly}</b><small>inference only</small></div>
    </div>
    ${sources}${techniques}${supporting}`);
}
async function runAttackCoverage() {
  const out = $('attackOut');
  if (!out) return;
  if (!state.tenant) { setHtml(out, '<div class="empty">select a tenant first</div>'); return; }
  const gen = renderGen;
  setBusy($('runAttack'), true);
  setHtml(out, '<div class="empty">mapping ATT&amp;CK coverage...</div>');
  try {
    const report = await api('/api/attack-coverage', { label: state.datasetLabel || undefined });
    if (gen !== renderGen) return;
    renderAttackCoverage(report);
  } catch (err) {
    if (gen === renderGen) showError(out, err);
  } finally {
    setBusy($('runAttack'), false);
  }
}
$('runAttack').onclick = runAttackCoverage;
