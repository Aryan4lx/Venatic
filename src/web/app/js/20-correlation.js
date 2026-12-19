// ---------- cross-detector correlation ----------
let corrLoadedKey = '';
function corrBucketLabel(ms) {
  if (ms % 86400000 === 0) return `${ms / 86400000}d`;
  if (ms % 3600000 === 0) return `${ms / 3600000}h`;
  return `${Math.round(ms / 60000)}m`;
}
function corrTime(iso) { return iso ? `${iso.slice(0, 16).replace('T', ' ')} UTC` : '-'; }
function corrEntityHtml(e) {
  const votes = e.votes.map((v) => `<tr><td>${esc(v.hunt)}</td><td>${scoreBar(v.score)}</td>
    <td class="mono">${esc(v.subject)}</td><td class="hint">${esc(v.detail)}</td><td class="hint">${esc(v.detectorVersion)}</td></tr>`).join('');
  const timeline = e.timeline.length
    ? `<details><summary>event activity timeline (${e.timeline.length} ${corrBucketLabel(e.bucketMs)} buckets, ${e.eventCount.toLocaleString()} events)</summary>
      <table><tr><th>bucket start (UTC)</th><th class="num">events</th><th class="num">sent</th><th class="num">received</th></tr>
      ${e.timeline.map((b) => `<tr><td class="mono">${corrTime(b.start)}</td><td class="num">${b.count.toLocaleString()}</td>
        <td class="num">${fmtBytes(b.bytesSent)}</td><td class="num">${fmtBytes(b.bytesRecv)}</td></tr>`).join('')}</table></details>`
    : '<div class="hint">no timed events in this dataset for this entity</div>';
  return `<section class="corr-card">
    <h3><span class="cap">${esc(e.entity.kind)}</span> <span class="mono">${esc(e.entity.value)}</span>
      <span class="meta">${e.detectors.length} independent detectors - ${e.eventCount.toLocaleString()} events - ${corrTime(e.firstSeen)} to ${corrTime(e.lastSeen)}</span></h3>
    <table><tr><th>detector</th><th>score</th><th>subject</th><th>why</th><th>version</th></tr>${votes}</table>
    ${timeline}
  </section>`;
}
function renderCorrelation(r) {
  const out = $('corrOut');
  const notes = (r.notes || []).map((n) => `<div class="hint">${esc(n)}</div>`).join('');
  const meta = `<div class="meta">dataset ${esc(r.dataset.label)} - identity is dataset-scoped (${esc(r.scope)}) - ${r.entities.length} of ${r.totalEntities} entities flagged by at least ${r.minDetectors} detector${r.minDetectors === 1 ? '' : 's'}</div>`;
  if (!r.entities.length) {
    setHtml(out, `${meta}${notes}<div class="empty">no entity was flagged by ${r.minDetectors}+ independent detectors - lower the minimum or run all hunts first</div>`);
    return;
  }
  setHtml(out, `${meta}${notes}${r.entities.map(corrEntityHtml).join('')}`);
}
async function loadCorrelation(force = false) {
  const out = $('corrOut');
  if (!out) return;
  if (!state.tenant || !state.datasetLabel) {
    setHtml(out, '<div class="empty">select a tenant and dataset to correlate findings</div>');
    return;
  }
  const minRaw = Number($('corrMin').value);
  const minDetectors = Number.isInteger(minRaw) && minRaw >= 1 ? minRaw : 2;
  const entity = $('corrEntity').value.trim();
  const key = `${state.tenant}|${state.datasetLabel}|${minDetectors}|${entity}`;
  if (!force && key === corrLoadedKey) return;
  const gen = renderGen;
  const btn = $('corrRefresh');
  setBusy(btn, true);
  setHtml(out, '<div class="empty">correlating findings across detectors...</div>');
  try {
    const report = await api('/api/correlation', { label: state.datasetLabel, minDetectors, entity: entity || undefined, limit: 20 });
    if (gen !== renderGen) return;
    corrLoadedKey = key;
    renderCorrelation(report);
    updateContextBar();
  } catch (err) {
    if (gen === renderGen) showError(out, err);
  } finally {
    setBusy(btn, false);
  }
}
$('corrRefresh').onclick = () => loadCorrelation(true);
$('corrMin').onchange = () => loadCorrelation(true);
$('corrEntity').onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); loadCorrelation(true); } };
