async function loadDemoTenant(btn = $('demoTenant')) {
  const out = $('ingestOut');
  if (btn) setBusy(btn, true);
  out.textContent = 'loading demo tenant...';
  try {
    const r = await apiPost('/api/demo-tenant', { replace: $('ingReplace').checked });
    setHtml(out, `<div class="ok">loaded demo tenant '${esc(r.tenant)}' - ${r.datasets.length} datasets, ${r.rows.toLocaleString()} rows</div>`
      + r.summary.map((s) => `<div class="meta">${esc(s)}</div>`).join('')
      + `<div class="meta">${r.datasets.map((d) => `${esc(d.label)} (${esc(d.kind)}, ${Number(d.rows).toLocaleString()} rows)`).join(' · ')}</div>`);
    $('ingTenant').value = r.tenant;
    await loadTenants(r.tenant);
    syncRoute('replace');
  } catch (err) {
    showError(out, err);
    if (!$('tab-overview').hidden) showError($('overviewOut'), err);
  } finally {
    if (btn) setBusy(btn, false);
  }
}
$('demoTenant').onclick = () => { void loadDemoTenant(); };

$('sampleImport').onclick = async () => {
  const out = $('ingestOut');
  const btn = $('sampleImport');
  const tenant = $('ingTenant').value.trim();
  if (!tenant) { showError(out, new Error('tenant name is required')); return; }
  setBusy(btn, true);
  out.textContent = 'creating sample dataset...';
  try {
    const r = await apiPost('/api/import-sample', { tenant, replace: $('ingReplace').checked });
    setHtml(out, `<div class="ok">created sample dataset '${esc(r.label)}' - ${r.rows.toLocaleString()} rows</div>`
      + r.summary.map((s) => `<div class="meta">${esc(s)}</div>`).join(''));
    await loadTenants(tenant);
    syncRoute('replace');
  } catch (err) {
    showError(out, err);
  } finally {
    setBusy(btn, false);
  }
};

for (const id of ['ingTenant', 'ingPath', 'ingLabel', 'upFiles', 'upFolder']) $(id).addEventListener('input', invalidateImportPreview);

$('trainForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('trainOut');
  const btn = $('trainForm').querySelector('button');
  const label = $('trainDs').value;
  if (!label || !state.tenant) { showError(out, new Error('import events for this tenant first')); return; }
  setBusy(btn, true);
  out.textContent = 'queuing training...';
  try {
    const submitted = await apiPost('/api/ml-train', { tenant: state.tenant, label, epochs: Number($('trainEpochs').value) });
    const job = await trackJob(submitted.job, out);
    if (job.status !== 'ok') throw jobFailure(job);
    const r = job.result;
    setHtml(out, `<div class="ok">trained on ${r.hosts} hosts (${r.epochs} epochs, final loss ${r.finalLoss.toFixed(4)}) - the population-outliers hunt is now armed</div>`);
    await loadModels();
  } catch (err) { showError(out, err); }
  finally { setBusy(btn, false); }
};

$('linesTrainForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('linesTrainOut');
  const btn = $('linesTrainForm').querySelector('button');
  const label = $('linesTrainDs').value;
  if (!label || !state.tenant) { showError(out, new Error('import events for this tenant first')); return; }
  setBusy(btn, true);
  out.textContent = 'queuing training...';
  try {
    const submitted = await apiPost('/api/ml-lines-train', { tenant: state.tenant, label, epochs: Number($('linesTrainEpochs').value) });
    const job = await trackJob(submitted.job, out);
    if (job.status !== 'ok') throw jobFailure(job);
    const r = job.result;
    setHtml(out, `<div class="ok">trained on ${r.lines} raw log lines (vocab ${r.vocab}, ${r.epochs} epochs, final loss ${r.finalLoss.toFixed(4)}) - the log-line outliers hunt is now armed</div>`);
    await loadModels();
  } catch (err) { showError(out, err); }
  finally { setBusy(btn, false); }
};

$('protoTrainForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('protoTrainOut');
  const btn = $('protoTrainForm').querySelector('button');
  const label = $('protoTrainDs').value;
  if (!label || !state.tenant) { showError(out, new Error('import a prefix dataset first')); return; }
  setBusy(btn, true);
  out.textContent = 'queuing training...';
  try {
    const submitted = await apiPost('/api/ml-proto-train', { tenant: state.tenant, label, epochs: Number($('protoTrainEpochs').value) });
    const job = await trackJob(submitted.job, out);
    if (job.status !== 'ok') throw jobFailure(job);
    const r = job.result;
    setHtml(out, `<div class="ok">trained on ${r.samples} labeled prefix samples (${esc(r.classes.join(', '))}; ${r.epochs} epochs, final loss ${r.finalLoss.toFixed(4)}) - protocol scanning is now armed</div>`);
    await loadModels();
  } catch (err) { showError(out, err); }
  finally { setBusy(btn, false); }
};

$('protoScanForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('protoScanOut');
  const label = $('protoScanDs').value;
  const threshold = Number($('protoScanThreshold').value);
  if (!label || !state.tenant) { showError(out, new Error('import a prefix dataset first')); return; }
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) { showError(out, new Error('min confidence must be between 0 and 1')); return; }
  out.textContent = 'scanning...';
  try {
    const r = await api('/api/proto-scan', { label, threshold, limit: 50 });
    if (!r.findings.length) { setHtml(out, `<div class="empty">no prefix scans below confidence ${esc(threshold)}</div>`); return; }
    setHtml(out, `<div class="meta">${r.findings.length} low-confidence scan(s) from '${esc(r.label)}' below ${esc(threshold)}</div>`
      + `<div class="ds-scroll"><table><tr><th>confidence</th><th>predicted</th><th>source</th><th>destination</th><th>prefix</th></tr>
      ${r.findings.map((f) => `<tr><td>${f.confidence.toFixed(3)}</td><td>${esc(f.predicted)}</td><td>${esc(f.src_ip ?? '-')}</td><td>${esc(f.dst_ip ?? '-')}${f.dst_port === null ? '' : `:${esc(f.dst_port)}`}</td><td><span class="mono">${esc(f.prefix)}</span></td></tr>`).join('')}</table></div>`);
  } catch (err) { showError(out, err); }
};

// a boot error must not wipe the tab panes - only legacy layouts without panes render into main
function bootFail(err) {
  const main = document.querySelector('main');
  if (main.querySelector('.tabpane')) { showTab('hunts', { restoring: true }); showError($('huntOut'), err); }
  else showError(main, err);
}
// tooltips: the title attributes move to data-tip once, then render as
// hover/focus/tap bubbles - keyboard and touch users get the same help text
for (const h of document.querySelectorAll('.help[title]')) {
  h.dataset.tip = h.title;
  h.removeAttribute('title');
  h.setAttribute('aria-label', `Help: ${h.dataset.tip}`);
}
let tipEl = null;
function hideTip() { if (tipEl) { tipEl.remove(); tipEl = null; } }
function showTip(el) {
  hideTip();
  tipEl = document.createElement('div');
  tipEl.className = 'tip';
  tipEl.setAttribute('role', 'tooltip');
  tipEl.textContent = el.dataset.tip;
  document.body.append(tipEl);
  const r = el.getBoundingClientRect();
  const tr = tipEl.getBoundingClientRect();
  const x = Math.max(8, Math.min(r.left, window.innerWidth - tr.width - 8));
  let y = r.bottom + 6;
  if (y + tr.height > window.innerHeight - 8) y = Math.max(8, r.top - tr.height - 6);
  tipEl.style.left = `${x}px`;
  tipEl.style.top = `${y}px`;
}
document.addEventListener('mouseover', (e) => { const h = e.target.closest('.help'); if (h && h.dataset.tip) showTip(h); });
document.addEventListener('mouseout', (e) => { if (e.target.closest('.help')) hideTip(); });
document.addEventListener('focusin', (e) => { const h = e.target.closest('.help'); if (h && h.dataset.tip) showTip(h); });
document.addEventListener('focusout', (e) => { if (e.target.closest('.help')) hideTip(); });
document.addEventListener('click', (e) => {
  const h = e.target.closest('.help');
  if (h && h.dataset.tip) showTip(h);
  else if (!e.target.closest('.tip')) hideTip();
});
window.addEventListener('scroll', hideTip, true);
window.addEventListener('resize', hideTip);
function syncA11y(root = document) {
  for (const th of root.querySelectorAll('th')) {
    if (!th.textContent.trim()) th.innerHTML = '<span class="sr-only">actions</span>';
  }
  for (const el of root.querySelectorAll('table, .ds-scroll, .supp-scroll, .book-scroll')) {
    const scrollable = el.scrollWidth > el.clientWidth + 1;
    const mine = el.dataset.a11yScroll === '1';
    if (el.tagName === 'TABLE') {
      if (scrollable && !mine) { el.dataset.a11yScroll = '1'; el.tabIndex = 0; }
      else if (!scrollable && mine) { delete el.dataset.a11yScroll; el.removeAttribute('tabindex'); }
      continue;
    }
    if (scrollable && !mine) {
      el.dataset.a11yScroll = '1';
      el.tabIndex = 0;
      el.setAttribute('role', 'region');
      const heads = [...el.querySelectorAll('th')].slice(0, 3).map((th) => th.textContent.trim()).filter(Boolean).join(', ');
      el.setAttribute('aria-label', heads ? `Scrollable table: ${heads}` : 'Scrollable table');
    } else if (!scrollable && mine) {
      delete el.dataset.a11yScroll;
      el.removeAttribute('tabindex');
      el.removeAttribute('role');
      el.removeAttribute('aria-label');
    }
  }
}
let a11yRaf = 0;
function queueA11ySync() {
  if (a11yRaf) return;
  a11yRaf = requestAnimationFrame(() => { a11yRaf = 0; syncA11y(); });
}
new MutationObserver(queueA11ySync).observe(document.body, { childList: true, subtree: true });
window.addEventListener('resize', queueA11ySync);
// charts inherit the theme instead of Chart.js defaults
if (window.Chart) {
  Chart.defaults.color = '#8b949e';
  Chart.defaults.borderColor = '#30363d';
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
}