// ---------- web anomalies + drill-down ----------
// generation token: rapid re-clicks must not let a stale fetch overwrite a newer modal render
let evRun = 0;
const WEB_KINDS = { '404-burst': '404 burst', 'suspicious-ua': 'tooling UA', 'exploit-pattern': 'exploit probe', 'download-uri': 'payload download', 'rare-ua': 'rare UA', 'http-c2': 'HTTP C2', 'webshell': 'web shell' };
function renderWeb(rows) {
  if (!rows.length) return '';
  return huntSection(`Web anomalies (${rows.length})`, `
    <p class="hint">HTTP-layer noise worth a look: scanners mining 404s, scripted clients posing as browsers, payload downloads from odd paths, user-agents unique to one host, regular-interval check-in traffic, and URIs carrying traversal / command-injection patterns. Click events for the raw rows.</p>
    <table><tr><th>score</th><th>kind</th><th>src</th><th>dst</th><th class="num">conns</th><th>detail</th><th></th></tr>
    ${rows.map((r) => `<tr><td>${scoreBar(r.score)}</td><td>${esc(WEB_KINDS[r.kind] ?? r.kind)}</td><td>${esc(r.src_ip)}</td><td>${esc(r.dst_ip ?? 'any')}</td><td class="num">${r.conns}</td><td class="hint">${esc(r.detail)}${r.samples.length ? '<br>' + r.samples.map(esc).join('<br>') : ''}</td><td><button class="ev-btn" data-src="${esc(r.src_ip)}" data-dst="${esc(r.dst_ip ?? '')}">events</button></td></tr>`).join('')}</table>`);
}

// ---------- events modal: dialog semantics + focus return ----------
let evOpener = null;
function closeEvents() {
  $('evModal').hidden = true;
  if (evOpener && typeof evOpener.focus === 'function') evOpener.focus();
  evOpener = null;
}
async function openEvents(src, dst) {
  const run = ++evRun;
  const modal = $('evModal');
  evOpener = document.activeElement;
  modal.hidden = false;
  $('evClose').focus();
  $('evTitle').textContent = `events from ${src}${dst ? ` to ${dst}` : ''}`;
  const body = $('evBody');
  body.textContent = 'loading...';
  try {
    const r = await api('/api/events', { label: $('huntDs').value || undefined, src, dst, limit: 200 });
    const evs = r.events;
    if (run !== evRun) return;
    if (!evs.length) { setHtml(body, '<div class="empty">no raw rows match this filter in the selected dataset</div>'); return; }
    setHtml(body, `
      <p class="hint">${evs.length} of ${r.dataset.row_count.toLocaleString()} rows - newest first</p>
      <table><tr><th>time</th><th>src</th><th>dst</th><th class="num">port</th><th class="num">dur</th><th class="num">sent</th><th class="num">recv</th><th>http</th></tr>
      ${evs.map((e) => {
        const http = e.uri ? `${e.method ?? ''} ${e.uri}${e.status != null ? ' -> ' + e.status : ''}` : '';
        return `<tr><td>${new Date(e.ts).toISOString().replace('T', ' ').slice(0, 19)}</td><td>${esc(e.src_ip ?? '-')}</td><td>${esc(e.dst_ip ?? '-')}</td><td class="num">${e.dst_port ?? '-'}</td><td class="num">${fmtDuration(e.duration_ms)}</td><td class="num">${fmtBytes(e.bytes_sent)}</td><td class="num">${fmtBytes(e.bytes_recv)}</td><td class="hint">${esc(http)}</td></tr>`;
        }).join('')}</table>`);
    if (run !== evRun) return;
  } catch (err) { if (run === evRun) showError(body, err); }
}

document.addEventListener('click', (e) => {
  const hostBtn = e.target.closest('.host-link');
  if (hostBtn) {
    showHostCard(hostBtn.dataset.ip);
    $('hostCard')?.scrollIntoView({ block: 'nearest' });
    return;
  }
  const btn = e.target.closest('.ev-btn');
  if (btn) openEvents(btn.dataset.src, btn.dataset.dst || null);
});
$('evClose').onclick = closeEvents;
// aria-modal=true: keep Tab cycling inside the dialog (registered once)
$('evModal').addEventListener('keydown', (e) => {
  if (e.key !== 'Tab') return;
  const focusables = $('evPanel').querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
  if (!focusables.length) return;
  const first = focusables[0], last = focusables[focusables.length - 1];
  if (e.shiftKey && document.activeElement === first) { last.focus(); e.preventDefault(); }
  else if (!e.shiftKey && document.activeElement === last) { first.focus(); e.preventDefault(); }
});
$('evModal').addEventListener('click', (e) => { if (e.target === $('evModal')) closeEvents(); });
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (!$('evModal').hidden) closeEvents();
  else if (book.editor) closeNoteEditor(true);
});
