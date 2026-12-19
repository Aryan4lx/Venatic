function findingQuerySubject(subject) {
  const arrow = String(subject).split(' -> ');
  let target = arrow.length === 2 ? arrow[1] : String(subject);
  if (target.startsWith('[')) {
    const close = target.indexOf(']');
    if (close > 0) target = target.slice(1, close);
  } else {
    const colon = target.lastIndexOf(':');
    if (target.split(':').length === 2 && /^\d+$/.test(target.slice(colon + 1))) target = target.slice(0, colon);
  }
  return target.trim();
}
function renderFindingView() {
  const out = $('findingOut');
  if (!out) return;
  const gen = ++investigation.gen;
  const f = investigation.finding;
  if (!f) {
    setHtml(out, '<div class="empty">No finding selected. Open <button type="button" class="link-btn" data-goto="hunts">Hunts &amp; queue</button>, run hunts and choose investigate on a finding.</div>');
    return;
  }
  if (!state.tenant || !state.datasetLabel) {
    setHtml(out, '<div class="empty">Select a tenant and events dataset to load evidence for this finding.</div>');
    return;
  }
  const label = state.datasetLabel;
  const fb = feedbackFor(f.hunt, f.subject, f.detail);
  const note = getNote(f.hunt, f.subject);
  const isIp = /^[0-9.]+$/.test(f.subject) || (f.subject.includes(':') && /^[0-9a-f:]+$/i.test(f.subject));
  setHtml(out, '<div class="empty">loading finding evidence...</div>');
  const reqs = [api('/api/events', { label, q: findingQuerySubject(f.subject), limit: 20 })];
  if (isIp) reqs.push(api('/api/host', { ip: f.subject }).catch(() => null));
  Promise.all(reqs).then(([evRes, host]) => {
    if (gen !== investigation.gen) return;
    const events = (evRes && evRes.events) || [];
    setHtml(out, `<div class="finding-head">
        <button type="button" id="findingBack">back to queue</button>
        <span class="hint">${esc(f.hunt)} &middot; ${esc(f.subject)} &middot; ${esc(label)}</span>
      </div>
      <div class="finding-card">
        <h2>Score &amp; why</h2>
        <div>${scoreBar(f.score)} <span id="findingBadge"></span></div>
        <p class="hint">${esc(f.detail || 'no detail supplied by detector')}</p>
        <table><tr><th>detector</th><th>subject</th><th>matched detail</th><th class="num">score</th></tr>
        <tr><td>${esc(f.hunt)}</td><td><b>${esc(f.subject)}</b></td><td class="hint">${esc(f.detail || '-')}</td><td class="num">${f.score}</td></tr></table>
        <p class="hint">Scores are 0-100 from the detector. Confirmed adds 10 (cap 100), false positive halves the score, needs follow-up leaves it unchanged; dispositions apply on the next hunt run.</p>
      </div>
      <div class="finding-grid">
        <div class="finding-card">
          <h2>Raw events matching subject (${events.length})</h2>
          <p class="hint">newest ${events.length} matching row${events.length === 1 ? '' : 's'} in ${esc(label)}; use Events for full paging and CSV export.</p>
          ${findingEventRowsHtml(events)}
        </div>
        <div class="finding-card">
          <h2>Related host context</h2>
          ${findingHostHtml(host, isIp, f.subject)}
        </div>
      </div>
      <div class="finding-card">
        <h2>Analyst note &amp; disposition</h2>
        <label class="lbl" for="findingNote">note</label>
        <textarea id="findingNote" rows="3" maxlength="2000" placeholder="what you found, why it matters, next step">${esc(note ? note.note : '')}</textarea>
        <div class="finding-actions">
          <button type="button" id="findingNoteSave">save note</button>
          <button type="button" id="findingNoteDelete" ${note ? '' : 'hidden'}>delete note</button>
          <span id="findingMsg" class="hint" aria-live="polite"></span>
        </div>
        <div class="finding-dispositions" role="group" aria-label="disposition">
          <button type="button" data-verdict="confirmed" aria-pressed="false">confirm</button>
          <button type="button" data-verdict="false-positive" aria-pressed="false">false positive</button>
          <button type="button" data-verdict="needs-follow-up" aria-pressed="false">needs follow-up</button>
          <button type="button" id="findingFbClear" hidden>clear feedback</button>
        </div>
        <p class="hint">Current disposition: <b id="findingFbState">none</b>. Dispositions apply on the next hunt run; findings stay visible.</p>
        <div id="findingFbMsg" class="hint" aria-live="polite"></div>
      </div>
      <div class="finding-card">
        <h2>Export evidence</h2>
        <p class="hint">Pack includes this finding, feedback, note, thresholds and only the selected raw rows - not the whole log.</p>
        <div class="finding-actions">
          <label class="lbl" for="findingEvidenceFormat">format</label>
          <select id="findingEvidenceFormat"><option value="md">Markdown</option><option value="html">HTML</option><option value="json">JSON</option></select>
          <label class="lbl" for="findingEvidenceRaw">raw rows</label>
          <select id="findingEvidenceRaw"><option value="0">none</option><option value="5">5</option><option value="10" selected>10</option><option value="20">20</option></select>
          <button type="button" id="findingExport">export evidence</button>
          <span id="findingExportMsg" class="hint" aria-live="polite"></span>
        </div>
      </div>`);
    wireFindingActions(f);
    for (const el of document.querySelectorAll('#findingOut [data-goto]')) {
      el.addEventListener('click', () => { const target = el.dataset.goto; investigation.finding = null; showTab(target); });
    }
    const current = feedbackFor(f.hunt, f.subject, f.detail);
    const verdict = current ? current.verdict : '';
    for (const b of document.querySelectorAll('.finding-dispositions [data-verdict]')) b.setAttribute('aria-pressed', String(b.dataset.verdict === verdict));
    $('findingFbState').textContent = verdict ? verdictLabel(verdict) : 'none';
    $('findingFbClear').hidden = !fb;
    setHtml($('findingBadge'), fb ? `<span class="note-badge fb-${esc(fb.verdict)}">${esc(verdictLabel(fb.verdict))}</span>` : '');
  }).catch((err) => { if (gen === investigation.gen) showError(out, err); });
}
function viewSummary(v) {
  const parts = [`sev=${v.sev}`, `detector=${v.detector}`, `sort=${v.sort}`];
  if (v.search) parts.push(`search="${v.search}"`);
  if (v.grouped) parts.push('grouped');
  return parts.join(' - ');
}
function renderBook() {
  const out = $('bookOut');
  if (!out) return;
  const notes = [...book.notes.values()].sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)) || b.id - a.id);
  let html = `<h2>Annotated findings (${notes.length})</h2>`;
  if (!notes.length) html += '<div class="empty">no notes yet - run all hunts and press note on a triage row</div>';
  else html += `<div class="book-scroll"><table><tr><th>hunt</th><th>subject</th><th>finding</th><th>note</th><th>updated</th><th></th></tr>${notes.map((n) => `<tr><td>${esc(n.hunt)}</td><td><b>${esc(n.subject)}</b></td><td class="hint">${esc(n.detail || '-')}</td><td>${esc(n.note)}</td><td class="hint">${esc(n.updatedAt)}</td><td><button type="button" class="book-note-del" data-hunt="${esc(n.hunt)}" data-subject="${esc(n.subject)}" aria-label="remove note ${esc(n.subject)}">remove</button></td></tr>`).join('')}</table></div>`;
  html += `<h2>Saved views (${book.views.length})</h2>`;
  if (!book.views.length) html += '<div class="empty">no saved views yet - run all hunts and save the current queue filters</div>';
  else html += `<div class="book-scroll"><table><tr><th>name</th><th>filters</th><th>updated</th><th></th></tr>${book.views.map((v) => `<tr><td><b>${esc(v.name)}</b></td><td class="hint">${esc(viewSummary(v))}</td><td class="hint">${esc(v.updatedAt)}</td><td><button type="button" class="book-view-del" data-id="${v.id}" aria-label="remove saved view ${esc(v.name)}">remove</button></td></tr>`).join('')}</table></div>`;
  setHtml(out, html);
  for (const b of out.querySelectorAll('.book-note-del')) b.onclick = async () => {
    if (!state.tenant) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing note ${b.dataset.subject}`);
      return;
    }
    try {
      await apiPost('/api/book/notes/delete', { tenant: state.tenant, hunt: b.dataset.hunt, subject: b.dataset.subject });
      book.notes.delete(noteKey(b.dataset.hunt, b.dataset.subject));
      if (book.editor && book.editor.hunt === b.dataset.hunt && book.editor.subject === b.dataset.subject) closeNoteEditor(false);
      renderBook();
      if ($('queueBody')) { renderSavedViews(); renderQueue(); }
      setHtml($('bookMsg'), '<div class="ok">note removed</div>');
    } catch (err) { showError($('bookMsg'), err); }
  };
  for (const b of out.querySelectorAll('.book-view-del')) b.onclick = async () => {
    if (!state.tenant) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing saved view ${b.dataset.id}`);
      return;
    }
    try {
      const id = Number(b.dataset.id);
      await apiPost('/api/book/queries/delete', { tenant: state.tenant, id });
      book.views = book.views.filter((v) => v.id !== id);
      renderBook();
      if ($('queueBody')) renderSavedViews();
      setHtml($('bookMsg'), '<div class="ok">saved view removed</div>');
    } catch (err) { showError($('bookMsg'), err); }
  };
}
async function loadBook() {
  if (!state.tenant) { book.notes.clear(); book.views = []; renderBook(); renderOverview(); return; }
  const gen = renderGen;
  try {
    const r = await api('/api/book');
    if (gen !== renderGen) return;
    book.notes = new Map((r.notes ?? []).map((n) => [noteKey(n.hunt, n.subject), n]));
    book.views = r.queries ?? [];
    renderBook();
    renderOverview();
    if ($('queueBody')) { renderSavedViews(); renderQueue(); }
  } catch (err) { if (gen === renderGen) showError($('bookMsg'), err); }
}
$('refreshBook').onclick = () => loadBook();
