// ---------- ensemble triage workbench ----------
// the queue keeps its rows so filters/sort/export re-render without re-fetching
const queue = { rows: [], datasetLabel: '', total: 0, page: 0, pageSize: 100 };
function clearQueue() { queue.rows = []; queue.datasetLabel = ''; queue.total = 0; queue.page = 0; }
const investigation = { finding: null, gen: 0 };
const book = { notes: new Map(), views: [], playbooks: [], editor: null, opener: null, pbForm: null };
const feedback = { rules: [] };
function globMatch(pattern, value) {
  if (!/[*?]/.test(pattern)) return pattern.toLowerCase() === String(value).toLowerCase();
  const re = new RegExp('^' + [...pattern].map((ch) => ch === '*' ? '.*' : ch === '?' ? '.' : /[.+^${}()|[\]\\]/.test(ch) ? '\\' + ch : ch).join('') + '$', 'i');
  return re.test(String(value));
}
function feedbackKeys(subject, detail = '') {
  const out = [String(subject ?? ''), String(detail ?? '')];
  for (const raw of `${subject ?? ''} ${detail ?? ''}`.split(/[\s,;()]+/)) {
    const token = raw.replace(/^[\[\]{}"'`]+|[\[\]{}"'`:.,]+$/g, '');
    if (!token) continue;
    out.push(token);
    const hostPort = /^(.+):(\d+)$/.exec(token);
    if (hostPort) out.push(hostPort[1], hostPort[2]);
  }
  return out;
}
function feedbackFor(hunt, subject, detail = '') {
  const keys = feedbackKeys(subject, detail);
  const matches = feedback.rules.filter((r) => (r.hunt === hunt || r.hunt === '*') && keys.some((k) => globMatch(r.pattern, k)));
  return matches.find((r) => r.hunt !== '*') ?? matches[0];
}
function verdictLabel(v) {
  if (v === 'confirmed') return 'confirmed';
  if (v === 'needs-follow-up') return 'needs follow-up';
  return 'false positive';
}
function feedbackBadge(hunt, subject, detail = '') {
  const f = feedbackFor(hunt, subject, detail);
  if (!f) return '';
  return ` <span class="note-badge fb-${esc(f.verdict)}">${esc(verdictLabel(f.verdict))}</span>`;
}
const noteKey = (hunt, subject) => `${hunt}\u0000${subject}`;
function getNote(hunt, subject) { return book.notes.get(noteKey(hunt, subject)); }
function noteButtonHtml(hunt, subject, detail) {
  const n = getNote(hunt, subject);
  return `<button type="button" class="note-btn" data-hunt="${esc(hunt)}" data-subject="${esc(subject)}" data-detail="${esc(detail)}" aria-label="${n ? 'edit' : 'add'} note for ${esc(subject)}">${n ? 'edit note' : 'note'}</button>`;
}
function investigateButtonHtml(hunt, subject, detail, score) {
  return `<button type="button" class="inv-btn" data-inv-hunt="${esc(hunt)}" data-inv-subject="${esc(subject)}" data-inv-detail="${esc(detail)}" data-inv-score="${Number(score) || 0}">investigate</button>`;
}
function sevMatch(score, sev) {
  if (sev === 'high') return score >= 70;
  if (sev === 'medium') return score >= 40 && score < 70;
  return score < 40;
}
function queueSubject(r) { return r.subject ?? (r.subjects && r.subjects[0]) ?? ''; }
function sortRows(rows, sort) {
  if (sort === 'subject') rows.sort((a, b) => queueSubject(a).localeCompare(queueSubject(b)));
  else if (sort === 'detector') rows.sort((a, b) => a.hunt.localeCompare(b.hunt) || b.score - a.score);
  else rows.sort((a, b) => b.score - a.score);
  return rows;
}
function queueFiltered() {
  const sev = $('qSev').value, det = $('qDet').value, sort = $('qSort').value;
  const q = $('qSearch').value.trim().toLowerCase();
  const rows = queue.rows.filter((r) =>
    (sev === 'all' || sevMatch(r.score, sev)) &&
    (det === 'all' || r.hunt === det) &&
    (!q || r.subject?.toLowerCase().includes(q) || r.detail.toLowerCase().includes(q) ||
      (r.subjects ?? []).some((s) => s.toLowerCase().includes(q))));
  return sortRows(rows, sort);
}
// one row per identical (detector, reason) pair: 10 undeclared hosts become 1 row with a subject list
// key assumes hunt slugs never contain '|' - true today (fixed backend set)
function coalesce(rows, sort) {
  const map = new Map();
  for (const r of rows) {
    const k = `${r.hunt}|${r.detail}`;
    if (!map.has(k)) map.set(k, { hunt: r.hunt, detail: r.detail, score: r.score, subjects: [], count: 0 });
    const g = map.get(k);
    g.count++;
    if (!g.subjects.includes(r.subject)) g.subjects.push(r.subject);
    g.score = Math.max(g.score, r.score);
  }
  return sortRows([...map.values()], sort);
}
function queueRowHtml(r, grouped) {
  const invBtn = (s) => `<button type="button" class="link-btn inv-link inv-btn" data-inv-hunt="${esc(r.hunt)}" data-inv-subject="${esc(s)}" data-inv-detail="${esc(r.detail)}" data-inv-score="${Number(r.score) || 0}">${esc(s)}</button>`;
  if (grouped && r.count > 1) {
    const noted = r.subjects.filter((s) => getNote(r.hunt, s)).length;
    const subjectCell = r.subjects.length === 1
      ? `${invBtn(r.subjects[0])}${feedbackBadge(r.hunt, r.subjects[0], r.detail)}${noted ? ' <span class="note-badge">noted</span>' : ''}`
      : `<b>${r.subjects.length} subjects</b>${noted ? ` <span class="note-badge">${noted} noted</span>` : ''}`;
    const bookCell = r.subjects.length === 1 ? `<span class="row-actions">${noteButtonHtml(r.hunt, r.subjects[0], r.detail)}${investigateButtonHtml(r.hunt, r.subjects[0], r.detail, r.score)}</span>` : '';
    const items = r.subjects.map((s) => {
      const n = getNote(r.hunt, s);
      return `<li>${invBtn(s)}${feedbackBadge(r.hunt, s, r.detail)} ${noteButtonHtml(r.hunt, s, r.detail)}${n ? `<div class="note-text">${esc(n.note)}</div>` : ''}</li>`;
    }).join('');
    const detail = r.subjects.length > 1 ? `<details><summary>show ${r.subjects.length} subjects</summary><ul class="subject-list">${items}</ul></details>` : '';
    const singleNote = r.subjects.length === 1 ? getNote(r.hunt, r.subjects[0]) : null;
    return `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.hunt)} &times;${r.count}</td><td>${subjectCell}</td>
      <td class="hint">${esc(r.detail)}${singleNote ? `<div class="note-text">${esc(singleNote.note)}</div>` : ''}${detail}</td><td>${bookCell}</td></tr>`;
  }
  const subject = queueSubject(r);
  const n = getNote(r.hunt, subject);
  return `<tr><td>${scoreBar(r.score)}</td><td>${esc(r.hunt)}</td><td>${invBtn(subject)}${feedbackBadge(r.hunt, subject, r.detail)}</td>
    <td class="hint">${esc(r.detail)}${n ? `<div class="note-text">${esc(n.note)}</div>` : ''}</td><td><span class="row-actions">${noteButtonHtml(r.hunt, subject, r.detail)}${investigateButtonHtml(r.hunt, subject, r.detail, r.score)}</span></td></tr>`;
}
function renderQueue() {
  const out = $('queueBody');
  if (!out) return;
  const grouped = $('qGroup').checked;
  const rows = queueFiltered();
  const view = grouped ? coalesce(rows, $('qSort').value) : rows;
  const pages = Math.max(1, Math.ceil(view.length / queue.pageSize));
  queue.page = Math.max(0, Math.min(queue.page, pages - 1));
  const start = queue.page * queue.pageSize;
  const pageView = view.slice(start, start + queue.pageSize);
  const loaded = queue.rows.length;
  const total = Math.max(queue.total || loaded, loaded);
  const capNote = total > loaded ? ` - showing the top ${loaded.toLocaleString()} of ${total.toLocaleString()} findings` : '';
  const scope = grouped && view.length !== rows.length
    ? `${view.length.toLocaleString()} groups from ${rows.length.toLocaleString()} loaded findings`
    : `${view.length.toLocaleString()} loaded findings`;
  const pager = pages > 1
    ? `<div class="pager"><button type="button" class="qpage-prev" ${queue.page === 0 ? 'disabled' : ''}>previous</button><span class="hint">page ${queue.page + 1} of ${pages}</span><button type="button" class="qpage-next" ${queue.page >= pages - 1 ? 'disabled' : ''}>next</button></div>`
    : '';
  const rangeLabel = pageView.length ? `rows ${start + 1}-${start + pageView.length}` : 'no rows';
  setHtml(out, `
    ${pageView.length ? `<table><tr><th>score</th><th>detector</th><th>subject</th><th>why</th><th>book</th></tr>
    ${pageView.map((r) => queueRowHtml(r, grouped)).join('')}</table>`
      : '<div class="empty">no findings match the current filters</div>'}
    ${pager}
    <div class="meta">showing ${rangeLabel} of ${scope}${capNote}</div>`);
  const prev = out.querySelector('.qpage-prev');
  const next = out.querySelector('.qpage-next');
  if (prev) prev.onclick = () => { queue.page--; renderQueue(); };
  if (next) next.onclick = () => { queue.page++; renderQueue(); };
}
async function exportQueue() {
  try {
    if (!state.contracts) await loadContracts();
    const cols = state.contracts.csv.queue;
    const rows = queueFiltered();
    // cells that could parse as formulas (=, +, -, @) get a leading apostrophe
    const cell = (s) => {
      const v = String(s);
      return `"${(/^[=+\-@]/.test(v) ? `'${v}` : v).replaceAll('"', '""')}"`;
    };
    const value = (r, col) => col === 'score' ? r.score : col === 'detector' ? r.hunt : col === 'subject' ? (r.subject ?? (r.subjects ?? []).join(' ')) : col === 'why' ? r.detail : '';
    const csv = '\uFEFF' + cols.join(',') + '\r\n' + rows.map((r) => cols.map((c) => cell(value(r, c))).join(',')).join('\r\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    a.download = `venatic-${queue.datasetLabel || 'triage'}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (err) {
    showError($('qEvidenceMsg'), err);
  }
}
async function exportQueueEvidence() {
  const msg = $('qEvidenceMsg');
  if (!state.tenant || !queue.datasetLabel) { showError(msg, new Error('run all hunts first')); return; }
  const format = $('qEvidenceFormat').value;
  const filters = {};
  if ($('qSev').value !== 'all') filters.severity = $('qSev').value;
  if ($('qDet').value !== 'all') filters.detector = $('qDet').value;
  if ($('qSearch').value.trim()) filters.search = $('qSearch').value.trim();
  await downloadEvidence({ tenant: state.tenant, label: queue.datasetLabel, kind: 'queue', format, rawLimit: 0, filters }, format, $('qEvidence'), msg);
}

function mountQueue() {
  if (!$('queueBody')) return;
  const onFilter = () => { queue.page = 0; const sv = $('qSaved'); if (sv) sv.value = ''; syncViewDelete(); saveQueueFilters(); renderQueue(); };
  for (const id of ['qSev', 'qDet', 'qSort', 'qGroup']) $(id).addEventListener('change', onFilter);
  $('qSearch').addEventListener('input', onFilter);
  $('qExport').onclick = exportQueue;
  $('qEvidence').onclick = exportQueueEvidence;
  $('qSaved').onchange = () => { if ($('qSaved').value) applySavedView($('qSaved').value); else syncViewDelete(); };
  $('qSaveView').onclick = saveCurrentView;
  $('qDelView').onclick = deleteCurrentView;
  $('queueBody').addEventListener('click', (e) => {
    const inv = e.target.closest('.inv-btn');
    if (inv) {
      openFinding({ hunt: inv.dataset.invHunt, subject: inv.dataset.invSubject, detail: inv.dataset.invDetail || '', score: Number(inv.dataset.invScore) || 0 });
      return;
    }
    const btn = e.target.closest('.note-btn');
    if (!btn) return;
    openNoteEditor(btn.dataset.hunt, btn.dataset.subject, btn.dataset.detail || '');
  });
  restoreQueueFilters();
  renderSavedViews();
  renderQueue();
}
function renderEnsemble(res, suppressed, belowThreshold) {
  const rows = res.rows ?? [];
  queue.rows = rows;
  queue.total = Number.isFinite(Number(res.total)) ? Number(res.total) : rows.length;
  queue.page = 0;
  const notes = [];
  if (suppressed) notes.push(`${suppressed} finding(s) hidden by the tenant suppression rules`);
  if (belowThreshold) notes.push(`${belowThreshold} finding(s) hidden below severity thresholds`);
  const notice = notes.length ? `<div class="meta">${notes.join(' &middot; ')}</div>` : '';
  if (!rows.length) {
    let why = '';
    if (suppressed && belowThreshold) why = 'suppression rules or severity thresholds';
    else if (suppressed) why = 'suppression rules';
    else if (belowThreshold) why = 'severity thresholds';
    return notice ? `<h2>Ensemble triage queue (all detectors, ranked)</h2>${notice}<div class="empty">every finding was hidden by the ${why}</div>` : '';
  }
  const hunts = [...new Set(rows.map((r) => r.hunt))];
  return `<h2>Ensemble triage queue (all detectors, ranked)</h2>${notice}
    <div class="qbar">
      <label>severity <select id="qSev"><option value="all">all</option><option value="high">high (70+)</option><option value="medium">medium (40-69)</option><option value="low">low (&lt;40)</option></select></label>
      <label>detector <select id="qDet"><option value="all">all</option>${hunts.map((h) => `<option>${esc(h)}</option>`).join('')}</select></label>
      <label>sort <select id="qSort"><option value="score">score</option><option value="subject">subject</option><option value="detector">detector</option></select></label>
      <label>search <input id="qSearch" type="text" class="qsearch" placeholder="subject or reason"></label>
      <label class="qchk"><input id="qGroup" type="checkbox" checked> group identical</label>
      <button id="qExport" type="button">export CSV</button>
      <span class="qgroup">
        <label>evidence <select id="qEvidenceFormat"><option value="md">Markdown</option><option value="html">HTML</option><option value="json">JSON</option><option value="ipynb">Notebook</option></select></label>
        <button id="qEvidence" type="button">export evidence</button>
      </span>
      <span id="qEvidenceMsg" class="hint" aria-live="polite"></span>
    </div>
    <div class="qbar bookbar">
      <label>saved view <select id="qSaved"><option value="">select a saved view</option></select></label>
      <label>view name <input id="qViewName" type="text" maxlength="80" placeholder="e.g. high beacons"></label>
      <button id="qSaveView" type="button">save view</button>
      <button id="qDelView" type="button" disabled>delete view</button>
      <span id="qBookMsg" class="hint" aria-live="polite"></span>
    </div>
    <div id="noteEditor" aria-live="polite"></div>
    <div id="queueBody"></div>`;
}

function renderSavedViews(selectedId) {
  const sel = $('qSaved');
  if (!sel) return;
  const want = selectedId !== undefined ? String(selectedId) : sel.value;
  setHtml(sel, '<option value="">select a saved view</option>' + book.views.map((v) => `<option value="${v.id}">${esc(v.name)}</option>`).join(''));
  sel.value = book.views.some((v) => String(v.id) === want) ? want : '';
  syncViewDelete();
}
function syncViewDelete() {
  const sel = $('qSaved');
  const del = $('qDelView');
  if (!sel || !del) return;
  del.disabled = !sel.value;
  del.textContent = 'delete view';
  delete del.dataset.confirm;
}
function ensureOption(sel, value) {
  if ([...sel.options].some((o) => o.value === value)) return;
  const o = document.createElement('option');
  o.value = value;
  o.textContent = value;
  sel.append(o);
}
function applySavedView(id) {
  const v = book.views.find((x) => x.id === Number(id));
  if (!v) return;
  $('qSev').value = v.sev;
  ensureOption($('qDet'), v.detector);
  $('qDet').value = v.detector;
  ensureOption($('qSort'), v.sort);
  $('qSort').value = v.sort;
  $('qSearch').value = v.search;
  $('qGroup').checked = v.grouped;
  $('qViewName').value = v.name;
  setHtml($('qBookMsg'), `<span class="ok">applied view: ${esc(v.name)}</span>`);
  renderQueue();
  $('qSaved').value = String(v.id);
  syncViewDelete();
  saveQueueFilters();
}
async function saveCurrentView() {
  if (!state.tenant) return;
  const msg = $('qBookMsg');
  const name = $('qViewName').value.trim();
  if (!name) { setHtml(msg, '<span class="bad">enter a view name first</span>'); $('qViewName').focus(); return; }
  try {
    const r = await apiPost('/api/book/queries', {
      tenant: state.tenant, name, sev: $('qSev').value, detector: $('qDet').value,
      sort: $('qSort').value, search: $('qSearch').value.trim(), grouped: $('qGroup').checked,
    });
    const i = book.views.findIndex((v) => v.id === r.query.id);
    if (i >= 0) book.views[i] = r.query; else book.views.push(r.query);
    book.views.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }) || a.id - b.id);
    renderSavedViews(r.query.id);
    renderBook();
    setHtml(msg, `<span class="ok">view saved: ${esc(r.query.name)}</span>`);
  } catch (err) { setHtml(msg, `<span class="bad">${esc(err.message || err)}</span>`); }
}
async function deleteCurrentView() {
  if (!state.tenant) return;
  const msg = $('qBookMsg');
  const id = Number($('qSaved').value);
  if (!id) { setHtml(msg, '<span class="bad">choose a saved view to delete</span>'); return; }
  const btn = $('qDelView');
  if (btn && btn.dataset.confirm !== '1') {
    btn.dataset.confirm = '1';
    btn.textContent = 'confirm delete';
    return;
  }
  try {
    await apiPost('/api/book/queries/delete', { tenant: state.tenant, id });
    book.views = book.views.filter((v) => v.id !== id);
    renderSavedViews('');
    renderBook();
    setHtml(msg, '<span class="ok">view deleted</span>');
  } catch (err) { setHtml(msg, `<span class="bad">${esc(err.message || err)}</span>`); }
}
function focusNoteButton(hunt, subject) {
  const btn = [...document.querySelectorAll('#queueBody .note-btn')].find((b) => b.dataset.hunt === hunt && b.dataset.subject === subject);
  if (btn) btn.focus();
  if (document.activeElement !== btn && $('qSearch')) $('qSearch').focus();
}
function closeNoteEditor(restoreFocus) {
  const opener = book.opener;
  book.editor = null;
  book.opener = null;
  setHtml($('noteEditor'), '');
  if (restoreFocus && opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
}
function renderNoteEditor() {
  const out = $('noteEditor');
  if (!out) return;
  const ed = book.editor;
  if (!ed) { setHtml(out, ''); return; }
  const existing = getNote(ed.hunt, ed.subject);
  const existingFb = feedbackFor(ed.hunt, ed.subject, ed.detail);
  setHtml(out, `<form id="noteForm" class="note-editor">
    <div><b>Hunting book note</b> <span class="hint">${esc(ed.hunt)} &middot; ${esc(ed.subject)}</span></div>
    ${ed.detail ? `<div class="hint">${esc(ed.detail)}</div>` : ''}
    <label for="noteText">note</label>
    <textarea id="noteText" rows="2" maxlength="2000" required placeholder="what you found, why it matters, next step">${esc(existing ? existing.note : '')}</textarea>
    <div class="note-actions">
      <button class="primary" type="submit">save note</button>
      ${existing ? '<button type="button" id="noteDelete">delete note</button>' : ''}
      <button type="button" id="noteCancel">cancel</button>
      <span id="noteMsg" class="hint" aria-live="polite"></span>
    </div>
    <div class="note-actions">
      <span class="hint">feedback: <span id="noteFbState">${existingFb ? esc(verdictLabel(existingFb.verdict)) : 'none'}</span></span>
      <button type="button" id="noteConfirm">mark confirmed</button>
      <button type="button" id="noteFp">mark false positive</button>
      <button type="button" id="noteFollow">mark needs follow-up</button>
      <button type="button" id="noteFbClear" ${existingFb ? '' : 'hidden'}>clear feedback</button>
      <span id="noteFbMsg" class="hint" aria-live="polite"></span>
    </div>
  </form>`);
  $('noteForm').onsubmit = async (ev) => {
    ev.preventDefault();
    const note = $('noteText').value.trim();
    if (!note) { setHtml($('noteMsg'), '<span class="bad">write a note first</span>'); $('noteText').focus(); return; }
    try {
      const r = await apiPost('/api/book/notes', { tenant: state.tenant, hunt: ed.hunt, subject: ed.subject, detail: ed.detail, note });
      book.notes.set(noteKey(ed.hunt, ed.subject), r.note);
      renderBook();
      closeNoteEditor(false);
      if ($('queueBody')) { renderQueue(); focusNoteButton(ed.hunt, ed.subject); }
      if ($('qBookMsg')) setHtml($('qBookMsg'), `<span class="ok">note saved for ${esc(ed.subject)}</span>`);
    } catch (err) { setHtml($('noteMsg'), `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  $('noteCancel').onclick = () => closeNoteEditor(true);
  const applyNoteFeedback = async (verdict) => {
    if (!state.tenant) return;
    try {
      const note = $('noteText').value.trim();
      const r = await apiPost('/api/feedback', { tenant: state.tenant, hunt: ed.hunt, pattern: ed.subject, verdict, note: note || undefined });
      await loadFeedback();
      $('noteFbState').textContent = verdictLabel(r.rule.verdict);
      $('noteFbClear').hidden = false;
      setHtml($('noteFbMsg'), `<span class="ok">${esc(verdictLabel(r.rule.verdict))} saved - re-run hunts to apply</span>`);
    } catch (err) { setHtml($('noteFbMsg'), `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  $('noteConfirm').onclick = () => applyNoteFeedback('confirmed');
  $('noteFp').onclick = () => applyNoteFeedback('false-positive');
  $('noteFollow').onclick = () => applyNoteFeedback('needs-follow-up');
  $('noteFbClear').onclick = async () => {
    const current = feedbackFor(ed.hunt, ed.subject, ed.detail);
    if (!current) { $('noteFbClear').hidden = true; return; }
    try {
      await apiPost('/api/feedback/delete', { tenant: state.tenant, id: current.id });
      await loadFeedback();
      $('noteFbState').textContent = 'none';
      $('noteFbClear').hidden = true;
      setHtml($('noteFbMsg'), '<span class="ok">feedback cleared</span>');
    } catch (err) { setHtml($('noteFbMsg'), `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  if ($('noteDelete')) $('noteDelete').onclick = async () => {
    try {
      await apiPost('/api/book/notes/delete', { tenant: state.tenant, hunt: ed.hunt, subject: ed.subject });
      book.notes.delete(noteKey(ed.hunt, ed.subject));
      renderBook();
      closeNoteEditor(false);
      if ($('queueBody')) { renderQueue(); focusNoteButton(ed.hunt, ed.subject); }
      if ($('qBookMsg')) setHtml($('qBookMsg'), `<span class="ok">note removed for ${esc(ed.subject)}</span>`);
    } catch (err) { setHtml($('noteMsg'), `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  $('noteText').focus();
}
function openNoteEditor(hunt, subject, detail) {
  book.opener = document.activeElement;
  book.editor = { hunt, subject, detail };
  renderNoteEditor();
}
function resetFinding() {
  investigation.finding = null;
  if (state.tab === 'finding') renderFindingView();
}
function openFinding(f) {
  investigation.finding = { hunt: String(f.hunt), subject: String(f.subject), detail: String(f.detail || ''), score: Number(f.score) || 0 };
  showTab('finding');
}
function findingHostHtml(host, isIp, subject) {
  if (!host) {
    if (isIp) return `<div class="empty">no host profile observed for ${esc(subject)}</div>`;
    return '<p class="hint">subject is not an IP address, so no host profile applies.</p>';
  }
  const ports = host.ports && host.ports.length ? host.ports.map((p) => esc(String(p))).join(', ') : 'none recorded';
  const peers = host.peerIps && host.peerIps.length
    ? host.peerIps.slice(0, 12).map((p) => esc(String(p))).join(', ') + (host.peerIps.length > 12 ? ` ... (+${host.peerIps.length - 12} more)` : '')
    : 'none';
  const names = (host.hostnames || []).map((h) => (typeof h === 'string' ? h : String(h && (h.hostname || h.name) || ''))).filter(Boolean);
  const services = (host.services || []).map((s) => (typeof s === 'string' ? s : `${s.ip || ''}:${s.port || ''}/${s.proto || '?'}${s.service ? ` (${s.service})` : ''}`));
  return `<p><b>${esc(host.ip || subject)}</b> - ${host.internal ? 'internal' : 'external'} host, seen in ${host.datasetsSeen || 0} of this tenant's event datasets</p>
    <p class="hint">peers: ${host.peers || 0} (external ${host.extPeerCount || 0}) &middot; conns: ${host.conns || 0} &middot; bytes: ${fmtBytes(host.bytes || 0)} &middot; inbound service: ${host.inboundServiceConns || 0} conns from ${host.inboundServicePeers || 0} peers</p>
    <p class="hint">ports: ${ports}</p>
    <p class="hint">peers: ${peers}</p>
    <p class="hint">hostnames: ${names.length ? names.slice(0, 12).map((h) => esc(h)).join(', ') : 'none from Zeek'}</p>
    <p class="hint">services: ${services.length ? services.slice(0, 10).map((s) => esc(s)).join(', ') : 'none from Zeek'}</p>`;
}
function findingEventRowsHtml(events) {
  if (!events.length) return '<div class="empty">no raw rows in the active dataset match this subject</div>';
  const rows = events.map((e) => {
    const time = e.ts == null ? '-' : new Date(e.ts).toISOString().replace('T', ' ').slice(0, 19);
    const dst = `${e.dst_ip == null ? '-' : e.dst_ip}${e.dst_port == null ? '' : `:${e.dst_port}`}`;
    return `<tr><td>${time}</td><td>${esc(e.src_ip == null ? '-' : e.src_ip)}</td><td>${esc(dst)}</td><td>${esc(e.proto == null ? '-' : e.proto)}</td><td class="hint ev-detail">${eventDetailHtml(e) || '-'}</td></tr>`;
  }).join('');
  return `<div class="ds-scroll"><table class="finding-events"><tr><th>time (UTC)</th><th>src</th><th>dst</th><th>proto</th><th>detail</th></tr>${rows}</table></div>`;
}
function wireFindingActions(f) {
  const msg = $('findingMsg');
  const fbMsg = $('findingFbMsg');
  const noteValue = () => $('findingNote').value.trim();
  const updateDisposition = (rule) => {
    const verdict = rule ? rule.verdict : '';
    for (const b of document.querySelectorAll('.finding-dispositions [data-verdict]')) {
      b.setAttribute('aria-pressed', String(b.dataset.verdict === verdict));
    }
    $('findingFbState').textContent = verdict ? verdictLabel(verdict) : 'none';
    $('findingFbClear').hidden = !rule;
    setHtml($('findingBadge'), rule ? `<span class="note-badge fb-${esc(verdict)}">${esc(verdictLabel(verdict))}</span>` : '');
  };
  const saveNote = async () => {
    if (!state.tenant) return;
    const note = noteValue();
    if (!note) throw new Error('write a note first');
    const r = await apiPost('/api/book/notes', { tenant: state.tenant, hunt: f.hunt, subject: f.subject, detail: f.detail, note });
    book.notes.set(noteKey(f.hunt, f.subject), r.note);
    renderBook();
    $('findingNoteDelete').hidden = false;
    if ($('queueBody')) renderQueue();
  };
  $('findingNoteSave').onclick = async () => {
    try { await saveNote(); setHtml(msg, '<span class="ok">note saved</span>'); }
    catch (err) { setHtml(msg, `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  $('findingNoteDelete').onclick = async () => {
    if (!state.tenant) return;
    try {
      await apiPost('/api/book/notes/delete', { tenant: state.tenant, hunt: f.hunt, subject: f.subject });
      book.notes.delete(noteKey(f.hunt, f.subject));
      renderBook();
      $('findingNote').value = '';
      $('findingNoteDelete').hidden = true;
      if ($('queueBody')) renderQueue();
      setHtml(msg, '<span class="ok">note removed</span>');
    } catch (err) { setHtml(msg, `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  for (const b of document.querySelectorAll('.finding-dispositions [data-verdict]')) {
    b.onclick = async () => {
      if (!state.tenant) return;
      const verdict = b.dataset.verdict;
      try {
        const note = noteValue();
        if (note) {
          const nr = await apiPost('/api/book/notes', { tenant: state.tenant, hunt: f.hunt, subject: f.subject, detail: f.detail, note });
          book.notes.set(noteKey(f.hunt, f.subject), nr.note);
          renderBook();
          $('findingNoteDelete').hidden = false;
        }
        const r = await apiPost('/api/feedback', { tenant: state.tenant, hunt: f.hunt, pattern: f.subject, verdict, note: note || undefined });
        await loadFeedback();
        updateDisposition(r.rule);
        if ($('queueBody')) renderQueue();
        setHtml(fbMsg, `<span class="ok">${esc(verdictLabel(verdict))} saved - re-run hunts to apply</span>`);
        if (note) setHtml(msg, '<span class="ok">note saved</span>');
      } catch (err) { setHtml(fbMsg, `<span class="bad">${esc(err.message || err)}</span>`); }
    };
  }
  $('findingFbClear').onclick = async () => {
    if (!state.tenant) return;
    const current = feedbackFor(f.hunt, f.subject, f.detail);
    if (!current) { updateDisposition(null); return; }
    try {
      await apiPost('/api/feedback/delete', { tenant: state.tenant, id: current.id });
      await loadFeedback();
      updateDisposition(null);
      if ($('queueBody')) renderQueue();
      setHtml(fbMsg, '<span class="ok">feedback cleared</span>');
    } catch (err) { setHtml(fbMsg, `<span class="bad">${esc(err.message || err)}</span>`); }
  };
  const nextStepBtn = $('findingNextStep');
  if (nextStepBtn) nextStepBtn.onclick = () => llmNextStep($('findingNextStepOut'), nextStepBtn, 'LLM next step', (redaction) => ({
    tenant: state.tenant, datasetLabel: state.datasetLabel, mode: 'finding',
    rows: [{ hunt: f.hunt, subject: f.subject, score: f.score, detail: f.detail }], redaction,
  }));
  const exportBtn = $('findingExport');
  if (exportBtn) exportBtn.onclick = async () => {
    if (!state.tenant) return;
    const format = $('findingEvidenceFormat').value;
    const rawLimit = Number($('findingEvidenceRaw').value) || 0;
    await downloadEvidence({ tenant: state.tenant, label: state.datasetLabel, kind: 'finding', format, finding: f, rawLimit }, format, exportBtn, $('findingExportMsg'));
  };
  $('findingBack').onclick = () => {
    showTab('hunts');
    const btn = [...document.querySelectorAll('#queueBody .row-actions .inv-btn')].find((b) => b.dataset.invHunt === f.hunt && b.dataset.invSubject === f.subject)
      || [...document.querySelectorAll('#queueBody .inv-btn')].find((b) => b.dataset.invHunt === f.hunt && b.dataset.invSubject === f.subject);
    if (btn) btn.focus();
  };
}