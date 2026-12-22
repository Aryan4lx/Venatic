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
        <h2>Suggested next step</h2>
        <p class="hint">Asks the configured LLM for one next investigative step from this finding. The suggestion is untrusted and nothing is run automatically - review it and act manually.</p>
        <div class="finding-actions"><button type="button" id="findingNextStep">suggest next step</button></div>
        <div id="findingNextStepOut" aria-live="polite"></div>
      </div>
      <div class="finding-card">
        <h2>Export evidence</h2>
        <p class="hint">Pack includes this finding, feedback, note, thresholds and only the selected raw rows - not the whole log.</p>
        <div class="finding-actions">
          <label class="lbl" for="findingEvidenceFormat">format</label>
          <select id="findingEvidenceFormat"><option value="md">Markdown</option><option value="html">HTML</option><option value="json">JSON</option><option value="ipynb">Notebook</option></select>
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
function playbookProgressFor(pb, label) {
  if (!label) return null;
  return pb.progress.find((p) => p.datasetLabel === label) || { datasetLabel: label, stepIndex: 0, completed: false, updatedAt: '' };
}
function playbookView(step) {
  if (!step.view) return null;
  return book.views.find((v) => v.name.toLowerCase() === step.view.toLowerCase()) || null;
}
function playbookHuntOptions(current) {
  const cat = state.huntCatalog;
  let opts = cat.map((h) => `<option value="${esc(h.id)}" ${h.id === current ? 'selected' : ''}>${esc(h.id)}</option>`).join('');
  if (current && !cat.some((h) => h.id === current)) opts = `<option value="${esc(current)}" selected>${esc(current)}</option>` + opts;
  if (!cat.length && !current) opts = '<option value="">loading catalog...</option>';
  return opts;
}
function playbookViewOptions(current) {
  let opts = '<option value="">no saved view</option>';
  for (const v of book.views) opts += `<option value="${esc(v.name)}" ${v.name.toLowerCase() === String(current || '').toLowerCase() ? 'selected' : ''}>${esc(v.name)}</option>`;
  if (current && !book.views.some((v) => v.name.toLowerCase() === String(current).toLowerCase())) opts += `<option value="${esc(current)}" selected>${esc(current)} (missing)</option>`;
  return opts;
}
function renderPlaybookForm() {
  const f = book.pbForm;
  if (!f) return '';
  const rows = f.steps.map((s, i) => {
    const hunt = String(s.hunt || '');
    const def = state.huntCatalog.find((h) => h.id === hunt);
    const scored = def ? def.supportsThresholds !== false : true;
    return `<li class="pb-step-row" data-row="${i}">
      <span class="pb-step-num">${i + 1}</span>
      <select id="pbHunt${i}" class="pb-hunt" aria-label="step ${i + 1} hunt">${playbookHuntOptions(hunt)}</select>
      <select id="pbView${i}" class="pb-view" aria-label="step ${i + 1} saved view">${playbookViewOptions(s.view)}</select>
      <input id="pbMin${i}" class="pb-min" type="number" min="0" max="100" step="1" value="${esc(s.minScore ?? '')}" placeholder="default" aria-label="step ${i + 1} minimum score override" title="Optional minimum score override for this hunt (0-100); leave blank to keep the tenant threshold" ${scored ? '' : 'disabled'}>
      <input id="pbNote${i}" class="pb-note" type="text" maxlength="500" value="${esc(s.note ?? '')}" placeholder="what to look for" aria-label="step ${i + 1} note">
      <button type="button" class="note-btn pb-remove" data-row="${i}" aria-label="remove step ${i + 1}">remove</button>
    </li>`;
  }).join('');
  return `<form id="pbForm" class="note-editor pb-form">
    <div><b>${f.id ? 'Edit playbook' : 'New playbook'}</b> <span class="hint">ordered steps over existing hunts, saved views, threshold overrides and notes</span></div>
    <label class="lbl" for="pbName">playbook name</label>
    <input id="pbName" type="text" maxlength="80" required value="${esc(f.name || '')}" placeholder="e.g. weekly perimeter check">
    <div class="pb-step-head" aria-hidden="true"><span>#</span><span>hunt</span><span>saved view</span><span>min score</span><span>note</span><span></span></div>
    <ol id="pbSteps" class="pb-step-rows">${rows || '<li class="hint">no steps yet - add one below</li>'}</ol>
    <div class="note-actions">
      <button type="button" class="pb-add">add step</button>
      <button type="submit" class="primary">save playbook</button>
      <button type="button" class="pb-cancel">cancel</button>
      <span id="pbFormMsg" class="hint" aria-live="polite"></span>
    </div>
    <p class="hint">Step runs execute Run all hunts on the active events dataset, apply the step's threshold override and saved view, focus the queue on the step's hunt, and save progress for that dataset. A saved view used in a step must filter detector "all" or the same hunt.</p>
  </form>`;
}
function syncPlaybookFormDom() {
  const f = book.pbForm;
  if (!f) return;
  if ($('pbName')) f.name = $('pbName').value;
  for (const row of document.querySelectorAll('#pbSteps .pb-step-row')) {
    const i = Number(row.dataset.row);
    const step = f.steps[i];
    if (!step) continue;
    step.hunt = row.querySelector('.pb-hunt')?.value ?? step.hunt;
    step.view = row.querySelector('.pb-view')?.value ?? '';
    step.minScore = row.querySelector('.pb-min')?.value ?? '';
    step.note = row.querySelector('.pb-note')?.value ?? '';
  }
}
async function savePlaybookForm() {
  if (!state.tenant) return;
  syncPlaybookFormDom();
  const f = book.pbForm;
  if (!f) return;
  const msg = $('pbFormMsg');
  const name = String(f.name || '').trim();
  if (!name) { setHtml(msg, '<span class="bad">enter a playbook name</span>'); $('pbName')?.focus(); return; }
  if (!f.steps.length) { setHtml(msg, '<span class="bad">add at least one step</span>'); return; }
  const steps = [];
  for (let i = 0; i < f.steps.length; i++) {
    const s = f.steps[i];
    const hunt = String(s.hunt || '').trim();
    if (!hunt) { setHtml(msg, `<span class="bad">step ${i + 1}: choose a hunt</span>`); return; }
    const step = { hunt };
    const view = String(s.view || '').trim();
    if (view) step.view = view;
    const min = String(s.minScore ?? '').trim();
    if (min !== '') {
      if (!/^\d+$/.test(min) || Number(min) < 0 || Number(min) > 100) { setHtml(msg, `<span class="bad">step ${i + 1}: threshold override must be an integer 0-100</span>`); return; }
      step.minScore = Number(min);
    }
    const note = String(s.note || '').trim();
    if (note) step.note = note;
    steps.push(step);
  }
  const btn = document.querySelector('#pbForm button[type="submit"]');
  setBusy(btn, true);
  try {
    const body = { tenant: state.tenant, name, steps };
    if (f.id) body.id = f.id;
    const r = await apiPost('/api/playbooks', body);
    const pb = r.playbook;
    const i = book.playbooks.findIndex((x) => x.id === pb.id);
    if (i >= 0) book.playbooks[i] = pb; else book.playbooks.push(pb);
    book.playbooks.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }) || a.id - b.id);
    book.pbForm = null;
    renderBook();
    setHtml($('bookMsg'), `<div class="ok">playbook saved: ${esc(pb.name)}</div>`);
  } catch (err) {
    setHtml(msg, `<span class="bad">${esc(err.message || err)}</span>`);
    setBusy(btn, false);
  }
}
function playbookStepHtml(step, current, done) {
  const view = playbookView(step);
  const viewText = step.view ? `${esc(step.view)}${view ? '' : ' <span class="warn">(missing)</span>'}` : '<span class="hint">-</span>';
  const minText = step.minScore !== undefined ? `&ge; ${step.minScore}` : '<span class="hint">default</span>';
  const stateLabel = done ? 'done' : current ? 'current' : 'pending';
  return `<li class="pb-step ${stateLabel}" ${current ? 'aria-current="step"' : ''}>
    <span class="pb-state">${stateLabel}</span>
    <div class="pb-step-main"><b>${esc(step.hunt)}</b>${step.note ? ` - <span class="hint">${esc(step.note)}</span>` : ''}</div>
    <div class="pb-step-meta">view ${viewText} &middot; threshold ${minText}</div>
  </li>`;
}
function renderPlaybookCard(pb) {
  const label = state.datasetLabel;
  const prog = playbookProgressFor(pb, label);
  const total = pb.steps.length;
  const stepIndex = prog ? Math.min(prog.stepIndex, total) : 0;
  const completed = total > 0 && stepIndex >= total;
  const current = completed ? -1 : stepIndex;
  const stepsHtml = pb.steps.map((s, i) => playbookStepHtml(s, i === current, i < stepIndex)).join('');
  const progressText = !label
    ? 'select an events dataset to resume'
    : completed ? `complete for ${esc(label)} (${total} of ${total} steps)` : `step ${stepIndex + 1} of ${total} for ${esc(label)}`;
  const actions = [];
  if (label && !completed) actions.push(`<button type="button" class="primary pb-run" data-id="${pb.id}" aria-label="run step ${stepIndex + 1} of playbook ${esc(pb.name)}">run step ${stepIndex + 1}</button>`);
  if (prog && (stepIndex > 0 || completed)) actions.push(`<button type="button" class="pb-reset" data-id="${pb.id}" aria-label="reset progress for playbook ${esc(pb.name)} on ${esc(label || 'dataset')}">reset progress</button>`);
  actions.push(`<button type="button" class="pb-suggest" data-id="${pb.id}" aria-label="suggest next step for playbook ${esc(pb.name)}">suggest next step</button>`);
  actions.push(`<button type="button" class="pb-edit" data-id="${pb.id}" aria-label="edit playbook ${esc(pb.name)}">edit</button>`);
  actions.push(`<button type="button" class="pb-export" data-id="${pb.id}" aria-label="export playbook ${esc(pb.name)} as JSON">export JSON</button>`);
  actions.push(`<button type="button" class="note-btn pb-del" data-id="${pb.id}" aria-label="remove playbook ${esc(pb.name)}">remove</button>`);
  return `<article class="pb-card" aria-labelledby="pbTitle-${pb.id}">
    <div class="pb-card-head"><h3 id="pbTitle-${pb.id}">${esc(pb.name)}</h3><span class="meta">${progressText}</span></div>
    <ol class="pb-steps">${stepsHtml || '<li class="hint">no steps</li>'}</ol>
    <div class="note-actions pb-actions">${actions.join('')}</div>
    <div class="pb-next" id="pbNextOut-${pb.id}" aria-live="polite"></div>
  </article>`;
}
function playbookFileName(tenant, name) {
  const slug = (s) => String(s).replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || 'playbook';
  return `venatic-playbook-${slug(tenant)}-${slug(name)}.json`;
}
async function exportPlaybookDoc(pb) {
  try {
    setHtml($('bookMsg'), '<span class="hint">preparing playbook export...</span>');
    const doc = await apiPost('/api/playbooks/export', { tenant: state.tenant, id: pb.id, label: state.datasetLabel || null });
    const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = playbookFileName(state.tenant, pb.name);
    a.click();
    URL.revokeObjectURL(a.href);
    setHtml($('bookMsg'), `<div class="ok">exported playbook '${esc(pb.name)}' with its ${esc(doc.manifest.schema)} manifest</div>`);
  } catch (err) { showError($('bookMsg'), err); }
}
async function runPlaybookStep(pb) {
  const msg = $('bookMsg');
  if (!state.tenant) return;
  const tenant = state.tenant;
  const label = state.datasetLabel;
  if (!label) { setHtml(msg, '<div class="bad">select an events dataset before running a playbook step</div>'); return; }
  const prog = playbookProgressFor(pb, label);
  const stepIndex = Math.min(prog.stepIndex, pb.steps.length);
  if (stepIndex >= pb.steps.length) return;
  const step = pb.steps[stepIndex];
  const view = playbookView(step);
  const btn = document.querySelector(`#bookOut .pb-run[data-id="${pb.id}"]`);
  setBusy(btn, true);
  setHtml(msg, `<span class="hint">running step ${stepIndex + 1} of ${esc(pb.name)} on ${esc(label)}...</span>`);
  try {
    if (step.minScore !== undefined) await apiPost('/api/thresholds', { tenant, hunt: step.hunt, minScore: step.minScore });
    showTab('hunts');
    const ok = await runAll();
    if (!ok) throw new Error('hunt run did not finish - check the Hunts tab for the error');
    if (state.tenant === tenant && state.datasetLabel === label && $('qSev')) {
      if (view) {
        applySavedView(view.id);
      } else {
        $('qSev').value = 'all';
        ensureOption($('qSort'), 'score');
        $('qSort').value = 'score';
        $('qSearch').value = '';
        $('qGroup').checked = true;
        $('qViewName').value = '';
        if (typeof syncViewDelete === 'function') syncViewDelete();
      }
      ensureOption($('qDet'), step.hunt);
      $('qDet').value = step.hunt;
      queue.page = 0;
      saveQueueFilters();
      renderQueue();
    }
    if (step.minScore !== undefined) loadThresholds();
    const r = await apiPost('/api/playbooks/progress', { tenant, id: pb.id, datasetLabel: label, stepIndex: stepIndex + 1 });
    const i = book.playbooks.findIndex((x) => x.id === pb.id);
    if (i >= 0) {
      book.playbooks[i].progress = [...book.playbooks[i].progress.filter((x) => x.datasetLabel !== label), r.progress].sort((a, b) => a.datasetLabel.localeCompare(b.datasetLabel));
    }
    setHtml(msg, `<div class="ok">step ${stepIndex + 1} done for ${esc(label)}${step.view && !view ? ` - saved view '${esc(step.view)}' is missing, filtered by hunt only` : ''}; queue focused on ${esc(step.hunt)}</div>`);
    renderBook();
  } catch (err) {
    setHtml(msg, `<div class="bad">${esc(err.message || err)}</div>`);
  } finally {
    setBusy(btn, false);
  }
}
async function resetPlaybookProgress(pb) {
  if (!state.tenant || !state.datasetLabel) return;
  try {
    const r = await apiPost('/api/playbooks/progress', { tenant: state.tenant, id: pb.id, datasetLabel: state.datasetLabel, stepIndex: 0 });
    const i = book.playbooks.findIndex((x) => x.id === pb.id);
    if (i >= 0) book.playbooks[i].progress = [...book.playbooks[i].progress.filter((x) => x.datasetLabel !== state.datasetLabel), r.progress].sort((a, b) => a.datasetLabel.localeCompare(b.datasetLabel));
    renderBook();
    setHtml($('bookMsg'), `<div class="ok">progress reset for ${esc(pb.name)} on ${esc(state.datasetLabel)}</div>`);
  } catch (err) { showError($('bookMsg'), err); }
}
function renderBook() {
  const out = $('bookOut');
  if (!out) return;
  const notes = [...book.notes.values()].sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)) || b.id - a.id);
  let html = `<h2>Playbooks (${book.playbooks.length})</h2>
    <p class="hint">Named runbooks per tenant: ordered steps over existing hunts, saved filters, threshold overrides and notes. Progress resumes per events dataset; exported JSON carries a <code>venatic.run.v1</code> manifest.</p>
    <div class="pb-toolbar"><button type="button" id="pbNew">new playbook</button><span class="hint">step runs use the active events dataset</span></div>
    <div id="pbFormOut">${renderPlaybookForm()}</div>`;
  if (!book.playbooks.length) html += '<div class="empty">no playbooks yet - create one to turn hunts and saved views into a resumable runbook</div>';
  else html += book.playbooks.map(renderPlaybookCard).join('');
  html += `<h2>Annotated findings (${notes.length})</h2>`;
  if (!notes.length) html += '<div class="empty">no notes yet - run all hunts and press note on a triage row</div>';
  else html += `<div class="book-scroll"><table><tr><th>hunt</th><th>subject</th><th>finding</th><th>note</th><th>updated</th><th></th></tr>${notes.map((n) => `<tr><td>${esc(n.hunt)}</td><td><b>${esc(n.subject)}</b></td><td class="hint">${esc(n.detail || '-')}</td><td>${esc(n.note)}</td><td class="hint">${esc(n.updatedAt)}</td><td><button type="button" class="book-note-del" data-hunt="${esc(n.hunt)}" data-subject="${esc(n.subject)}" aria-label="remove note ${esc(n.subject)}">remove</button></td></tr>`).join('')}</table></div>`;
  html += `<h2>Saved views (${book.views.length})</h2>`;
  if (!book.views.length) html += '<div class="empty">no saved views yet - run all hunts and save the current queue filters</div>';
  else html += `<div class="book-scroll"><table><tr><th>name</th><th>filters</th><th>updated</th><th></th></tr>${book.views.map((v) => `<tr><td><b>${esc(v.name)}</b></td><td class="hint">${esc(viewSummary(v))}</td><td class="hint">${esc(v.updatedAt)}</td><td><button type="button" class="book-view-del" data-id="${v.id}" aria-label="remove saved view ${esc(v.name)}">remove</button></td></tr>`).join('')}</table></div>`;
  setHtml(out, html);
  if ($('pbNew')) $('pbNew').onclick = () => {
    book.pbForm = { name: '', steps: [{ hunt: state.huntCatalog[0]?.id || 'beaconing', view: '', minScore: '', note: '' }] };
    renderBook();
    $('pbName')?.focus();
  };
  if ($('pbForm')) {
    const form = $('pbForm');
    form.onsubmit = async (ev) => { ev.preventDefault(); await savePlaybookForm(); };
    form.querySelector('.pb-add').onclick = () => {
      syncPlaybookFormDom();
      book.pbForm.steps.push({ hunt: state.huntCatalog[0]?.id || 'beaconing', view: '', minScore: '', note: '' });
      renderBook();
      const rows = out.querySelectorAll('.pb-step-row .pb-hunt');
      rows[rows.length - 1]?.focus();
    };
    form.querySelector('.pb-cancel').onclick = () => { book.pbForm = null; renderBook(); };
    for (const b of form.querySelectorAll('.pb-remove')) b.onclick = () => {
      syncPlaybookFormDom();
      book.pbForm.steps.splice(Number(b.dataset.row), 1);
      renderBook();
    };
    for (const sel of form.querySelectorAll('.pb-hunt')) sel.onchange = () => {
      const row = sel.closest('.pb-step-row');
      const min = row.querySelector('.pb-min');
      const def = state.huntCatalog.find((h) => h.id === sel.value);
      if (def && def.supportsThresholds === false) { min.value = ''; min.disabled = true; } else { min.disabled = false; }
    };
  }
  for (const b of out.querySelectorAll('.pb-edit')) b.onclick = () => {
    const pb = book.playbooks.find((x) => x.id === Number(b.dataset.id));
    if (!pb) return;
    book.pbForm = { id: pb.id, name: pb.name, steps: pb.steps.map((s) => ({ hunt: s.hunt, view: s.view || '', minScore: s.minScore ?? '', note: s.note || '' })) };
    renderBook();
    $('pbName')?.focus();
  };
  for (const b of out.querySelectorAll('.pb-run')) b.onclick = () => {
    const pb = book.playbooks.find((x) => x.id === Number(b.dataset.id));
    if (pb) void runPlaybookStep(pb);
  };
  for (const b of out.querySelectorAll('.pb-reset')) b.onclick = () => {
    const pb = book.playbooks.find((x) => x.id === Number(b.dataset.id));
    if (pb) void resetPlaybookProgress(pb);
  };
  for (const b of out.querySelectorAll('.pb-export')) b.onclick = () => {
    const pb = book.playbooks.find((x) => x.id === Number(b.dataset.id));
    if (pb) void exportPlaybookDoc(pb);
  };
  for (const b of out.querySelectorAll('.pb-suggest')) b.onclick = () => {
    const pb = book.playbooks.find((x) => x.id === Number(b.dataset.id));
    if (!pb) return;
    const prog = playbookProgressFor(pb, state.datasetLabel);
    const total = pb.steps.length;
    const stepIndex = prog ? Math.min(prog.stepIndex, total) : 0;
    const completed = total > 0 && stepIndex >= total;
    llmNextStep(document.querySelector(`#pbNextOut-${pb.id}`), b, 'LLM next step', (redaction) => ({
      tenant: state.tenant, datasetLabel: state.datasetLabel || 'unknown', mode: 'playbook',
      playbook: { name: pb.name, currentStep: completed ? null : stepIndex, steps: pb.steps.map((s) => ({ hunt: s.hunt, view: s.view || '', minScore: s.minScore ?? null, note: s.note || '' })) },
      redaction,
    }));
  };
  for (const b of out.querySelectorAll('.pb-del')) b.onclick = async () => {
    if (!state.tenant) return;
    const pb = book.playbooks.find((x) => x.id === Number(b.dataset.id));
    if (!pb) return;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'confirm remove';
      b.setAttribute('aria-label', `confirm removing playbook ${pb.name}`);
      return;
    }
    try {
      await apiPost('/api/playbooks/delete', { tenant: state.tenant, id: pb.id });
      book.playbooks = book.playbooks.filter((x) => x.id !== pb.id);
      if (book.pbForm && book.pbForm.id === pb.id) book.pbForm = null;
      renderBook();
      setHtml($('bookMsg'), `<div class="ok">playbook removed: ${esc(pb.name)}</div>`);
    } catch (err) { showError($('bookMsg'), err); }
  };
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
  if (!state.tenant) { book.notes.clear(); book.views = []; book.playbooks = []; renderBook(); renderOverview(); return; }
  const gen = renderGen;
  try {
    if (!state.huntCatalog.length) await loadHuntCatalog();
    const [r, pr] = await Promise.all([api('/api/book'), api('/api/playbooks')]);
    if (gen !== renderGen) return;
    book.notes = new Map((r.notes ?? []).map((n) => [noteKey(n.hunt, n.subject), n]));
    book.views = r.queries ?? [];
    book.playbooks = pr.playbooks ?? [];
    renderBook();
    renderOverview();
    if ($('queueBody')) { renderSavedViews(); renderQueue(); }
  } catch (err) { if (gen === renderGen) showError($('bookMsg'), err); }
}
$('refreshBook').onclick = () => loadBook();
$('playbookImportBtn').onclick = () => $('playbookImportFile').click();
$('playbookImportFile').onchange = async () => {
  const input = $('playbookImportFile');
  const file = input.files && input.files[0];
  if (!file || !state.tenant) return;
  const msg = $('bookMsg');
  try {
    const text = await file.text();
    let doc;
    try { doc = JSON.parse(text); } catch { throw new Error('playbook file is not valid JSON'); }
    const r = await apiPost('/api/playbooks/import', { tenant: state.tenant, doc });
    await loadBook();
    setHtml(msg, `<div class="ok">playbook imported: ${esc(r.playbook.name)}</div>`);
  } catch (err) { showError(msg, err); }
  finally { input.value = ''; }
};
