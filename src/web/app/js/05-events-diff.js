function eventDetailHtml(e) {
  const parts = [];
  if (e.dst_host) parts.push(esc(e.dst_host));
  if (e.qtype) parts.push(esc(`${e.qtype}${e.rcode ? ` ${e.rcode}` : ''}${e.dns_answers ? ` -> ${e.dns_answers}` : ''}`));
  if (e.uri) parts.push(esc(`${e.method ? `${e.method} ` : ''}${e.uri}${e.status != null ? ` -> ${e.status}` : ''}`));
  if (e.user_agent) parts.push(esc(`UA ${e.user_agent}`));
  if (e.raw_line) {
    const raw = String(e.raw_line);
    parts.push(`<span class="mono">${esc(raw.length > 200 ? `${raw.slice(0, 197)}...` : raw)}</span>`);
  }
  return parts.join(' | ');
}

function localInputIso(id, label) {
  const value = $(id).value;
  if (!value) return undefined;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) throw new Error(`invalid ${label} time`);
  return d.toISOString();
}

async function saveStreamResponse(res, filename) {
  if (typeof window.showSaveFilePicker === 'function' && res.body) {
    let handle = null;
    try {
      handle = await window.showSaveFilePicker({ suggestedName: filename, types: [{ description: 'CSV', accept: { 'text/csv': ['.csv'] } }] });
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      // picker blocked or unavailable - fall back to the anchor download
    }
    if (handle) {
      const writable = await handle.createWritable();
      await res.body.pipeTo(writable);
      return;
    }
  }
  const blob = await res.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function downloadEventsCsv(qs, label) {
  const btn = $('evExport');
  const errBox = $('evExportOut');
  setBusy(btn, true);
  setHtml(errBox, '');
  try {
    const res = await fetch(`/api/events-csv?${qs}`, { headers: tokenHeaders() });
    if (res.status === 401) {
      promptToken();
      throw new Error('dashboard is locked - enter the password to continue');
    }
    if (!res.ok) {
      let msg = res.statusText;
      try {
        const body = await res.json();
        if (body.error) msg = body.error;
      } catch {
        // non-JSON error body
      }
      throw new Error(msg);
    }
    const part = String(label).replace(/[^a-zA-Z0-9._-]+/g, '_') || 'dataset';
    await saveStreamResponse(res, `venatic-events-${part}.csv`);
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    showError(errBox, err);
  } finally {
    setBusy(btn, false);
  }
}

async function downloadEvidence(body, format, btn, msgEl) {
  setBusy(btn, true);
  if (msgEl) setHtml(msgEl, '');
  try {
    const res = await fetch('/api/evidence', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...tokenHeaders() },
      body: JSON.stringify(body),
    });
    if (res.status === 401) {
      promptToken();
      throw new Error('dashboard is locked - enter the password to continue');
    }
    if (!res.ok) {
      let message = res.statusText;
      try {
        const data = await res.json();
        if (data.error) message = data.error;
      } catch {
        // non-JSON error body
      }
      throw new Error(message);
    }
    const blob = await res.blob();
    const cd = res.headers.get('content-disposition') || '';
    const m = /filename="([^"]+)"/.exec(cd);
    const filename = m ? m[1] : `venatic-evidence.${format}`;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (err) {
    if (msgEl) showError(msgEl, err);
  } finally {
    setBusy(btn, false);
  }
}

const EVENT_PAGE = 200;
async function loadEventPage(filters, offset) {
  const out = $('evOut');
  const r = await api('/api/events', { ...filters, limit: EVENT_PAGE, offset });
  const label = filters.label;
  if (!r.total) {
    setHtml(out, '<div class="empty">no raw rows match this filter in the selected dataset</div>');
    return;
  }
  const qs = new URLSearchParams({ tenant: state.tenant });
  for (const [k, v] of Object.entries(filters)) if (v !== undefined) qs.set(k, String(v));
  const start = offset + 1;
  const end = offset + r.events.length;
  const pagerHtml = r.total > EVENT_PAGE || offset > 0
    ? `<div class="pager"><button type="button" id="evPrev" ${offset <= 0 ? 'disabled' : ''}>previous</button><span class="hint">page ${Math.floor(offset / EVENT_PAGE) + 1} of ${Math.ceil(r.total / EVENT_PAGE)}</span><button type="button" id="evNext" ${end >= r.total ? 'disabled' : ''}>next</button></div>`
    : '';
  const rowsHtml = r.events.length
    ? `<div class="ds-scroll"><table><tr><th>time (UTC)</th><th>src</th><th>dst</th><th>proto</th><th>action</th><th>app</th><th>rule</th><th>user</th><th>file</th><th class="num">sent</th><th class="num">recv</th><th>detail</th></tr>
      ${r.events.map((e) => {
        const time = e.ts == null ? '-' : new Date(e.ts).toISOString().replace('T', ' ').slice(0, 19);
        const dst = `${e.dst_ip ?? '-'}${e.dst_port != null ? `:${e.dst_port}` : ''}`;
        const rule = e.rule_name || e.rule_id || '-';
        const file = e.file_name || (e.file_hash ? `${String(e.file_hash).slice(0, 12)}...` : '-');
        return `<tr><td>${time}</td><td>${esc(e.src_ip ?? '-')}</td><td>${esc(dst)}</td><td>${esc(e.proto ?? '-')}</td><td>${esc(e.action ?? '-')}</td><td>${esc(e.app ?? '-')}</td><td>${esc(rule)}</td><td>${esc(e.user_name ?? '-')}</td><td>${esc(file)}</td><td class="num">${fmtBytes(e.bytes_sent)}</td><td class="num">${fmtBytes(e.bytes_recv)}</td><td class="hint ev-detail">${eventDetailHtml(e) || '-'}</td></tr>`;
      }).join('')}</table></div>`
    : '<div class="empty">no rows on this page</div>';
  setHtml(out, `<p class="hint">showing ${start.toLocaleString()}-${end.toLocaleString()} of ${r.total.toLocaleString()} newest matching row${r.total === 1 ? '' : 's'} (page size ${EVENT_PAGE}; CSV exports all matches) in ${esc(r.dataset.label)} <button id="evExport" type="button">download CSV</button></p><div id="evExportOut" aria-live="polite"></div>
    ${pagerHtml}
    ${rowsHtml}`);
  $('evExport').onclick = () => downloadEventsCsv(qs.toString(), label);
  const go = async (next, btn) => {
    setBusy(btn, true);
    try { await loadEventPage(filters, next); }
    catch (err) { showError(out, err); }
  };
  if ($('evPrev')) $('evPrev').onclick = (e) => { void go(Math.max(0, offset - EVENT_PAGE), e.currentTarget); };
  if ($('evNext')) $('evNext').onclick = (e) => { void go(offset + EVENT_PAGE, e.currentTarget); };
}
async function runEventSearch(ev) {
  ev.preventDefault();
  if (state.tenant == null) return;
  const out = $('evOut');
  const label = $('evDs').value;
  if (!label) { setHtml(out, '<div class="empty">no events dataset available</div>'); return; }
  saveEventFilters();
  const btn = $('evForm').querySelector('button');
  setBusy(btn, true);
  try {
    const filters = {
      label,
      src: $('evSrc').value.trim() || undefined,
      dst: $('evDst').value.trim() || undefined,
      port: $('evPort').value.trim() || undefined,
      proto: $('evProto').value.trim() || undefined,
      action: $('evAction').value || undefined,
      app: $('evApp').value.trim() || undefined,
      rule: $('evRule').value.trim() || undefined,
      user: $('evUser').value.trim() || undefined,
      fileHash: $('evFileHash').value.trim() || undefined,
      from: localInputIso('evFrom', 'from'),
      to: localInputIso('evTo', 'to'),
      q: $('evQ').value.trim() || undefined,
    };
    await loadEventPage(filters, 0);
  } catch (err) {
    showError(out, err);
  } finally {
    setBusy(btn, false);
  }
}
$('evForm').onsubmit = runEventSearch;

// ---------- diff ----------
function fillDiffSelect(sel, dns, events, value) {
  setHtml(sel, '');
  const addGroup = (label, items) => {
    if (!items.length) return;
    const g = document.createElement('optgroup');
    g.label = label;
    for (const d of items) {
      const o = document.createElement('option');
      o.value = d.label;
      o.textContent = `${d.label} - ${d.row_count.toLocaleString()} rows, ${age(d.imported_at)}`;
      g.appendChild(o);
    }
    sel.appendChild(g);
  };
  addGroup('DNS baselines', dns);
  addGroup('event data', events);
  if (!dns.length && !events.length) {
    const o = document.createElement('option');
    o.textContent = 'none available';
    sel.appendChild(o);
  }
  sel.disabled = !dns.length && !events.length;
  if (value) sel.value = value;
}

function syncDiffSelects(changed) {
  const from = $('diffFrom'), to = $('diffTo');
  const kindOf = (label) => (state.datasets.find((d) => d.label === label) || {}).kind;
  const fromKind = kindOf(from.value), toKind = kindOf(to.value);
  if (!fromKind || !toKind || fromKind === toKind) return;
  const targetKind = changed === 'from' ? fromKind : toKind;
  const same = state.datasets.filter((d) => d.kind === targetKind); // newest first
  if (!same.length) return;
  if (changed === 'from') to.value = same[0].label;
  else from.value = same[same.length - 1].label;
}

async function loadDiffPage(from, to, limit, offset, gen) {
  const out = $('diffOut');
  const d = await api('/api/diff', { from, to, limit, offset });
  if (gen !== renderGen) return;
  const c = d.counts;
  const kind = d.kind === 'events' ? 'events' : 'dns';
  const target = kind === 'events' ? 'destinations' : 'hostnames';
  const countLabel = kind === 'events' ? 'events' : 'queries';
  const lastLabel = kind === 'events' ? 'last seen events' : 'last seen queries';
  const pageNote = (rows, total) => {
    if (!rows.length) return `<div class="empty">no rows on this page (${total.toLocaleString()} total)</div>`;
    if (total <= rows.length && offset === 0) return '';
    return `<span class="hint">rows ${(offset + 1).toLocaleString()}-${(offset + rows.length).toLocaleString()} of ${total.toLocaleString()} (paged server-side)</span>`;
  };
  const addedTable = d.added.length ? `<table><tr><th>${target}</th><th style="text-align:right">${countLabel}</th></tr>
    ${d.added.map((r) => `<tr><td>${esc(r.hostname)}</td><td class="num">${r.count ?? '-'}</td></tr>`).join('')}</table>` : '';
  const changedTable = d.changed.length ? `<table><tr><th>${target}</th><th style="text-align:right">before</th><th style="text-align:right">after</th><th style="text-align:right">delta</th></tr>
    ${d.changed.map((r) => `<tr><td>${esc(r.hostname)}</td><td class="num">${r.oldCount}</td><td class="num">${r.newCount}</td>
      <td class="num ${r.delta > 0 ? 'up' : 'down'}">${r.delta > 0 ? '+' : ''}${r.delta.toLocaleString()}</td></tr>`).join('')}</table>` : '';
  const removedTable = d.removed.length ? `<table><tr><th>${target}</th><th style="text-align:right">${lastLabel}</th></tr>
    ${d.removed.map((r) => `<tr><td>${esc(r.hostname)}</td><td class="num">${r.count ?? '-'}</td></tr>`).join('')}</table>` : '';
  let html = `
    <div class="chips">
      <div class="chip new"><b>${c.added.toLocaleString()}</b><small>new</small></div>
      <div class="chip removed"><b>${c.removed.toLocaleString()}</b><small>removed</small></div>
      <div class="chip changed"><b>${c.changed.toLocaleString()}</b><small>changed</small></div>
      <div class="chip unchanged"><b>${c.unchanged.toLocaleString()}</b><small>unchanged</small></div>
    </div>
    <div class="meta">${esc(dsMeta(d.baseline))} &rarr; ${esc(dsMeta(d.incoming))}</div>`;
  const showPager = [c.added, c.changed, c.removed].some((n) => n > limit) || offset > 0;
  if (showPager) {
    html += `<div class="pager"><button type="button" id="diffPrev" ${offset <= 0 ? 'disabled' : ''}>previous</button><span class="hint">showing up to ${limit} rows per section starting at row ${(offset + 1).toLocaleString()}</span><button type="button" id="diffNext" ${![c.added, c.changed, c.removed].some((n) => n > offset + limit) ? 'disabled' : ''}>next</button></div>`;
  }
  if (c.added) {
    html += `<h2 style="color:var(--red)">NEW ${target} (${c.added.toLocaleString()})</h2>` + pageNote(d.added, c.added) + addedTable;
  }
  if (c.changed) {
    html += `<h2 style="color:var(--yellow)">CHANGED (${c.changed.toLocaleString()})</h2>` + pageNote(d.changed, c.changed) + changedTable;
  }
  if (c.removed) {
    html += `<details><summary>REMOVED ${target} (${c.removed.toLocaleString()})</summary>` + pageNote(d.removed, c.removed) + removedTable + '</details>';
  }
  if (!c.added && !c.removed && !c.changed) html += '<div class="empty">identical datasets - nothing to hunt here</div>';
  setHtml(out, html);
  const go = async (next, btn) => {
    setBusy(btn, true);
    try { await loadDiffPage(from, to, limit, next, gen); }
    catch (err) { if (gen === renderGen) showError(out, err); }
  };
  if ($('diffPrev')) $('diffPrev').onclick = (e) => { void go(Math.max(0, offset - limit), e.currentTarget); };
  if ($('diffNext')) $('diffNext').onclick = (e) => { void go(offset + limit, e.currentTarget); };
}

async function runDiff() {
  const out = $('diffOut');
  const from = $('diffFrom').value, to = $('diffTo').value;
  if (!from || !to) return;
  const gen = renderGen;
  diffPair = null;
  $('diffExport').disabled = true;
  setHtml($('diffExportOut'), '');
  setBusy($('runDiff'), true);
  try {
    await loadDiffPage(from, to, 100, 0, gen);
    if (gen === renderGen) {
      diffPair = { from, to };
      $('diffExport').disabled = false;
    }
  } catch (err) { if (gen === renderGen) showError(out, err); }
  finally { setBusy($('runDiff'), false); }
}

async function downloadDiffCsv() {
  const pair = diffPair;
  if (!pair) return;
  const btn = $('diffExport');
  setBusy(btn, true);
  setHtml($('diffExportOut'), '');
  try {
    const qs = new URLSearchParams({ tenant: state.tenant, from: pair.from, to: pair.to }).toString();
    const res = await fetch(`/api/diff-csv?${qs}`, { headers: tokenHeaders() });
    if (res.status === 401) { promptToken(); throw new Error('dashboard is locked - enter the password to continue'); }
    if (!res.ok) {
      let msg = res.statusText;
      try {
        const body = await res.json();
        if (body.error) msg = body.error;
      } catch {
        // non-JSON error body
      }
      throw new Error(msg);
    }
    const part = (s) => String(s).replace(/[^a-zA-Z0-9._-]+/g, '_') || 'dataset';
    await saveStreamResponse(res, `venatic-${part(pair.from)}-vs-${part(pair.to)}.csv`);
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    showError($('diffExportOut'), err);
  } finally {
    setBusy(btn, false);
    if (!diffPair) btn.disabled = true;
  }
}
