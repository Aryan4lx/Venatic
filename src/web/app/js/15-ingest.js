// ---------- ingest: auto-detect -> preview -> import ----------
let pendingImport = null;

function importSelectionKey(tenant) {
  const picked = [...$('upFiles').files, ...$('upFolder').files];
  const files = picked.map((f) => `${f.name}:${f.size}:${f.lastModified}`).join('|');
  return [tenant, $('ingPath').value.trim(), $('ingLabel').value.trim(), files].join('\u0000');
}

function invalidateImportPreview() {
  pendingImport = null;
  setHtml($('importPreviewOut'), '');
}

function readImportSelection(tenant) {
  const path = $('ingPath').value.trim();
  const picked = [...$('upFiles').files, ...$('upFolder').files];
  if (!tenant) throw new Error('tenant name is required');
  if (!path && !picked.length) throw new Error('enter a server path or choose files/folder first');
  if (path && picked.length) throw new Error('provide a server path or choose files/folder, not both');
  return { path, picked };
}

// ---------- browser upload: detect -> stage -> import ----------

// kind detection mirrors the CLI importers: Zeek by # headers, SIEM exports by
// key=value lines, JSON/NDJSON by container/extension, syslog by RFC header,
// DNS baseline by .csv; other .gz is assumed Zeek (.log.gz).
async function sniffKind(file) {
  const name = file.name.toLowerCase();
  if (/classify_prefix/i.test(name)) return 'prefixes';
  if (name.endsWith('.csv')) {
    const head = await file.slice(0, 4096).text();
    const first = head.split('\n').find((l) => l.trim() !== '') ?? '';
    const header = first.replace(/^\uFEFF/, '').toLowerCase().split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
    if (header.includes('prefix') || header.includes('payload_prefix')) return 'prefixes';
    return 'dns-csv';
  }
  if (/\.(json|jsonl|ndjson)(\.gz)?$/.test(name)) return 'json';
  if (name.endsWith('.evtx')) return 'evtx';
  if (name.endsWith('.gz')) return 'zeek';
  const head = await file.slice(0, 4096).text();
  const first = head.split('\n').find((l) => l.trim() !== '') ?? '';
  if (head.includes('classify_prefix')) return 'prefixes';
  if (head.startsWith('ElfFile\u0000')) return 'evtx';
  if (first.startsWith('#separator')) return 'zeek'; // zeek-specific directive (IIS W3C also uses # lines)
  if (first.startsWith('#')) return 'siem';
  if (/^[A-Za-z_][\w.-]*=/.test(first)) return 'siem';
  if (/^\s*[\[{]/.test(first)) return 'json';
  if (/^<\d{1,3}>/.test(first) || /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s/.test(first) || /^%ASA-/.test(first)) return 'syslog';
  return null;
}

async function stageFile(file, dir) {
  const q = `?name=${encodeURIComponent(file.name)}${dir ? `&dir=${encodeURIComponent(dir)}` : ''}`;
  const res = await fetch(`/api/stage${q}`, { method: 'POST', headers: tokenHeaders(), body: file });
  if (res.status === 401) { promptToken(); throw new Error('dashboard is locked - enter the password to continue'); }
  const b = await res.json();
  if (!res.ok) throw new Error(b.error || `staging ${file.name} failed (${res.status})`);
  return `${b.dir}/${b.file}`; // per-file importers want the file path; the zeek importer accepts a dir too
}

async function stageUploadTargets(picked, label, notes) {
  const plan = new Map(); // kind -> File[]
  for (const f of picked) {
    const kind = await sniffKind(f);
    if (!kind) { notes.push(`<div class="meta">skipped ${esc(f.name)} - not a recognizable log (Zeek # headers, SIEM key=value, JSON/NDJSON, syslog, EVTX, or .csv)</div>`); continue; }
    if (!plan.has(kind)) plan.set(kind, []);
    plan.get(kind).push(f);
  }
  const stem = (f) => f.name.replace(/\.(log|txt|csv|json|jsonl|ndjson|evtx)(\.gz)?$/i, '');
  const targets = [];
  const zeek = plan.get('zeek') ?? [];
  const folderFiles = zeek.filter((f) => f.webkitRelativePath);
  if (folderFiles.length) {
    // a picked folder is one Zeek dataset, named after the folder; a same-named
    // log from a nested subfolder is skipped with a note, never overwritten
    let importPath = '';
    for (const f of folderFiles) {
      try {
        const p = await stageFile(f, importPath ? importPath.slice(0, importPath.lastIndexOf('/')) : undefined);
        if (!importPath) importPath = p; // first success fixes the shared dir for the rest
      } catch (err) {
        notes.push(`<div class="meta">skipped ${esc(f.webkitRelativePath)} - ${esc(err.message)}</div>`);
      }
    }
    if (importPath) {
      const folder = folderFiles[0].webkitRelativePath.split('/')[0];
      targets.push({ path: importPath.slice(0, importPath.lastIndexOf('/')), label: folder, cleanup: true });
    }
  }
  for (const f of zeek.filter((x) => !x.webkitRelativePath)) {
    targets.push({ path: await stageFile(f), label: stem(f), cleanup: true });
  }
  for (const kind of ['siem', 'json', 'syslog', 'evtx', 'dns-csv', 'prefixes']) {
    for (const f of plan.get(kind) ?? []) {
      targets.push({ path: await stageFile(f), label: stem(f), cleanup: true });
    }
  }
  if (label && targets.length === 1) targets[0].label = label;
  else if (label && targets.length > 1) {
    notes.push(`<div class="meta">note: the label '${esc(label)}' was not applied - the upload produced ${targets.length} datasets, each got a per-file or per-folder name</div>`);
  }
  return targets;
}

async function buildImportTargets(path, picked, notes) {
  if (path) return [{ path, label: $('ingLabel').value.trim() || undefined, cleanup: false }];
  return stageUploadTargets(picked, $('ingLabel').value.trim(), notes);
}

function importPreviewHtml(p) {
  const stateText = p.exists
    ? `<span class="warn">already exists${p.importedAt ? ` (imported ${esc(age(p.importedAt))})` : ''} - replace is required to overwrite</span>`
    : '<span class="good">new dataset</span>';
  const summary = p.summary.map((s) => `<div class="meta">${esc(s)}</div>`).join('');
  return `<div class="prev-row"><strong>${esc(p.label)}</strong><span class="meta">detected: ${esc(p.kind)} - ${p.rows.toLocaleString()} rows</span>${stateText}</div>${summary}`;
}

async function previewImportTargets(tenant, targets, notes) {
  const previews = [];
  for (const t of targets) {
    try {
      const body = { tenant, path: t.path };
      if (t.label) body.label = t.label;
      const submitted = await apiPost('/api/import-preview', body);
      const job = await pollJob(submitted.job.id, tenant);
      if (job.status !== 'ok') throw jobFailure(job);
      const p = job.result;
      previews.push({ ...t, ...p, path: t.path, cleanup: t.cleanup });
    } catch (err) {
      notes.push(`<div class="bad">${esc(t.label || t.path)}: ${esc(err.message)}</div>`);
    }
  }
  return previews;
}

function renderImportPreview(previews, notes) {
  const out = $('importPreviewOut');
  if (!previews.length) {
    setHtml(out, `${notes.join('')}<div class="bad">nothing importable in the selection</div>`);
    return;
  }
  const rows = previews.map(importPreviewHtml).join('');
  setHtml(out, `${notes.join('')}<div class="prev-box">${rows}</div><div class="hint">preview parsed into a temporary database - nothing has been imported yet</div>`);
}

$('importPreviewBtn').onclick = async () => {
  const out = $('importPreviewOut');
  const btn = $('importPreviewBtn');
  setBusy(btn, true);
  out.textContent = 'previewing...';
  try {
    const tenant = $('ingTenant').value.trim();
    const { path, picked } = readImportSelection(tenant);
    const notes = [];
    const targets = await buildImportTargets(path, picked, notes);
    const previews = await previewImportTargets(tenant, targets, notes);
    pendingImport = previews.length ? { key: importSelectionKey(tenant), previews } : null;
    renderImportPreview(previews, notes);
  } catch (err) {
    pendingImport = null;
    showError(out, err);
  } finally {
    setBusy(btn, false);
  }
};

$('importForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $('ingestOut');
  const previewOut = $('importPreviewOut');
  const btn = $('importBtn');
  setBusy(btn, true);
  out.textContent = 'importing...';
  try {
    const tenant = $('ingTenant').value.trim();
    const { path, picked } = readImportSelection(tenant);
    let targets;
    if (pendingImport && pendingImport.key === importSelectionKey(tenant)) {
      targets = pendingImport.previews;
    } else {
      const notes = [];
      targets = await buildImportTargets(path, picked, notes);
      if (!targets.length) {
        setHtml(out, `${notes.join('')}<div class="bad">nothing importable in the selection</div>`);
        return;
      }
    }
    const replace = $('ingReplace').checked;
    const blocked = targets.find((t) => t.exists && !replace);
    if (blocked) {
      showError(out, new Error(`dataset '${blocked.label}' already exists - enable replace or choose another label`));
      return;
    }
    const lines = [];
    let imported = 0;
    for (const t of targets) {
      try {
        const body = { tenant, path: t.path, replace, cleanup: t.cleanup === true };
        if (t.label) body.label = t.label;
        setHtml(out, lines.join('') + `<div class="hint">queuing import of ${esc(t.label || t.path)}...</div>`);
        const submitted = await apiPost('/api/import', body);
        const job = await trackJob(submitted.job, out, tenant);
        if (job.status === 'cancelled') {
          lines.push(`<div class="warn">import cancelled: ${esc(t.label || t.path)}</div>`);
          setHtml(out, lines.join(''));
          break;
        }
        if (job.status !== 'ok') throw jobFailure(job);
        const r = job.result;
        imported++;
        lines.push(`<div class="ok">imported '${esc(r.label)}' - ${r.rows.toLocaleString()} rows</div><div class="meta">${esc(r.summary.join(' | '))}</div>`);
        setHtml(out, lines.join(''));
      } catch (err) {
        lines.push(`<div class="bad">${esc(t.label || t.path)}: ${esc(err.message)}</div>`);
        setHtml(out, lines.join(''));
      }
    }
    if (imported) {
      $('ingPath').value = '';
      $('ingLabel').value = '';
      $('upFiles').value = '';
      $('upFolder').value = '';
      pendingImport = null;
      setHtml(previewOut, '');
      await loadTenants(tenant);
      syncRoute('replace');
    }
    setHtml(out, lines.join('') || '<div class="bad">nothing imported</div>');
  } catch (err) {
    showError(out, err);
  } finally {
    setBusy(btn, false);
  }
};
