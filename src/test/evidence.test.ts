import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import { setFeedback } from '../feedback.js';
import { saveNote } from '../book.js';
import { setThreshold } from '../thresholds.js';
import { addSuppression, removeSuppression } from '../suppressions.js';
import { HUNT_CATALOG } from '../huntcatalog.js';
import { evidenceFilename, formatEvidence, generateEvidence, type EvidencePack } from '../evidence.js';

const dir = mkdtempSync(join(tmpdir(), 'th-evidence-'));
const dbPath = join(dir, 'evidence.db');
const db = openDb(dbPath);
const ds = createDataset(db, 'acme', 'ev1', 'events');
const w = new EventWriter(db, ds.id);
w.add({ ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000, raw_line: 'raw alpha <script>alert(1)</script>' });
w.add({ ts: 2000, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 22, proto: 'tcp', duration_ms: 7200000, bytes_sent: 1, bytes_recv: 1, raw_line: 'long connection' });
w.flush();
refreshRowCount(db, ds.id);

const finding = { hunt: 'beaconing', subject: '203.0.113.66', detail: 'a|b <script>x</script>', score: 42 };

test('evidenceFilename sanitizes tenant and dataset names', () => {
  assert.equal(evidenceFilename('acme/corp', 'week 1', 'finding', 'md'), 'venatic-evidence-acme_corp-week_1-finding.md');
  assert.equal(evidenceFilename('', '/', 'queue', 'html'), 'venatic-evidence-dataset-dataset-queue.html');
});

test('generateEvidence finding pack includes feedback, note, threshold and selected raw rows', async () => {
  setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '203.0.113.66', verdict: 'confirmed', note: 'lab confirmed' });
  saveNote(db, 'acme', { hunt: 'beaconing', subject: '203.0.113.66', detail: 'beacon', note: 'watch this host' });
  setThreshold(db, 'acme', 'beaconing', 50);
  const out = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'json', finding, rawLimit: 1 });
  assert.equal(out.format, 'json');
  assert.equal(out.filename, 'venatic-evidence-acme-ev1-finding.json');
  const pack = JSON.parse(out.body) as EvidencePack;
  assert.equal(pack.schema, 'venatic.evidence.v2');
  assert.equal(pack.manifest.schema, 'venatic.run.v1');
  assert.equal(pack.manifest.dataset.id, ds.id);
  assert.equal(pack.manifest.dataset.kind, 'events');
  assert.deepEqual(pack.manifest.hunts, [{ hunt: 'beaconing', version: 1 }]);
  assert.deepEqual(pack.manifest.filters, { hunt: 'beaconing', label: 'ev1', rawLimit: 1 });
  assert.equal(pack.manifest.feedback.length, 1);
  assert.equal(pack.manifest.feedback[0].verdict, 'confirmed');
  assert.equal(pack.kind, 'finding');
  assert.equal(pack.counts.findings, 1);
  assert.equal(pack.counts.rawRowsIncluded, 1);
  assert.equal(pack.counts.rawRowsPerFindingLimit, 1);
  assert.equal(pack.findings[0].feedback, 'confirmed');
  assert.ok(pack.findings[0].score > 42, 'confirmed disposition raises the score');
  assert.equal(pack.findings[0].note?.text, 'watch this host');
  assert.deepEqual(pack.thresholds, [{ hunt: 'beaconing', minScore: 50 }]);
  assert.equal(pack.rawRows.length, 1);
  assert.equal(pack.rawRows[0].dst_ip, '203.0.113.66');

  const noRaw = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'md', finding, rawLimit: 0 });
  assert.match(noRaw.body, /No raw rows were included/);
  assert.ok(!noRaw.body.includes('raw alpha'), 'rawLimit 0 omits raw rows');
});

test('formatEvidence Markdown table cells escape pipes and newlines', () => {
  const pack: EvidencePack = {
    schema: 'venatic.evidence.v2',
    generatedAt: '2026-01-01T00:00:00.000Z',
    tenant: 'acme',
    dataset: { label: 'ev1', imported_at: '2026-01-01', row_count: 1 },
    kind: 'finding',
    thresholds: [],
    counts: { findings: 1, rawRowsIncluded: 1, rawRowsPerFindingLimit: 1, suppressed: 0, belowThreshold: 0 },
    findings: [{ hunt: 'beaconing', subject: 'host', detail: 'plain', score: 1 }],
    rawRows: [{ id: 1, ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', proto: 'tcp', raw_line: 'a|b\nnext' } as EvidencePack['rawRows'][number]],
    manifest: {
      schema: 'venatic.run.v1',
      generatedAt: '2026-01-01T00:00:00.000Z',
      tool: { name: 'venatic', version: '0.1.0' },
      tenant: 'acme',
      kind: 'finding',
      dataset: { id: 1, label: 'ev1', kind: 'events', imported_at: '2026-01-01', row_count: 1 },
      hunts: [{ hunt: 'beaconing', version: 1 }],
      thresholds: [],
      suppressions: [],
      feedback: [],
      filters: { hunt: 'beaconing', label: 'ev1', rawLimit: 1 },
    },
  };
  const md = formatEvidence(pack, 'md');
  assert.ok(md.includes('a\\|b next'));
  assert.ok(!md.includes('a|b\nnext'));
});

test('formatEvidence adds network summary columns when raw rows carry them', () => {
  const pack: EvidencePack = {
    schema: 'venatic.evidence.v2',
    generatedAt: '2026-01-01T00:00:00.000Z',
    tenant: 'acme',
    dataset: { label: 'ev1', imported_at: '2026-01-01', row_count: 1 },
    kind: 'finding',
    thresholds: [],
    counts: { findings: 1, rawRowsIncluded: 1, rawRowsPerFindingLimit: 1, suppressed: 0, belowThreshold: 0 },
    findings: [{ hunt: 'beaconing', subject: 'host', detail: 'plain', score: 1 }],
    rawRows: [{
      id: 1, ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', proto: 'tcp',
      action: 'deny', rule_name: 'default-deny', app: 'ssl', file_name: 'drop.bin', raw_line: 'raw',
    } as EvidencePack['rawRows'][number]],
    manifest: {
      schema: 'venatic.run.v1',
      generatedAt: '2026-01-01T00:00:00.000Z',
      tool: { name: 'venatic', version: '0.1.0' },
      tenant: 'acme',
      kind: 'finding',
      dataset: { id: 1, label: 'ev1', kind: 'events', imported_at: '2026-01-01', row_count: 1 },
      hunts: [{ hunt: 'beaconing', version: 1 }],
      thresholds: [],
      suppressions: [],
      feedback: [],
      filters: { hunt: 'beaconing', label: 'ev1', rawLimit: 1 },
    },
  };
  const md = formatEvidence(pack, 'md');
  assert.match(md, /\| time \(UTC\) \| src \| dst \| proto \| action \| rule \| app \| file \| sent \|/);
  assert.match(md, /\| deny \| default-deny \| ssl \| drop\.bin \|/);
  const html = formatEvidence(pack, 'html');
  assert.match(html, /<th>action<\/th><th>rule<\/th><th>app<\/th><th>file<\/th>/);
  assert.match(html, /<td>drop\.bin<\/td>/);
});

test('formatEvidence ipynb exports a pinned, read-only pivot seed notebook', async () => {
  const out = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'ipynb', finding, rawLimit: 1 });
  assert.equal(out.format, 'ipynb');
  assert.equal(out.filename, 'venatic-evidence-acme-ev1-finding.ipynb');
  const nb = JSON.parse(out.body) as { nbformat: number; cells: { cell_type: string; source: string[]; outputs?: unknown[] }[] };
  assert.equal(nb.nbformat, 4);
  const text = nb.cells.map((c) => c.source.join('')).join('\n');
  assert.equal(nb.cells[0].cell_type, 'markdown');
  assert.match(nb.cells[0].source.join(''), /venatic pivot seed - acme \/ ev1/);
  assert.ok(text.includes('TENANT = "acme"'));
  assert.ok(text.includes('LABEL = "ev1"'));
  assert.ok(text.includes('CONTEXT = "finding"'));
  assert.ok(text.includes('HUNT = "beaconing"'));
  assert.ok(text.includes("PIVOT = \"203.0.113.66\""));
  assert.ok(text.includes('mode=ro'), 'db connection stays read-only');
  assert.ok(text.includes('SEED_FINDINGS = json.loads('), 'findings snapshot embedded');
  assert.ok(text.includes('SEED_RAW = json.loads('), 'raw rows snapshot embedded');
  assert.ok(text.includes('raw alpha'), 'embedded raw row content present');
  assert.ok(text.includes('Per-host volume baseline'), 'starter exploration cells appended');
  const queue = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'ipynb', rawLimit: 0, filters: { severity: 'high', detector: 'beaconing' } });
  const qtext = (JSON.parse(queue.body) as { cells: { source: string[] }[] }).cells.map((c) => c.source.join('')).join('\n');
  assert.ok(qtext.includes('CONTEXT = "queue"'));
  assert.ok(qtext.includes('VIEW_FILTERS = {"severity": "high", "detector": "beaconing"}'), 'queue view filters embedded');
});

test('formatEvidence HTML escapes finding content', async () => {
  const out = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'html', finding, rawLimit: 1 });
  assert.ok(out.body.includes('&lt;script&gt;x&lt;/script&gt;'));
  assert.ok(out.body.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(!out.body.includes('<script>x</script>'));
  assert.ok(!out.body.includes('<script>alert(1)</script>'));
});

test('generateEvidence queue pack summarizes the ensemble and caps raw rows', async () => {
  const out = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'json', rawLimit: 1 });
  const pack = JSON.parse(out.body) as EvidencePack;
  assert.equal(pack.kind, 'queue');
  assert.equal(pack.dataset.label, 'ev1');
  assert.ok(pack.findings.length >= 1, 'ensemble produced findings');
  assert.ok(pack.counts.findings === pack.findings.length);
  assert.ok(Object.values(pack.counts.byHunt ?? {}).reduce((a, b) => a + b, 0) === pack.findings.length);
  assert.equal(pack.counts.rawRowsIncluded, pack.rawRows.length);
  assert.ok(pack.findings.some((f) => f.subject.includes(' -> ')), 'composite subjects present');
  assert.ok(pack.rawRows.some((e) => e.dst_ip === '203.0.113.66'), 'composite subject raw rows resolve via destination');
  assert.equal(out.filename, 'venatic-evidence-acme-ev1-queue.json');
});

test('generateEvidence validates input bounds', async () => {
  await assert.rejects(generateEvidence(db, dbPath, { tenant: ' ', kind: 'finding', finding }), /tenant is required/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'finding', format: 'pdf', finding }), /invalid format/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'finding', finding: { hunt: 'x' } }), /subject is required/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'finding', finding, rawLimit: 51 }), /invalid rawLimit/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'queue', rawLimit: -1 }), /invalid rawLimit/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'queue', filters: 'nope' }), /filters must be an object/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'queue', filters: { severity: 'urgent' } }), /invalid filters.severity/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'queue', filters: { detector: 3 } }), /filters.detector must be a string/);
  await assert.rejects(generateEvidence(db, dbPath, { tenant: 'acme', kind: 'queue', filters: { search: 'x'.repeat(201) } }), /filters.search is too long/);
});

test('finding and queue manifests record dataset id, hunt versions, rules and filters', async () => {
  const sup = addSuppression(db, 'acme', { hunt: 'beaconing', pattern: '203.0.113.250', note: 'never matches fixture' });
  try {
    const findingOut = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'md', finding, rawLimit: 1 });
    assert.match(findingOut.body, /## Run manifest/);
    assert.match(findingOut.body, new RegExp(`dataset id: ${ds.id}`));
    assert.match(findingOut.body, /beaconing@1/);
    assert.equal(findingOut.pack.manifest.suppressions.length, 1);
    assert.equal(findingOut.pack.manifest.suppressions[0].pattern, '203.0.113.250');
    const htmlOut = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'html', finding, rawLimit: 1 });
    assert.match(htmlOut.body, /<h2>Run manifest<\/h2>/);
    assert.match(htmlOut.body, new RegExp(`dataset id: ${ds.id}`));

    const all = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'json', rawLimit: 0 });
    assert.deepEqual(
      all.pack.manifest.hunts.map((h) => h.hunt),
      HUNT_CATALOG.map((h) => h.id),
    );
    assert.equal(all.pack.manifest.filters.hunt, 'ensemble');
    assert.equal(all.pack.manifest.filters.limit, 100);
    assert.equal(all.pack.manifest.filters.offset, 0);
    assert.equal(all.pack.manifest.dataset.id, ds.id);
    assert.ok(all.pack.manifest.feedback.length >= 1);
    assert.ok(all.pack.manifest.thresholds.length >= 1);
    assert.ok(all.pack.manifest.suppressions.some((s) => s.id === sup.id));

    const first = all.pack.findings[0];
    assert.ok(first, 'fixture queue has a finding');
    const byDetector = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'json', rawLimit: 0, filters: { detector: first.hunt } });
    assert.ok(byDetector.pack.findings.length >= 1);
    assert.ok(byDetector.pack.findings.every((f) => f.hunt === first.hunt));
    assert.deepEqual(byDetector.pack.manifest.filters.view, { detector: first.hunt });

    const bySearch = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'json', rawLimit: 0, filters: { search: first.subject } });
    assert.ok(bySearch.pack.findings.length >= 1);
    assert.ok(bySearch.pack.findings.every((f) => `${f.subject} ${f.detail}`.toLowerCase().includes(first.subject.toLowerCase())));

    const lowOnly = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'json', rawLimit: 0, filters: { severity: 'low' } });
    assert.ok(lowOnly.pack.findings.every((f) => f.score < 40));
    assert.deepEqual(lowOnly.pack.manifest.filters.view, { severity: 'low' });
  } finally {
    removeSuppression(db, 'acme', sup.id);
  }
});

test.after(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});
