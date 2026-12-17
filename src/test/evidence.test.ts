import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import { setFeedback } from '../feedback.js';
import { saveNote } from '../book.js';
import { setThreshold } from '../thresholds.js';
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
  assert.equal(pack.schema, 'venatic.evidence.v1');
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
    schema: 'venatic.evidence.v1',
    generatedAt: '2026-01-01T00:00:00.000Z',
    tenant: 'acme',
    dataset: { label: 'ev1', imported_at: '2026-01-01', row_count: 1 },
    kind: 'finding',
    thresholds: [],
    counts: { findings: 1, rawRowsIncluded: 1, rawRowsPerFindingLimit: 1, suppressed: 0, belowThreshold: 0 },
    findings: [{ hunt: 'beaconing', subject: 'host', detail: 'plain', score: 1 }],
    rawRows: [{ id: 1, ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', proto: 'tcp', raw_line: 'a|b\nnext' } as EvidencePack['rawRows'][number]],
  };
  const md = formatEvidence(pack, 'md');
  assert.ok(md.includes('a\\|b next'));
  assert.ok(!md.includes('a|b\nnext'));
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
});

test.after(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});
