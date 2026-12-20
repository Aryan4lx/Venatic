import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import { generateEvidence, type EvidencePack } from '../evidence.js';
import { startServe } from '../web/server.js';
import { evaluateIobs, getIob, listIobs, removeIob, saveIob } from '../iobs.js';

const dir = mkdtempSync(join(tmpdir(), 'th-iobs-'));
const dbPath = join(dir, 'iobs.db');
const db = openDb(dbPath);
const ds = createDataset(db, 'acme', 'ev1', 'events');
const w = new EventWriter(db, ds.id);
const start = Date.parse('2026-10-31T10:00:00Z');
for (let i = 0; i < 45; i++) {
  w.add({ ts: start + i * 60000 + (i % 2) * 500, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
}
w.add({ ts: start, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 22, proto: 'tcp', duration_ms: 7200000, bytes_sent: 1, bytes_recv: 1 });
w.flush();
refreshRowCount(db, ds.id);

test('iobs save, update by name, isolate by tenant and remove', () => {
  assert.deepEqual(listIobs(db, 'acme'), []);
  const created = saveIob(db, 'acme', {
    name: '  Slow beacon  ',
    hunt: 'Beaconing',
    params: { 'min-conns': 10, 'max-cv': '0.3', limit: 25 },
    minScore: 30,
    description: 'Regular check-in with steady interval',
    references: ['  https://example.test/iob/1  ', 'ATT&CK T1071.001'],
  });
  assert.ok(created.id > 0);
  assert.equal(created.name, 'Slow beacon');
  assert.equal(created.hunt, 'beaconing');
  assert.deepEqual(created.params, { limit: 25, 'max-cv': 0.3, 'min-conns': 10 });
  assert.equal(created.minScore, 30);
  assert.equal(created.enabled, true);
  assert.deepEqual(created.references, ['https://example.test/iob/1', 'ATT&CK T1071.001']);
  assert.deepEqual(listIobs(db, 'acme'), [created]);
  assert.deepEqual(listIobs(db, 'other'), []);

  const updated = saveIob(db, 'acme', {
    name: 'slow beacon',
    hunt: 'beaconing',
    params: { 'min-conns': 20 },
    description: 'Tightened threshold',
    references: [],
    enabled: false,
  });
  assert.equal(updated.id, created.id);
  assert.deepEqual(updated.params, { 'min-conns': 20 });
  assert.equal(updated.minScore, null);
  assert.equal(updated.enabled, false);
  assert.deepEqual(updated.references, []);
  assert.equal(listIobs(db, 'acme').length, 1);

  assert.equal(removeIob(db, 'other', created.id), false);
  assert.equal(removeIob(db, 'acme', created.id), true);
  assert.equal(getIob(db, 'acme', created.id), undefined);
});

test('iob validation rejects bad hunts, params, references and names', () => {
  const base = { name: 'x', hunt: 'beaconing', description: 'd' };
  assert.throws(() => saveIob(db, '', { ...base }), /tenant is required/);
  assert.throws(() => saveIob(db, 'acme', { ...base, name: '  ' }), /iob name is required/);
  assert.throws(() => saveIob(db, 'acme', { ...base, name: 'n'.repeat(81) }), /iob name is too long/);
  assert.throws(() => saveIob(db, 'acme', { ...base, hunt: 'nope' }), /unknown hunt 'nope'/);
  assert.throws(() => saveIob(db, 'acme', { ...base, hunt: 'ensemble' }), /cannot be evaluated as an iob/);
  assert.throws(() => saveIob(db, 'acme', { ...base, hunt: 'dns-clusters' }), /cannot be evaluated as an iob/);
  assert.throws(() => saveIob(db, 'acme', { ...base, description: '' }), /description is required/);
  assert.throws(() => saveIob(db, 'acme', { ...base, description: 'd'.repeat(1001) }), /description is too long/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: [] }), /params must be an object/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { nope: 1 } }), /unknown parameter 'nope' for hunt 'beaconing'/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { 'min-conns': -1 } }), /'min-conns' must be a non-negative number/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { 'min-conns': 'abc' } }), /'min-conns' must be a non-negative number/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { limit: 0 } }), /'limit' must be an integer between 1 and 1000/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { limit: 1001 } }), /'limit' must be an integer between 1 and 1000/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { by: 'sideways' }, hunt: 'volume' }), /'by' must be 'src' or 'dst'/);
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { x: true } }), /unknown parameter 'x'/);
  assert.throws(() => saveIob(db, 'acme', { ...base, references: 'not-array' }), /references must be an array/);
  assert.throws(() => saveIob(db, 'acme', { ...base, references: [''] }), /reference 1 is required/);
  assert.throws(() => saveIob(db, 'acme', { ...base, references: ['r'.repeat(301)] }), /reference 1 is too long/);
  assert.throws(() => saveIob(db, 'acme', { ...base, references: Array.from({ length: 11 }, (_, i) => `r${i}`) }), /at most 10 references/);
  assert.throws(() => saveIob(db, 'acme', { ...base, minScore: 101 }), /minScore must be an integer between 0 and 100/);
  assert.throws(() => saveIob(db, 'acme', { ...base, minScore: 1.5 }), /minScore must be an integer between 0 and 100/);
  assert.throws(() => saveIob(db, 'acme', { ...base, enabled: 'yes' }), /enabled must be a boolean/);
  assert.throws(() => saveIob(db, 'acme', { ...base, id: 99 }), /no behavior indicator #99/);

  const first = saveIob(db, 'acme', { ...base, name: 'first' });
  const second = saveIob(db, 'acme', { ...base, name: 'second' });
  assert.throws(() => saveIob(db, 'acme', { ...base, id: second.id, name: 'first' }), /already used by #/);
  removeIob(db, 'acme', first.id);
  removeIob(db, 'acme', second.id);
});

test('evaluateIobs runs existing hunts, applies params, minScore and tags findings', async () => {
  const iob = saveIob(db, 'acme', {
    name: 'beacon-slow',
    hunt: 'beaconing',
    params: { 'min-conns': 10, limit: 10 },
    description: 'Beacon with steady 60s interval',
    references: ['internal-ref-1'],
  });
  const report = await evaluateIobs(db, dbPath, 'acme', { label: 'ev1' });
  assert.equal(report.dataset.label, 'ev1');
  assert.equal(report.results.length, 1);
  assert.equal(report.results[0].iob.id, iob.id);
  assert.equal(report.results[0].error, undefined);
  assert.ok(report.results[0].findings.length > 0);
  assert.ok(report.results[0].findings.every((f) => f.hunt === 'beaconing'));
  assert.equal(report.results[0].counts.findings, report.results[0].findings.length);
  assert.ok(report.findings.length > 0);
  assert.deepEqual(report.findings[0].iobs, [{ id: iob.id, name: 'beacon-slow' }]);

  const score = Number(report.results[0].findings[0].score);
  saveIob(db, 'acme', { id: iob.id, name: iob.name, hunt: iob.hunt, params: iob.params, description: iob.description, minScore: Math.min(100, Math.floor(score) + 1) });
  const strict = await evaluateIobs(db, dbPath, 'acme', { label: 'ev1' });
  assert.equal(strict.results[0].findings.length, 0);
  assert.ok(strict.results[0].counts.belowMinScore > 0);
  assert.equal(strict.findings.length, 0);

  // params are applied: an impossible min-conns yields no findings
  saveIob(db, 'acme', { id: iob.id, name: iob.name, hunt: iob.hunt, params: { 'min-conns': 1000 }, description: iob.description });
  const none = await evaluateIobs(db, dbPath, 'acme', { label: 'ev1' });
  assert.equal(none.results[0].findings.length, 0);

  // disabled iobs are skipped unless explicitly requested by id
  saveIob(db, 'acme', { id: iob.id, name: iob.name, hunt: iob.hunt, params: { 'min-conns': 10 }, description: iob.description, enabled: false });
  const skipped = await evaluateIobs(db, dbPath, 'acme', { label: 'ev1' });
  assert.deepEqual(skipped.results, []);
  const explicit = await evaluateIobs(db, dbPath, 'acme', { label: 'ev1', id: iob.id });
  assert.equal(explicit.results.length, 1);
  assert.ok(explicit.results[0].findings.length > 0);
  await assert.rejects(() => evaluateIobs(db, dbPath, 'other', { label: 'ev1', id: iob.id }), /no behavior indicator/);

  // one failing hunt does not hide other iob results
  const bad = saveIob(db, 'acme', { name: 'needs-model', hunt: 'ml-anomaly', description: 'model not trained in test' });
  saveIob(db, 'acme', { id: iob.id, name: iob.name, hunt: iob.hunt, params: { 'min-conns': 10 }, description: iob.description, enabled: true });
  const mixed = await evaluateIobs(db, dbPath, 'acme', { label: 'ev1' });
  const failed = mixed.results.find((r) => r.iob.id === bad.id);
  assert.ok(failed?.error, 'missing model is reported per iob');
  assert.ok(mixed.findings.length > 0, 'healthy iob findings still returned');
  removeIob(db, 'acme', bad.id);
  removeIob(db, 'acme', iob.id);
});

test('iob HTTP API saves, lists, evaluates and deletes', async () => {
  const server = await startServe({ db: dbPath, port: 0, open: false });
  const base = `http://127.0.0.1:${server.port}`;
  const post = (path: string, body: unknown) => fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  try {
    const created = await post('/api/iobs', {
      tenant: 'acme', name: 'api-iob', hunt: 'beaconing', params: { 'min-conns': 10 },
      description: 'api test indicator', references: ['doc-1'],
    });
    assert.equal(created.status, 200);
    const body = await created.json() as { iob: { id: number; params: Record<string, number> } };
    assert.equal(body.iob.params['min-conns'], 10);

    const list = await fetch(`${base}/api/iobs?tenant=acme`);
    assert.equal(list.status, 200);
    assert.ok(((await list.json()) as { iobs: unknown[] }).iobs.length >= 1);

    const evaluated = await post('/api/iobs/evaluate', { tenant: 'acme', label: 'ev1', id: body.iob.id });
    assert.equal(evaluated.status, 200);
    const report = await evaluated.json() as { results: Array<{ findings: unknown[] }>; findings: Array<{ iobs: unknown[] }> };
    assert.equal(report.results.length, 1);
    assert.ok(report.results[0].findings.length > 0);
    assert.deepEqual(report.findings[0].iobs, [{ id: body.iob.id, name: 'api-iob' }]);

    const removed = await post('/api/iobs/delete', { tenant: 'acme', id: body.iob.id });
    assert.equal(removed.status, 200);
  } finally {
    server.close();
  }
});

test('evidence packs list enabled iobs and tag matching findings in JSON, Markdown and HTML', async () => {
  const iob = saveIob(db, 'acme', {
    name: 'pack-beacon',
    hunt: 'beaconing',
    params: { 'min-conns': 10 },
    description: 'Beacon indicator for evidence',
    references: ['ref-pack'],
  });
  const bad = saveIob(db, 'acme', { name: 'pack-broken', hunt: 'ml-anomaly', description: 'fails without model' });
  const queue = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'json', rawLimit: 0 });
  const pack = JSON.parse(queue.body) as EvidencePack;
  assert.ok(pack.manifest.iobs?.some((x) => x.id === iob.id && x.name === 'pack-beacon'));
  const beacon = pack.findings.find((f) => f.hunt === 'beaconing');
  assert.ok(beacon, 'queue includes beaconing finding');
  assert.deepEqual(beacon.iobs, [{ id: iob.id, name: 'pack-beacon' }]);
  assert.equal(pack.iobs?.find((x) => x.id === iob.id)?.matched, 1);
  assert.ok(pack.iobs?.find((x) => x.id === bad.id)?.error);

  const md = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'queue', format: 'md', rawLimit: 0 });
  assert.match(md.body, /behavior indicators evaluated: 2/);
  assert.match(md.body, /pack-beacon/);

  const finding = await generateEvidence(db, dbPath, { tenant: 'acme', label: 'ev1', kind: 'finding', format: 'html', rawLimit: 0, finding: beacon });
  assert.deepEqual(finding.pack.findings[0].iobs, [{ id: iob.id, name: 'pack-beacon' }]);
  assert.match(finding.body, /pack-beacon/);

  removeIob(db, 'acme', iob.id);
  removeIob(db, 'acme', bad.id);
});

test.after(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});
