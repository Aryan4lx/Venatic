import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, deleteDataset, EventWriter, refreshRowCount } from '../store.js';
import { generateEvidence, type EvidencePack } from '../evidence.js';
import { startServe } from '../web/server.js';
import { evaluateIobs, exportIobsStix, getIob, importIobsStix, listIobs, removeIob, saveIob } from '../iobs.js';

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
  assert.throws(() => saveIob(db, 'acme', { ...base, params: { 'http-get-200': 'maybe' }, hunt: 'fft-beacons' }), /'http-get-200' must be true or false/);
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

test('fft-beacons iob http-get-200 filter applies through evaluation', async () => {
  const fds = createDataset(db, 'acme', 'fft-http', 'events');
  const w2 = new EventWriter(db, fds.id);
  const base = Date.parse('2026-10-31T00:00:00Z');
  for (let i = 0; i < 96; i++) {
    const ts = base + i * 900_000 + Math.round(Math.sin(i / 3) * 60_000);
    w2.add({ ts, src_ip: '10.0.0.11', dst_ip: '203.0.113.7', dst_port: 80, proto: 'http', dst_host: 'beacon.example.com', method: 'GET', status: 200 });
    w2.add({ ts, src_ip: '10.0.0.12', dst_ip: '203.0.113.8', dst_port: 80, proto: 'http', dst_host: 'upload.example.com', method: 'POST', status: 200 });
  }
  w2.flush();
  refreshRowCount(db, fds.id);
  const all = saveIob(db, 'acme', { name: 'fft all', hunt: 'fft-beacons', params: { 'min-conns': 60 }, description: 'all fft beacons' });
  const get = saveIob(db, 'acme', { name: 'fft get 200', hunt: 'fft-beacons', params: { 'min-conns': 60, 'http-get-200': true }, description: 'HTTP GET 200 beacons only' });
  assert.deepEqual(get.params, { 'http-get-200': 'true', 'min-conns': 60 });
  const rep = await evaluateIobs(db, dbPath, 'acme', { label: 'fft-http' });
  const allRes = rep.results.find((r) => r.iob.id === all.id)!;
  const getRes = rep.results.find((r) => r.iob.id === get.id)!;
  assert.deepEqual(allRes.findings.map((f) => f.src_ip).sort(), ['10.0.0.11', '10.0.0.12']);
  assert.deepEqual(getRes.findings.map((f) => f.src_ip), ['10.0.0.11']);
  removeIob(db, 'acme', all.id);
  removeIob(db, 'acme', get.id);
  deleteDataset(db, fds.id);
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

test('iob HTTP API exports and imports STIX bundles', async () => {
  const server = await startServe({ db: dbPath, port: 0, open: false });
  const base = `http://127.0.0.1:${server.port}`;
  const post = (path: string, body: unknown) => fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  try {
    const created = await post('/api/iobs', { tenant: 'http-stix', name: 'http stix iob', hunt: 'scan', description: 'HTTP STIX indicator', references: ['https://example.test/http'] });
    assert.equal(created.status, 200);
    const exported = await post('/api/iobs/export', { tenant: 'http-stix' });
    assert.equal(exported.status, 200);
    const bundle = await exported.json() as { type: string; objects: Array<{ type: string }> };
    assert.equal(bundle.type, 'bundle');
    assert.ok(bundle.objects.some((o) => o.type === 'x-oca-detection'));

    const imported = await post('/api/iobs/import', { tenant: 'http-stix-copy', doc: bundle });
    assert.equal(imported.status, 200);
    const res = await imported.json() as { ok: boolean; added: number; updated: number; skipped: number; errors: string[] };
    assert.equal(res.ok, true);
    assert.equal(res.added, 1);
    assert.equal(res.skipped, 0);
    const copyList = await fetch(`${base}/api/iobs?tenant=http-stix-copy`);
    const copy = await copyList.json() as { iobs: Array<{ id: number; name: string }> };
    assert.deepEqual(copy.iobs.map((i) => i.name), ['http stix iob']);

    const bad = await post('/api/iobs/import', { tenant: 'http-stix-copy', doc: { type: 'bundle', spec_version: '2.1', objects: [] } });
    assert.equal(bad.status, 400);
    const badBody = await bad.json() as { error: string };
    assert.match(badBody.error, /no x-oca-detection objects/);

    const original = await fetch(`${base}/api/iobs?tenant=http-stix`);
    for (const i of ((await original.json()) as { iobs: Array<{ id: number }> }).iobs) {
      await post('/api/iobs/delete', { tenant: 'http-stix', id: i.id });
    }
    for (const i of copy.iobs) {
      await post('/api/iobs/delete', { tenant: 'http-stix-copy', id: i.id });
    }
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

test('iob STIX export produces an OCA bundle and round-trips through import', () => {
  const a = saveIob(db, 'stix-x', {
    name: 'STIX beacon',
    hunt: 'beaconing',
    params: { 'min-conns': 10 },
    minScore: 25,
    description: 'Beacon indicator for STIX',
    references: ['https://example.test/iob/a', 'ATT&CK T1071'],
  });
  const b = saveIob(db, 'stix-x', { name: 'STIX scan', hunt: 'scan', description: 'Disabled scan indicator', enabled: false });
  const bundle = exportIobsStix(db, 'stix-x');
  assert.equal(bundle.type, 'bundle');
  assert.equal(bundle.spec_version, '2.1');
  assert.match(bundle.id, /^bundle--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const byType = (t: string) => bundle.objects.filter((o) => o.type === t);
  assert.equal(byType('identity').length, 1);
  assert.equal(byType('x-oca-behavior').length, 2);
  assert.equal(byType('x-oca-detection').length, 2);
  assert.equal(byType('relationship').length, 2);
  const behaviorA = byType('x-oca-behavior').find((o) => o.name === 'STIX beacon')!;
  assert.equal(behaviorA.behavior_class, 'anomalous');
  assert.deepEqual(behaviorA.external_references, [
    { source_name: 'reference', url: 'https://example.test/iob/a' },
    { source_name: 'reference', description: 'ATT&CK T1071' },
  ]);
  assert.ok(behaviorA.extensions, 'behavior carries the OCA extension');
  const detectionA = byType('x-oca-detection').find((o) => o.name === 'STIX beacon')!;
  const analytic = detectionA.analytic as { type: string; rule: string };
  assert.equal(analytic.type, 'venatic hunt - base64 encoded JSON');
  assert.deepEqual(JSON.parse(Buffer.from(analytic.rule, 'base64').toString('utf8')), {
    engine: 'venatic', version: 1, hunt: 'beaconing', params: { 'min-conns': 10 }, minScore: 25, enabled: true,
  });
  const relA = byType('relationship').find((o) => o.source_ref === detectionA.id)!;
  assert.equal(relA.relationship_type, 'detects');
  assert.equal(relA.target_ref, behaviorA.id);
  // deterministic export: same DB state gives the same bundle
  assert.deepEqual(exportIobsStix(db, 'stix-x'), bundle);

  const imported = importIobsStix(db, 'stix-import', bundle);
  assert.deepEqual(imported, { added: 2, updated: 0, skipped: 0, errors: [] });
  const got = listIobs(db, 'stix-import');
  assert.equal(got.length, 2);
  const gotA = got.find((i) => i.name === 'STIX beacon')!;
  assert.equal(gotA.hunt, a.hunt);
  assert.deepEqual(gotA.params, a.params);
  assert.equal(gotA.minScore, 25);
  assert.equal(gotA.description, a.description);
  assert.deepEqual(gotA.references, ['https://example.test/iob/a', 'ATT&CK T1071']);
  assert.equal(gotA.enabled, true);
  const gotB = got.find((i) => i.name === 'STIX scan')!;
  assert.equal(gotB.enabled, false);
  assert.equal(gotB.hunt, b.hunt);
  assert.equal(gotB.minScore, null);

  // re-import updates by name instead of duplicating
  assert.deepEqual(importIobsStix(db, 'stix-import', bundle), { added: 0, updated: 2, skipped: 0, errors: [] });
  assert.equal(listIobs(db, 'stix-import').length, 2);

  // tampered analytic engine updates an existing indicator
  const tampered = JSON.parse(JSON.stringify(bundle)) as typeof bundle;
  const det = tampered.objects.find((o) => o.type === 'x-oca-detection' && o.name === 'STIX beacon') as { analytic: { rule: string } };
  const payload = JSON.parse(Buffer.from(det.analytic.rule, 'base64').toString('utf8'));
  payload.enabled = false;
  det.analytic.rule = Buffer.from(JSON.stringify(payload)).toString('base64');
  assert.deepEqual(importIobsStix(db, 'stix-import', tampered), { added: 0, updated: 2, skipped: 0, errors: [] });
  assert.equal(listIobs(db, 'stix-import').find((i) => i.name === 'STIX beacon')!.enabled, false);
});

test('iob STIX import rejects non-bundles and reports invalid detections without dropping valid ones', () => {
  assert.throws(() => importIobsStix(db, 'stix-bad', {}), /not a STIX 2.1 bundle/);
  assert.throws(() => importIobsStix(db, 'stix-bad', { type: 'bundle', spec_version: '2.0', objects: [] }), /not a STIX 2.1 bundle/);
  assert.throws(() => importIobsStix(db, 'stix-bad', { type: 'bundle', spec_version: '2.1', objects: [] }), /no x-oca-detection objects/);
  const validRule = Buffer.from(JSON.stringify({ engine: 'venatic', version: 1, hunt: 'scan', params: {}, minScore: null, enabled: true })).toString('base64');
  const doc = {
    type: 'bundle', spec_version: '2.1', id: 'bundle--00000000-0000-5000-8000-000000000000',
    objects: [
      { type: 'x-oca-detection', spec_version: '2.1', id: 'x-oca-detection--00000000-0000-5000-8000-000000000001', name: 'valid', description: 'valid one', analytic: { type: 'venatic hunt - base64 encoded JSON', rule: validRule } },
      { type: 'x-oca-detection', spec_version: '2.1', id: 'x-oca-detection--00000000-0000-5000-8000-000000000002', name: 'bad-type', analytic: { type: 'yara', rule: validRule } },
      { type: 'x-oca-detection', spec_version: '2.1', id: 'x-oca-detection--00000000-0000-5000-8000-000000000003', name: 'bad-rule', analytic: { type: 'venatic hunt - base64 encoded JSON', rule: 'not base64 json!' } },
      { type: 'x-oca-detection', spec_version: '2.1', id: 'x-oca-detection--00000000-0000-5000-8000-000000000004', name: 'bad-hunt', analytic: { type: 'venatic hunt - base64 encoded JSON', rule: Buffer.from(JSON.stringify({ engine: 'venatic', version: 1, hunt: 'nope', params: {}, minScore: null, enabled: true })).toString('base64') } },
    ],
  };
  const res = importIobsStix(db, 'stix-mixed', doc);
  assert.equal(res.added, 1);
  assert.equal(res.updated, 0);
  assert.equal(res.skipped, 3);
  assert.equal(res.errors.length, 3);
  assert.ok(res.errors.some((e) => e.includes('bad-type') && e.includes('unsupported analytic type')));
  assert.ok(res.errors.some((e) => e.includes('bad-rule') && e.includes('base64')));
  assert.ok(res.errors.some((e) => e.includes('bad-hunt') && e.includes("unknown hunt 'nope'")));
  assert.deepEqual(listIobs(db, 'stix-mixed').map((i) => i.name), ['valid']);
});

test.after(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});
