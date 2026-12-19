import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { openDb, getDataset, deleteDataset } from '../store.js';
import { startServe } from '../web/server.js';
import {
  normalizePrefix, prefixBits, ingestPrefixDataset, listPrefixSamples,
  trainProtoClassifier, classifyPrefixDataset, filterProtoAnomalies, scanProtoAnomalies,
  type ProtoPrediction,
} from '../prefixes.js';

function tempDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-prefix-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('normalizePrefix and prefixBits validate and pad first-16-byte features', () => {
  assert.equal(normalizePrefix('0xAB:CD-01'), 'abcd01');
  assert.equal(normalizePrefix(''), null);
  assert.equal(normalizePrefix('abc'), null); // odd length
  assert.equal(normalizePrefix('zz'), null);
  assert.equal(normalizePrefix('a'.repeat(34)), null); // > 16 bytes
  const bits = prefixBits('ff01');
  assert.equal(bits.length, 128);
  assert.deepEqual(bits.slice(0, 8), [1, 1, 1, 1, 1, 1, 1, 1]);
  assert.deepEqual(bits.slice(8, 16), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(bits.slice(16), new Array(112).fill(0));
});

test('ingestPrefixDataset reads Zeek classify_prefix logs, validates rows and replaces atomically', async (t) => {
  const dir = tempDir(t);
  const zeekFile = join(dir, 'classify_prefix.log');
  writeFileSync(zeekFile, [
    '#separator \\x09',
    '#set_separator\t,',
    '#empty_field\t(empty)',
    '#unset_field\t-',
    '#path\tclassify_prefix',
    '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tprefix',
    '#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring',
    '1700000000.5\tC1\t10.0.0.5\t50000\t203.0.113.9\t443\ttcp\t1603010200010001FC0303',
    '1700000001\tC2\t10.0.0.6\t50001\t203.0.113.9\t80\ttcp\tnot-hex',
    '1700000002\tC3\t-\t-\t203.0.113.9\t22\ttcp\t5353482d322e30',
  ].join('\n'));
  const db = openDb(':memory:');
  t.after(() => db.close());
  const r = await ingestPrefixDataset(db, { target: zeekFile, tenant: 'acme' });
  assert.equal(r.label, 'classify_prefix');
  assert.equal(r.rows, 2);
  assert.match(r.summary[1], /invalid skipped: 1/);
  const ds = getDataset(db, 'acme', 'classify_prefix');
  assert.ok(ds);
  assert.equal(ds.kind, 'prefixes');
  const rows = listPrefixSamples(db, ds.id);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].ts, 1700000000500);
  assert.equal(rows[0].src_ip, '10.0.0.5');
  assert.equal(rows[0].proto, 'tcp');
  assert.equal(rows[0].prefix, '1603010200010001fc0303'); // normalized lowercase
  assert.equal(rows[1].src_ip, null);

  await assert.rejects(() => ingestPrefixDataset(db, { target: zeekFile, tenant: 'acme' }), /already exists/);
  const replaced = await ingestPrefixDataset(db, { target: zeekFile, tenant: 'acme', replace: true });
  assert.equal(replaced.rows, 2);
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM datasets WHERE tenant = ? AND kind = ?').get('acme', 'prefixes') as { n: number }).n, 1);
  const current = getDataset(db, 'acme', 'classify_prefix');
  assert.ok(current);
  deleteDataset(db, current.id);
  assert.equal((db.prepare('SELECT COUNT(*) AS n FROM prefix_samples').get() as { n: number }).n, 0);
  const gzLog = join(dir, 'classify_prefix.log.gz');
  writeFileSync(gzLog, gzipSync(readFileSync(zeekFile)));
  const zipped = await ingestPrefixDataset(db, { target: gzLog, tenant: 'acme', label: 'zipped-zeek' });
  assert.equal(zipped.rows, 2);
});

test('prefix classifier trains on labeled CSV, scores samples and filters low-confidence anomalies', async (t) => {
  const dir = tempDir(t);
  const csv = join(dir, 'prefixes.csv');
  const classes: Record<string, string> = {
    tls: '1603010200010001fc0303',
    http: '474554202f20485454502f312e31',
    ssh: '5353482d322e305f3030',
  };
  const lines = ['prefix,label'];
  for (const [label, prefix] of Object.entries(classes)) {
    for (let i = 0; i < 8; i++) lines.push(`${prefix}${(i + 1).toString(16).padStart(2, '0')},${label}`);
  }
  lines.push('zzzz,ignored');
  writeFileSync(csv, lines.join('\n'));
  const db = openDb(':memory:');
  t.after(() => db.close());
  const imp = await ingestPrefixDataset(db, { target: csv, tenant: 'acme', label: 'labelled' });
  assert.equal(imp.rows, 24);
  assert.match(imp.summary[1], /invalid skipped: 1/);
  const gzCsv = join(dir, 'prefixes.csv.gz');
  writeFileSync(gzCsv, gzipSync(readFileSync(csv)));
  const gzImp = await ingestPrefixDataset(db, { target: gzCsv, tenant: 'acme', label: 'labelled-gz' });
  assert.equal(gzImp.rows, 24);
  const ds = getDataset(db, 'acme', 'labelled');
  assert.ok(ds);
  const trained = await trainProtoClassifier(db, ds.id, join(dir, 'th.db'), 'acme', ds.label, 5);
  assert.equal(trained.samples, 24);
  assert.deepEqual(trained.classes, ['http', 'ssh', 'tls']);
  assert.ok(Number.isFinite(trained.finalLoss));
  const preds = await classifyPrefixDataset(db, ds.id, join(dir, 'th.db'), 'acme');
  assert.equal(preds.length, 24);
  for (const p of preds) {
    assert.ok(['http', 'ssh', 'tls'].includes(p.predicted));
    assert.ok(p.confidence >= 0 && p.confidence <= 1);
    assert.equal(p.prefix.length % 2, 0);
  }
  const findings = await scanProtoAnomalies(db, ds.id, join(dir, 'th.db'), 'acme', 0.99, 5);
  assert.ok(findings.length <= 5);
  for (const f of findings) assert.ok(f.confidence < 0.99);
  for (let i = 1; i < findings.length; i++) assert.ok(findings[i - 1].confidence <= findings[i].confidence);

  const synthetic: ProtoPrediction[] = [
    { index: 1, ts: null, src_ip: null, dst_ip: null, dst_port: null, prefix: 'aa', label: null, predicted: 'http', confidence: 0.95 },
    { index: 2, ts: null, src_ip: null, dst_ip: null, dst_port: null, prefix: 'aa', label: null, predicted: 'http', confidence: 0.4 },
    { index: 3, ts: null, src_ip: null, dst_ip: null, dst_port: null, prefix: 'aa', label: null, predicted: 'tls', confidence: 0.2 },
    { index: 4, ts: null, src_ip: null, dst_ip: null, dst_port: null, prefix: 'aa', label: null, predicted: 'ssh', confidence: 0.94 },
  ];
  assert.deepEqual(filterProtoAnomalies(synthetic, 0.95, 10).map((p) => p.index), [3, 2, 4]); // strict below; equal excluded
  assert.deepEqual(filterProtoAnomalies(synthetic, 0.95, 2).map((p) => p.index), [3, 2]);
  assert.throws(() => filterProtoAnomalies(synthetic, 1.1, 10), /threshold/);
});

test('proto classifier API routes and dashboard controls are wired', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-prefix-api-'));
  const csv = join(dir, 'api.csv');
  const lines = ['prefix,label'];
  const bases: Record<string, string> = { tls: '1603010200010001fc0303', http: '474554202f20485454502f312e31', ssh: '5353482d322e305f3030' };
  for (const [label, base] of Object.entries(bases)) for (let i = 0; i < 6; i++) lines.push(`${base}${i.toString(16).padStart(2, '0')},${label}`);
  writeFileSync(csv, lines.join('\n'));
  const srv = await startServe({ db: join(dir, 'api.db'), port: 0, open: false });
  t.after(() => {
    srv.close();
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* windows may hold sqlite briefly */ }
  });
  const post = (path: string, body: unknown) => fetch(`${srv.url}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const waitJob = async (id: number) => {
    const deadline = Date.now() + 30000;
    for (;;) {
      const job = await (await fetch(`${srv.url}/api/job?tenant=acme&id=${id}`)).json() as any;
      if (job.status !== 'queued' && job.status !== 'running') return job;
      if (Date.now() > deadline) throw new Error(`job ${id} timed out`);
      await new Promise((r) => setTimeout(r, 40));
    }
  };
  const imp = await post('/api/import', { kind: 'prefixes', path: csv, tenant: 'acme', label: 'api-lab' });
  assert.equal(imp.status, 202);
  const impJob = await waitJob(((await imp.json()) as any).job.id);
  assert.equal(impJob.status, 'ok', impJob.error);
  assert.equal(impJob.result.rows, 18);
  const tr = await post('/api/ml-proto-train', { tenant: 'acme', label: 'api-lab', epochs: 3 });
  assert.equal(tr.status, 202);
  const trJob = await waitJob(((await tr.json()) as any).job.id);
  assert.equal(trJob.status, 'ok', trJob.error);
  const trained = trJob.result as { classes: string[]; samples: number };
  assert.deepEqual(trained.classes, ['http', 'ssh', 'tls']);
  assert.equal(trained.samples, 18);
  const scan = await fetch(`${srv.url}/api/proto-scan?tenant=acme&label=api-lab&threshold=1&limit=5`);
  assert.equal(scan.status, 200);
  const scanBody = await scan.json() as { label: string; findings: unknown[] };
  assert.equal(scanBody.label, 'api-lab');
  assert.ok(Array.isArray(scanBody.findings));
  const bad = await fetch(`${srv.url}/api/proto-scan?tenant=acme&label=api-lab&threshold=2`);
  assert.equal(bad.status, 400);
  const html = await (await fetch(`${srv.url}/`)).text();
  assert.match(html, /id="protoTrainForm"/);
  assert.match(html, /id="protoScanForm"/);
});
