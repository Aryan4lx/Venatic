import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDataset, deleteDataset, openDb } from '../store.js';
import { listModels, formatModelStatus } from '../models.js';
import { startServe } from '../web/server.js';

function writeModel(dir: string, filename: string, value: unknown): void {
  mkdirSync(join(dir, 'models'), { recursive: true });
  writeFileSync(join(dir, 'models', filename), JSON.stringify(value));
}

function cleanupDir(dir: string): void {
  try { rmSync(dir, { recursive: true, force: true }); } catch { /* windows may hold sqlite briefly */ }
}

const farFuture = () => new Date(Date.now() + 3600_000).toISOString();

test('listModels reports missing, valid and unreadable tenant models', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-models-'));
  const db = openDb(':memory:');
  t.after(() => { db.close(); cleanupDir(dir); });
  const dbPath = join(dir, 'venatic.db');
  assert.deepEqual(
    listModels(db, dbPath, 'acme').map((m) => [m.kind, m.exists, m.valid, m.stale]),
    [['host', false, false, false], ['logline', false, false, false], ['proto', false, false, false]],
  );
  createDataset(db, 'acme', 'ev1', 'events');
  writeModel(dir, 'acme.json', { meta: { featureNames: ['conns'], hosts: 40, epochs: 60, trainedOn: 'ev1', savedAt: farFuture() } });
  writeModel(dir, 'acme-lines.json', { topology: {} });
  mkdirSync(join(dir, 'models'), { recursive: true });
  writeFileSync(join(dir, 'models', 'acme-proto.json'), '{not json');
  const models = listModels(db, dbPath, 'acme');
  const host = models[0];
  assert.equal(host.exists, true);
  assert.equal(host.valid, true);
  assert.equal(host.stale, false);
  assert.equal(host.samples, 40);
  assert.equal(host.trainedOn, 'ev1');
  assert.equal(models[1].valid, false);
  assert.match(models[1].error ?? '', /no metadata/);
  assert.equal(models[2].valid, false);
  assert.match(models[2].error ?? '', /unreadable model file/);
});

test('formatModelStatus covers not-trained, trained, stale and invalid models', () => {
  assert.match(formatModelStatus({ kind: 'host', label: 'host autoencoder', exists: false, valid: false, stale: false }), /host autoencoder\s+not trained/);
  assert.match(formatModelStatus({ kind: 'host', label: 'host autoencoder', exists: true, valid: true, stale: false, trainedOn: 'ev1', samples: 40, savedAt: '2026-10-31T20:00:00.000Z' }), /trained\s+- trained on ev1, 40 hosts, saved 2026-10-31T20:00:00.000Z/);
  assert.match(formatModelStatus({ kind: 'proto', label: 'protocol classifier', exists: true, valid: true, stale: true, staleReason: "trained dataset 'pfx1' no longer exists", trainedOn: 'pfx1', samples: 18, classes: ['http', 'ssh'], savedAt: '2026-10-31T20:00:00.000Z' }), /stale\s+- trained on pfx1, 18 samples, classes http\/ssh, saved .* \[trained dataset 'pfx1' no longer exists\]/);
  assert.match(formatModelStatus({ kind: 'logline', label: 'log-line model', exists: true, valid: false, stale: false, error: 'unreadable model file' }), /invalid - unreadable model file/);
});

test('listModels flags stale models when their dataset is re-imported or removed', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-models-stale-'));
  const db = openDb(':memory:');
  t.after(() => { db.close(); cleanupDir(dir); });
  const dbPath = join(dir, 'venatic.db');
  createDataset(db, 'acme', 'ev1', 'events');
  const pfx = createDataset(db, 'acme', 'pfx1', 'prefixes');
  writeModel(dir, 'acme.json', { meta: { featureNames: ['f'], hosts: 35, epochs: 10, trainedOn: 'ev1', savedAt: '2000-01-01T00:00:00.000Z' } });
  writeModel(dir, 'acme-lines.json', { meta: { kind: 'logline-v1', vocab: ['a'], lines: 25, epochs: 5, trainedOn: 'gone', savedAt: farFuture() } });
  writeModel(dir, 'acme-proto.json', { meta: { kind: 'proto-v1', classes: ['http', 'ssh'], samples: 18, epochs: 3, trainedOn: 'pfx1', savedAt: farFuture() } });
  let models = listModels(db, dbPath, 'acme');
  assert.equal(models[0].stale, true);
  assert.match(models[0].staleReason ?? '', /re-imported after training/);
  assert.equal(models[1].stale, true);
  assert.match(models[1].staleReason ?? '', /no longer exists/);
  assert.equal(models[2].stale, false);
  assert.deepEqual(models[2].classes, ['http', 'ssh']);
  deleteDataset(db, pfx.id);
  models = listModels(db, dbPath, 'acme');
  assert.equal(models[2].stale, true);
  assert.match(models[2].staleReason ?? '', /no longer exists/);
});

test('GET /api/models reports model status and marks deleted training data stale', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-models-api-'));
  const csv = join(dir, 'prefix.csv');
  writeFileSync(csv, 'prefix,label\n474554,http\n');
  const srv = await startServe({ db: join(dir, 'api.db'), port: 0, open: false });
  t.after(() => { srv.close(); cleanupDir(dir); });
  const post = (path: string, body: unknown) => fetch(`${srv.url}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const imp = await post('/api/import', { kind: 'prefixes', path: csv, tenant: 'acme', label: 'api-lab' });
  assert.equal(imp.status, 202);
  const jobId = ((await imp.json()) as any).job.id as number;
  for (let tries = 0; tries < 500; tries++) {
    const job = await (await fetch(`${srv.url}/api/job?tenant=acme&id=${jobId}`)).json() as any;
    if (job.status !== 'queued' && job.status !== 'running') {
      assert.equal(job.status, 'ok', job.error);
      break;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  writeModel(dir, 'acme-proto.json', { meta: { kind: 'proto-v1', classes: ['http', 'ssh'], samples: 18, epochs: 3, trainedOn: 'api-lab', savedAt: farFuture() } });
  const res = await fetch(`${srv.url}/api/models?tenant=acme`);
  assert.equal(res.status, 200);
  const body = await res.json() as { models: { kind: string; valid: boolean; stale: boolean; classes?: string[] }[] };
  const proto = body.models.find((m) => m.kind === 'proto');
  assert.equal(proto?.valid, true);
  assert.equal(proto?.stale, false);
  assert.deepEqual(proto?.classes, ['http', 'ssh']);
  assert.equal((await fetch(`${srv.url}/api/models`)).status, 400);
  assert.equal((await post('/api/datasets/delete', { tenant: 'acme', label: 'api-lab' })).status, 200);
  const after = await (await fetch(`${srv.url}/api/models?tenant=acme`)).json() as { models: { kind: string; stale: boolean; staleReason?: string }[] };
  const stale = after.models.find((m) => m.kind === 'proto');
  assert.equal(stale?.stale, true);
  assert.match(stale?.staleReason ?? '', /no longer exists/);
  const html = await (await fetch(`${srv.url}/`)).text();
  assert.match(html, /id="modelStatusOut"/);
  assert.match(html, /\/api\/models/);
});
