import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { huntDenySpike } from '../nethunts.js';
import { executeHunt } from '../huntpayload.js';
import { HUNT_CATALOG } from '../huntcatalog.js';

function withTempDb(fn: (db: DatabaseSync, ds: number, dbPath: string) => void | Promise<void>): Promise<void> | void {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-nethunts-'));
  const dbPath = join(dir, 'test.db');
  const db = openDb(dbPath);
  const done = () => {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  };
  try {
    const ds = createDataset(db, 't1', 'events1', 'events').id;
    const result = fn(db, ds, dbPath);
    if (result instanceof Promise) return result.finally(done);
    done();
  } catch (err) {
    done();
    throw err;
  }
}

const insertEvent = (
  db: DatabaseSync,
  datasetId: number,
  row: { ts?: number; src_ip?: string; dst_ip?: string; dst_port?: number; action?: string; dst_host?: string; bytes_sent?: number; bytes_recv?: number; app?: string; rule_id?: string; rule_name?: string; src_zone?: string; dst_zone?: string },
): void => {
  const keys = Object.keys(row) as (keyof typeof row)[];
  db.prepare(`INSERT INTO events (dataset_id, ${keys.join(', ')}) VALUES (?, ${keys.map(() => '?').join(', ')})`)
    .run(datasetId, ...keys.map((k) => row[k] ?? null));
};

test('deny-spike flags a source with many denies across many ports and ignores allowed traffic', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 25; i++) {
      insertEvent(db, ds, { ts: 1000 + i, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 20 + (i % 10), action: 'deny' });
    }
    for (let i = 0; i < 25; i++) {
      insertEvent(db, ds, { ts: 2000 + i, src_ip: '10.0.0.6', dst_ip: '203.0.113.50', dst_port: 20 + (i % 2), action: 'deny' });
    }
    for (let i = 0; i < 25; i++) {
      insertEvent(db, ds, { ts: 3000 + i, src_ip: '10.0.0.7', dst_ip: '203.0.113.50', dst_port: 443, action: 'allow' });
    }
    const findings = huntDenySpike(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'deny-spike');
    assert.equal(f.subject, '10.0.0.5');
    assert.equal(f.denies, 25);
    assert.equal(f.distinctDsts, 1);
    assert.equal(f.distinctPorts, 10);
    assert.deepEqual(f.samplePorts, [20, 21, 22, 23, 24]);
    assert.equal(f.firstTs, 1000);
    assert.equal(f.lastTs, 1024);
    assert.equal(f.score, 77);
    assert.match(f.detail, /25 denies to 1 dst\(s\) across 10 port\(s\) \(20, 21, 22, 23, 24\)/);
  });
});

test('deny-spike respects thresholds and limit', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 22, action: 'drop' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 23, action: 'reject' });
    assert.equal(huntDenySpike(db, ds, { minDenies: 2, minPorts: 2 }).length, 1);
    assert.equal(huntDenySpike(db, ds, { minDenies: 3, minPorts: 2 }).length, 0);
    for (let i = 0; i < 30; i++) {
      insertEvent(db, ds, { ts: 10 + i, src_ip: '10.0.0.9', dst_ip: '203.0.113.51', dst_port: 30 + (i % 12), action: 'deny' });
    }
    const top = huntDenySpike(db, ds, { limit: 1, minDenies: 2, minPorts: 2 });
    assert.equal(top.length, 1);
    assert.equal(top[0].src_ip, '10.0.0.9');
  });
});

test('deny-spike with no denies returns empty', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, action: 'allow' });
    assert.deepEqual(huntDenySpike(db, ds), []);
  });
});

test('every network family hunt executes through huntPayload', async () => {
  await withTempDb(async (db, ds, dbPath) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, action: 'deny' });
    const ids = HUNT_CATALOG.filter((h) => h.family === 'network').map((h) => h.id);
    assert.ok(ids.includes('deny-spike'));
    for (const id of ids) {
      const payload = await executeHunt(db, dbPath, 't1', new URLSearchParams({ hunt: id, label: 'events1', limit: '5' }));
      assert.ok(payload && typeof payload === 'object' && Array.isArray((payload as { findings?: unknown }).findings), `${id} returns findings array`);
    }
  });
});
