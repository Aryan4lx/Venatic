import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { foldDatasets, rebuildNetbase } from '../learn.js';
import { openDb, createDataset, deleteDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-learn-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<{
  ts: number; src_ip: string; dst_ip: string; dst_port: number; proto: string;
  rcode: string; qtype: string; dst_host: string; bytes_sent: number; bytes_recv: number;
}>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, rcode, qtype, dst_host, bytes_sent, bytes_recv) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null,
    row.rcode ?? null, row.qtype ?? null, row.dst_host ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null,
  );
};

const eventsDataset = (db: DatabaseSync, label: string): { id: number } =>
  createDataset(db, 'acme', label, 'events');

const hostStats = (db: DatabaseSync, ip: string): { conns: number; asSrc: number; asDst: number; ports: Record<string, number>; bytesSum: number } => {
  const row = db.prepare(`SELECT stats FROM netbase WHERE tenant = 'acme' AND kind = 'host' AND key = ?`).get(ip) as { stats: string } | undefined;
  return row ? JSON.parse(row.stats) : { conns: 0, asSrc: 0, asDst: 0, ports: {}, bytesSum: 0 };
};

const markerIds = (db: DatabaseSync): number[] =>
  (db.prepare(`SELECT dataset_id FROM netbase_datasets WHERE tenant = 'acme' ORDER BY dataset_id`).all() as { dataset_id: number }[]).map((r) => r.dataset_id);

test('fold is idempotent: second fold leaves counts and markers unchanged', () => {
  withTempDb((db) => {
    const a = eventsDataset(db, 'week-a');
    insertEvent(db, a.id, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 });
    insertEvent(db, a.id, { ts: 2000, src_ip: '10.7.0.9', dst_ip: '10.7.0.5', dst_port: 53 });
    const b = eventsDataset(db, 'week-b');
    insertEvent(db, b.id, { ts: 3000, src_ip: '10.7.0.5', dst_ip: '203.0.113.9', dst_port: 443 });
    const r1 = foldDatasets(db, 'acme');
    assert.deepEqual(r1, { folded: 2, datasets: ['week-a', 'week-b'] });
    const before = hostStats(db, '10.7.0.5');
    assert.equal(before.conns, 3);
    assert.deepEqual(markerIds(db).sort(), [a.id, b.id].sort());
    const r2 = foldDatasets(db, 'acme');
    assert.deepEqual(r2, { folded: 0, datasets: [] });
    assert.deepEqual(hostStats(db, '10.7.0.5'), before);
  });
});

test('stats merge across datasets: conns/ports sum, ts min/max, hour+pair+name rows', () => {
  withTempDb((db) => {
    const h9 = Date.UTC(2026, 0, 15, 9, 0, 0);
    const h17 = Date.UTC(2026, 0, 16, 17, 30, 0);
    const a = eventsDataset(db, 'week-a');
    insertEvent(db, a.id, { ts: h9, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443, bytes_sent: 100, bytes_recv: 200 });
    insertEvent(db, a.id, { ts: h17, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443, bytes_sent: 10, bytes_recv: 20 });
    const b = eventsDataset(db, 'week-b');
    insertEvent(db, b.id, { ts: h9 + 60000, src_ip: '10.7.0.5', dst_ip: '203.0.113.9', dst_port: 53, bytes_sent: 5, bytes_recv: 5 });
    insertEvent(db, b.id, { ts: h9, src_ip: '10.9.0.1', dst_ip: '10.7.0.5', dst_port: 445, dst_host: 'Example.COM' });
    foldDatasets(db, 'acme');
    const h = hostStats(db, '10.7.0.5');
    assert.equal(h.conns, 4); // 2 as src + 1 as src + 1 as dst
    assert.deepEqual(h.ports, { '443': 2, '53': 1, '445': 1 });
    assert.equal(h.asSrc, 3);
    assert.equal(h.asDst, 1);
    assert.equal(h.bytesSum, 340);
    const row = db.prepare(`SELECT first_ts, last_ts FROM netbase WHERE tenant = 'acme' AND kind = 'host' AND key = '10.7.0.5'`).get() as { first_ts: number; last_ts: number };
    assert.equal(row.first_ts, h9);
    assert.equal(row.last_ts, h17);
    const hourKeys = (db.prepare(`SELECT key FROM netbase WHERE tenant = 'acme' AND kind = 'hour' ORDER BY key`).all() as { key: string }[]).map((r) => r.key);
    assert.deepEqual(hourKeys, ['17', '9']);
    const pair = db.prepare(`SELECT stats FROM netbase WHERE tenant = 'acme' AND kind = 'pair' AND key = '10.7.0.5|203.0.113.9'`).get() as { stats: string } | undefined;
    assert.equal(pair && JSON.parse(pair.stats).conns, 1);
    const name = db.prepare(`SELECT key FROM netbase WHERE tenant = 'acme' AND kind = 'name' AND key = 'example.com'`).get();
    assert.ok(name, 'name folded lowercased');
  });
});

test('excludeDatasetId skips that dataset; plain fold picks it up later', () => {
  withTempDb((db) => {
    const a = eventsDataset(db, 'week-a');
    insertEvent(db, a.id, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 });
    const b = eventsDataset(db, 'week-b');
    insertEvent(db, b.id, { ts: 2000, src_ip: '10.8.0.1', dst_ip: '10.8.0.9', dst_port: 80 });
    const r = foldDatasets(db, 'acme', b.id);
    assert.deepEqual(r, { folded: 1, datasets: ['week-a'] });
    assert.equal(hostStats(db, '10.8.0.1').conns, 0);
    const r2 = foldDatasets(db, 'acme');
    assert.deepEqual(r2, { folded: 1, datasets: ['week-b'] });
    assert.equal(hostStats(db, '10.8.0.1').conns, 1);
  });
});

test('rebuildNetbase after dataset delete reflects remaining datasets only', () => {
  withTempDb((db) => {
    const a = eventsDataset(db, 'week-a');
    insertEvent(db, a.id, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 });
    const b = eventsDataset(db, 'week-b');
    insertEvent(db, b.id, { ts: 2000, src_ip: '10.8.0.1', dst_ip: '10.8.0.9', dst_port: 80 });
    foldDatasets(db, 'acme');
    db.prepare('DELETE FROM datasets WHERE id = ?').run(b.id);
    rebuildNetbase(db, 'acme');
    assert.equal(hostStats(db, '10.8.0.1').conns, 0);
    assert.equal(hostStats(db, '10.7.0.5').conns, 1);
    assert.deepEqual(markerIds(db), [a.id]);
  });
});

test('deleteDataset hook rebuilds and keeps the newest dataset as drift subject', () => {
  withTempDb((db) => {
    const a = eventsDataset(db, 'week-a');
    insertEvent(db, a.id, { ts: 1000, src_ip: '10.7.0.1', dst_ip: '10.7.0.9', dst_port: 443 });
    const b = eventsDataset(db, 'week-b');
    insertEvent(db, b.id, { ts: 2000, src_ip: '10.7.0.2', dst_ip: '10.7.0.9', dst_port: 443 });
    const c = eventsDataset(db, 'week-c');
    insertEvent(db, c.id, { ts: 3000, src_ip: '10.7.0.3', dst_ip: '10.7.0.9', dst_port: 443 });
    deleteDataset(db, a.id);
    // learned = week-b only; week-c (the new drift subject) must stay unfolded
    assert.deepEqual(markerIds(db), [b.id]);
    assert.equal(hostStats(db, '10.7.0.1').conns, 0, 'deleted dataset folded out');
    assert.equal(hostStats(db, '10.7.0.2').conns, 1);
    assert.equal(hostStats(db, '10.7.0.3').conns, 0, 'newest dataset must not be folded by the rebuild');
  });
});
