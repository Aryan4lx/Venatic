import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { correlateFindings, extractEntities } from '../correlation.js';

function withTempDb(fn: (db: DatabaseSync) => void | Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'th-correlate-'));
  const db = openDb(join(dir, 'test.db'));
  return (async () => {
    try {
      await fn(db);
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    }
  })();
}

type EvRow = Partial<{ ts: number; src_ip: string; dst_ip: string; dst_port: number; proto: string; dst_host: string; bytes_sent: number; bytes_recv: number }>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, dst_host, bytes_sent, bytes_recv) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId, row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null,
    row.proto ?? null, row.dst_host ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null,
  );
};

const START = Date.parse('2026-10-31T10:00:00Z');

function seedBeacon(db: DatabaseSync, label: string, src = '10.0.0.5', dst = '203.0.113.66'): { id: number } {
  const ds = createDataset(db, 'acme', label, 'events');
  for (let i = 0; i < 45; i++) {
    insertEvent(db, ds.id, { ts: START + i * 60000, src_ip: src, dst_ip: dst, dst_port: 443, proto: 'tcp', bytes_sent: 500, bytes_recv: 5000 });
  }
  return ds;
}

test('extractEntities: explicit ip and domain tokens from a subject only', () => {
  assert.deepEqual(extractEntities('10.0.0.5 -> 203.0.113.66:443'), [
    { kind: 'ip', value: '10.0.0.5' },
    { kind: 'ip', value: '203.0.113.66' },
  ]);
  assert.deepEqual(extractEntities('Evil.Example.COM'), [{ kind: 'domain', value: 'evil.example.com' }]);
  assert.deepEqual(extractEntities('/admin/login.php'), []);
  assert.deepEqual(extractEntities('10.0.0.5 10.0.0.5'), [{ kind: 'ip', value: '10.0.0.5' }]);
  assert.deepEqual(extractEntities('10.0.0.5 -> c2.evil.example:8443'), [
    { kind: 'ip', value: '10.0.0.5' },
    { kind: 'domain', value: 'c2.evil.example' },
  ]);
  assert.deepEqual(extractEntities('999.1.1.1'), [], 'invalid octets are not an ip');
});

test('correlate: merges independent detector votes per entity with dataset-scoped event timeline', async () => {
  await withTempDb(async (db) => {
    const ds = seedBeacon(db, 'week-a');
    const other = seedBeacon(db, 'week-b', '10.0.0.9', '198.51.100.9');
    const r = await correlateFindings(db, join(tmpdir(), 'unused-model'), 'acme', { dataset: 'week-a' });

    assert.equal(r.scope, 'dataset');
    assert.equal(r.dataset.id, ds.id);
    assert.equal(r.dataset.label, 'week-a');
    assert.equal(r.dataset.kind, 'events');
    assert.equal(r.minDetectors, 2);

    const host = r.entities.find((e) => e.entity.value === '10.0.0.5');
    assert.ok(host, 'beaconing source is correlated');
    assert.equal(host.entity.kind, 'ip');
    assert.ok(host.detectors.includes('beaconing'));
    assert.ok(host.detectors.includes('lateral'), 'two independent detectors vote on the same entity');
    assert.equal(new Set(host.detectors).size, host.detectors.length, 'detector list is unique');
    assert.ok(host.votes.every((v) => v.hunt !== 'coverage' && v.hunt !== 'drift' && v.hunt !== 'epochs'), 'tenant-scoped hunts excluded');
    assert.ok(host.votes.every((v) => typeof v.score === 'number' && typeof v.detail === 'string' && /@\d+$/.test(v.detectorVersion)));
    assert.equal('score' in (host as unknown as Record<string, unknown>), false, 'no single combined score is presented');
    assert.ok(host.votes.some((v) => v.hunt === 'beaconing' && v.subject === '10.0.0.5 -> 203.0.113.66:443'));

    assert.equal(host.eventCount, 45);
    assert.equal(host.firstSeen, new Date(START).toISOString());
    assert.equal(host.lastSeen, new Date(START + 44 * 60000).toISOString());
    assert.equal(host.bucketMs, 60000);
    assert.equal(host.timeline.length, 45);
    assert.equal(host.timeline.reduce((n, b) => n + b.count, 0), 45);
    assert.equal(host.timeline.reduce((n, b) => n + b.bytesRecv, 0), 45 * 5000);

    const dst = r.entities.find((e) => e.entity.value === '203.0.113.66');
    assert.ok(dst, 'beacon destination is correlated too');
    assert.equal(dst.eventCount, 45);

    assert.equal(r.entities.some((e) => e.entity.value === '10.0.0.9'), false, 'other dataset entities never leak in');
    assert.ok(other.id !== ds.id);
  });
});

test('correlate: filters by entity and honours minDetectors', async () => {
  await withTempDb(async (db) => {
    seedBeacon(db, 'week-a');
    const dbPath = join(tmpdir(), 'unused-model');
    const filtered = await correlateFindings(db, dbPath, 'acme', { dataset: 'week-a', entity: '10.0.0.5', minDetectors: 5 });
    assert.equal(filtered.entities.length, 1, 'explicit entity lookup returns the entity even above minDetectors');
    assert.equal(filtered.entities[0].entity.value, '10.0.0.5');
    assert.equal(filtered.minDetectors, 5);

    const strict = await correlateFindings(db, dbPath, 'acme', { dataset: 'week-a', minDetectors: 5 });
    assert.equal(strict.entities.length, 0, 'default listing enforces minDetectors');
    assert.equal(strict.totalEntities, 0);

    await assert.rejects(() => correlateFindings(db, dbPath, 'acme', { minDetectors: 0 }), /minDetectors/);
    await assert.rejects(() => correlateFindings(db, dbPath, '', {}), /tenant is required/);
    await assert.rejects(() => correlateFindings(db, dbPath, 'acme', { limit: 0 }), /limit/);
  });
});

