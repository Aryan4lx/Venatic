import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { huntGaps } from '../gaps.js';

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port', number | string | null>>;

function withTenant(fn: (db: DatabaseSync, ds: (label: string) => number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-gaps-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const made = new Map<string, number>();
    fn(db, (label) => {
      const hit = made.get(label);
      if (hit !== undefined) return hit;
      const id = createDataset(db, 't1', label, 'events').id;
      made.set(label, id);
      return id;
    });
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare('INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port) VALUES (?, ?, ?, ?, ?)').run(
    datasetId,
    row.ts ?? null,
    row.src_ip ?? null,
    row.dst_ip ?? null,
    row.dst_port ?? null,
  );
};

test('returns null when the tenant has fewer than two events datasets', () => {
  withTenant((db, ds) => {
    insertEvent(db, ds('only'), { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    assert.equal(huntGaps(db, 't1'), null);
  });
});

test('host present in the newer dataset only is a new gap with its own stamps', () => {
  withTenant((db, ds) => {
    const from = ds('week1');
    const to = ds('week2');
    insertEvent(db, from, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, to, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, to, { ts: 2500, src_ip: '10.0.0.77', dst_ip: '10.0.0.2', dst_port: 445 }); // only in week2
    const r = huntGaps(db, 't1');
    assert.ok(r);
    assert.equal(r.from.label, 'week1');
    assert.equal(r.to.label, 'week2');
    const g = r.gaps.find((x) => x.ip === '10.0.0.77');
    assert.ok(g);
    assert.equal(g.direction, 'new');
    assert.equal(g.presentIn, 'week2');
    assert.equal(g.absentIn, 'week1');
    assert.equal(g.conns, 1);
    assert.equal(g.firstSeenMs, 2500);
    assert.equal(g.score, 40);
  });
});

test('host present in the older dataset only is a vanished gap', () => {
  withTenant((db, ds) => {
    const from = ds('week1');
    const to = ds('week2');
    insertEvent(db, from, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, from, { ts: 1500, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 22 }); // only in week1
    insertEvent(db, to, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    const r = huntGaps(db, 't1');
    assert.ok(r);
    const g = r.gaps.find((x) => x.ip === '10.0.0.9');
    assert.ok(g);
    assert.equal(g.direction, 'vanished');
    assert.equal(g.presentIn, 'week1');
    assert.equal(g.absentIn, 'week2');
    assert.equal(g.lastSeenMs, 1500);
    assert.equal(g.score, 40);
  });
});

test('explicit from/to labels override the two-newest default', () => {
  withTenant((db, ds) => {
    const a = ds('monday');
    const b = ds('tuesday');
    const c = ds('wednesday');
    insertEvent(db, a, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, b, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, b, { ts: 2100, src_ip: '10.0.0.6', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, c, { ts: 3000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    const r = huntGaps(db, 't1', { fromLabel: 'monday', toLabel: 'tuesday' });
    assert.ok(r);
    assert.equal(r.from.id, a);
    assert.equal(r.to.id, b);
    assert.ok(r.gaps.some((g) => g.ip === '10.0.0.6' && g.direction === 'new'));
    void c;
  });
});

test('limit caps the ranked gap list', () => {
  withTenant((db, ds) => {
    const from = ds('week1');
    const to = ds('week2');
    for (let i = 20; i < 25; i++) insertEvent(db, to, { ts: 2000, src_ip: `10.0.0.${i}`, dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, from, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    const r = huntGaps(db, 't1', { limit: 3 });
    assert.ok(r);
    assert.equal(r.gaps.length, 3);
  });
});
