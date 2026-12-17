import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../store.js';
import {
  listThresholds,
  setThreshold,
  removeThreshold,
  filterByThreshold,
  filterEnsembleByThresholds,
  SCORED_HUNTS,
  type HuntThreshold,
} from '../thresholds.js';

function withDb<T>(fn: (db: ReturnType<typeof openDb>) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'th-thresh-'));
  const db = openDb(join(dir, 'thresh.db'));
  try {
    return fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

function threshold(hunt: string, minScore: number): HuntThreshold {
  return { tenant: 'acme', hunt, minScore, updatedAt: '2026-12-16 00:00:00' };
}

test('thresholds: upsert, list ordering, tenant isolation and validation errors', () => {
  for (const h of ['beaconing', 'ensemble', 'inventory']) assert.ok((SCORED_HUNTS as readonly string[]).includes(h));
  for (const h of ['volume', 'long-conns', 'dns-clusters', 'gaps']) assert.ok(!(SCORED_HUNTS as readonly string[]).includes(h));
  withDb((db) => {
    assert.deepEqual(listThresholds(db, 'acme'), []);
    const a = setThreshold(db, 'acme', ' Beaconing ', 60);
    assert.equal(a.hunt, 'beaconing');
    assert.equal(a.minScore, 60);
    assert.ok(a.updatedAt);
    setThreshold(db, 'acme', 'scan', 40);
    assert.deepEqual(listThresholds(db, 'acme').map((t) => `${t.hunt}:${t.minScore}`), ['beaconing:60', 'scan:40']);
    assert.deepEqual(listThresholds(db, 'other'), []);

    const updated = setThreshold(db, 'acme', 'beaconing', 75);
    assert.equal(updated.minScore, 75);
    assert.equal(listThresholds(db, 'acme').length, 2);
    assert.equal(listThresholds(db, 'acme')[0].minScore, 75);

    assert.throws(() => setThreshold(db, 'acme', 'beaconing', 101), /between 0 and 100/);
    assert.throws(() => setThreshold(db, 'acme', 'beaconing', -1), /between 0 and 100/);
    assert.throws(() => setThreshold(db, 'acme', 'beaconing', 60.5), /integer/);
    assert.throws(() => setThreshold(db, '   ', 'beaconing', 60), /tenant is required/);
    assert.throws(() => setThreshold(db, 'acme', 'bad hunt', 60), /invalid hunt/);
    assert.throws(() => setThreshold(db, 'acme', 'volume', 60), /has no numeric score/);
    assert.throws(() => setThreshold(db, 'acme', 'long-conns', 60), /has no numeric score/);
    assert.throws(() => setThreshold(db, 'acme', 'gaps', 60), /has no numeric score/);

    assert.equal(removeThreshold(db, 'other', 'beaconing'), false);
    assert.equal(removeThreshold(db, 'acme', 'beaconing'), true);
    assert.deepEqual(listThresholds(db, 'acme').map((t) => t.hunt), ['scan']);
    assert.throws(() => removeThreshold(db, 'acme', 'bad hunt'), /invalid hunt/);
  });
});

test('filterByThreshold hides scored rows below the hunt floor and keeps boundary rows', () => {
  const rows = [
    { subject: 'high', score: 90 },
    { subject: 'boundary', score: 60 },
    { subject: 'low', score: 59 },
    { subject: 'unscored' },
  ];
  const thresholds = [threshold('beaconing', 60), threshold('scan', 10)];
  const res = filterByThreshold(thresholds, 'beaconing', rows);
  assert.deepEqual(res.kept.map((r) => r.subject), ['high', 'boundary', 'unscored']);
  assert.equal(res.belowThreshold, 1);
  assert.equal(res.minScore, 60);

  const other = filterByThreshold(thresholds, 'web', rows);
  assert.deepEqual(other.kept, rows);
  assert.equal(other.belowThreshold, 0);
  assert.deepEqual(filterByThreshold([], 'beaconing', rows).kept, rows);

  const noRows = filterByThreshold(thresholds, 'beaconing', []);
  assert.deepEqual(noRows.kept, []);
  assert.equal(noRows.belowThreshold, 0);
  assert.equal(noRows.minScore, 60);
});

test('filterEnsembleByThresholds applies both per-detector and global ensemble floors', () => {
  const rows = [
    { hunt: 'beaconing', subject: 'a', score: 55, detail: '' },
    { hunt: 'scan', subject: 'b', score: 35, detail: '' },
    { hunt: 'web', subject: 'c', score: 80, detail: '' },
    { hunt: 'beaconing', subject: 'd', score: 90, detail: '' },
  ];
  const perHunt = filterEnsembleByThresholds([threshold('beaconing', 60)], rows);
  assert.deepEqual(perHunt.kept.map((r) => r.subject), ['b', 'c', 'd']);
  assert.equal(perHunt.belowThreshold, 1);

  const global = filterEnsembleByThresholds([threshold('beaconing', 60), threshold('ensemble', 40)], rows);
  assert.deepEqual(global.kept.map((r) => r.subject), ['c', 'd']);
  assert.equal(global.belowThreshold, 2);

  const allHidden = filterEnsembleByThresholds([threshold('ensemble', 100)], rows);
  assert.deepEqual(allHidden.kept, []);
  assert.equal(allHidden.belowThreshold, 4);

  assert.deepEqual(filterEnsembleByThresholds([], rows).kept, rows);
  const noRows = filterEnsembleByThresholds([threshold('ensemble', 100)], []);
  assert.deepEqual(noRows.kept, []);
  assert.equal(noRows.belowThreshold, 0);
});
