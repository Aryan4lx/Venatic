import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { huntWeb } from '../hunts.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-webshell-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 't1', 'events1', 'events').id;
    fn(db, ds);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'method' | 'uri' | 'status' | 'bytes_sent' | 'user_agent', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare('INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, method, uri, status, bytes_sent, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.method ?? null, row.uri ?? null, row.status ?? null, row.bytes_sent ?? null, row.user_agent ?? null,
  );
};

// repeated small POSTs from one client to a script path that is never fetched
const postTo = (db: DatabaseSync, ds: number, opts: { dst: string; uri: string; n: number; sent?: number; src?: string }): void => {
  for (let i = 0; i < opts.n; i++) insertEvent(db, ds, { ts: 1000 + i, src_ip: opts.src ?? '10.0.0.9', dst_ip: opts.dst, dst_port: 80, method: 'POST', uri: opts.uri, status: 200, bytes_sent: opts.sent ?? 300 });
};

test('webshell: repeated small POSTs to a script path never GETed', () => {
  withTempDb((db, ds) => {
    postTo(db, ds, { dst: '10.0.1.20', uri: '/uploads/p8k2f.php?cmd=whoami', n: 5 });
    const r = huntWeb(db, ds);
    const shells = r.filter((f) => f.kind === 'webshell');
    assert.equal(shells.length, 1);
    assert.equal(shells[0].src_ip, '10.0.0.9');
    assert.equal(shells[0].dst_ip, '10.0.1.20');
    assert.equal(shells[0].conns, 5);
    assert.equal(shells[0].score, 85); // 55 + 15 (uploads/.php path) + 10 (single src) + 5 (internal dst); n < 10
    assert.match(shells[0].detail, /T1505\.003/);
  });
});

test('webshell: never-GET gate - a fetched path is not a shell', () => {
  withTempDb((db, ds) => {
    postTo(db, ds, { dst: '10.0.1.20', uri: '/portal/report', n: 5 });
    for (let i = 0; i < 3; i++) insertEvent(db, ds, { ts: 2000 + i, src_ip: '10.0.0.4', dst_ip: '10.0.1.20', dst_port: 80, method: 'GET', uri: '/portal/report', status: 200, bytes_sent: 500 });
    const r = huntWeb(db, ds);
    assert.ok(!r.some((f) => f.kind === 'webshell'));
  });
});

test('webshell: fleet-wide endpoint excluded by few-src gate', () => {
  withTempDb((db, ds) => {
    for (let s = 1; s <= 8; s++) postTo(db, ds, { dst: '10.0.1.20', uri: '/api/sync', n: 3, src: `10.0.0.${s}`, sent: 900 });
    const r = huntWeb(db, ds);
    assert.ok(!r.some((f) => f.kind === 'webshell'));
  });
});

test('webshell: repetition gate - one POST alone is nothing', () => {
  withTempDb((db, ds) => {
    postTo(db, ds, { dst: '10.0.1.20', uri: '/uploads/x.php', n: 1 });
    const r = huntWeb(db, ds);
    assert.ok(!r.some((f) => f.kind === 'webshell'));
  });
});
