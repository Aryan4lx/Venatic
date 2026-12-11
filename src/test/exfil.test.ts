import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { huntExfil } from '../hunts.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-exfil-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 't1', 'events1', 'events').id;
    fn(db, ds);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'bytes_sent' | 'bytes_recv', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare('INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, bytes_sent, bytes_recv) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null,
  );
};

const flow = (db: DatabaseSync, ds: number, opts: { src: string; dst: string; n: number; sent: number; recv: number }): void => {
  for (let i = 0; i < opts.n; i++) insertEvent(db, ds, { ts: 1000 + i, src_ip: opts.src, dst_ip: opts.dst, dst_port: 443, proto: 'tcp', bytes_sent: opts.sent, bytes_recv: opts.recv });
};

test('exfil: upload-dominant flow to an external host is flagged', () => {
  withTempDb((db, ds) => {
    flow(db, ds, { src: '10.0.0.5', dst: '198.51.100.20', n: 5, sent: 2_000_000, recv: 50_000 }); // 10 MB out, 0.25 MB back, ratio 20
    const r = huntExfil(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].src_ip, '10.0.0.5');
    assert.equal(r[0].dst_ip, '198.51.100.20');
    assert.equal(r[0].sent, 10_000_000);
    assert.equal(r[0].recv, 250_000);
    assert.ok(r[0].ratio >= 39 && r[0].ratio <= 41); // 10 MB out / 0.25 MB back
    assert.equal(r[0].score, 70); // 60 + 10 (ratio >= 20)
    assert.ok(r[0].detail.includes('T1041'));
  });
});

test('exfil: download-heavy and internal flows stay quiet', () => {
  withTempDb((db, ds) => {
    flow(db, ds, { src: '10.0.0.5', dst: '198.51.100.21', n: 10, sent: 100_000, recv: 20_000_000 }); // normal download
    flow(db, ds, { src: '10.0.0.6', dst: '10.0.1.9', n: 5, sent: 5_000_000, recv: 10_000 }); // upload-heavy but internal (backup to file server)
    assert.equal(huntExfil(db, ds).length, 0);
  });
});

test('exfil: below the size floor does not fire, opt override does', () => {
  withTempDb((db, ds) => {
    flow(db, ds, { src: '10.0.0.7', dst: '198.51.100.22', n: 4, sent: 500_000, recv: 1_000 }); // 2 MB total < 5 MB floor
    assert.equal(huntExfil(db, ds).length, 0);
    const r = huntExfil(db, ds, { minSent: 1_000_000 });
    assert.equal(r.length, 1);
    assert.equal(r[0].score, 70); // 60 + 10 (ratio 500 >= 20); recv > 0 so no one-way bonus
  });
});

test('exfil: near-one-way (all recv 0) and huge volumes score higher', () => {
  withTempDb((db, ds) => {
    flow(db, ds, { src: '10.0.0.8', dst: '198.51.100.23', n: 6, sent: 10_000_000, recv: 0 }); // 60 MB, nothing back
    const r = huntExfil(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].score, 90); // 60 + 10 (>= 50 MB) + 10 (ratio >= 20; recv 0 counts as one-way)
  });
});
