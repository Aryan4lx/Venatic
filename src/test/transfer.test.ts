import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { huntTransfer } from '../hunts.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-transfer-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 't1', 'events1', 'events').id;
    fn(db, ds);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'uri' | 'status' | 'bytes_sent' | 'bytes_recv', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare('INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, uri, status, bytes_sent, bytes_recv) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null, row.uri ?? null, row.status ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null,
  );
};

const download = (db: DatabaseSync, ds: number, opts: { src: string; ts: number; uri?: string; dst?: string; bytes?: number }): void =>
  insertEvent(db, ds, { ts: opts.ts, src_ip: opts.src, dst_ip: opts.dst ?? '198.51.100.9', dst_port: 443, uri: opts.uri ?? '/x.exe', status: 200, bytes_sent: 500, bytes_recv: opts.bytes ?? 3_000_000 });

const conn = (db: DatabaseSync, ds: number, opts: { ts: number; src: string; dst: string; sent?: number; recv?: number }): void =>
  insertEvent(db, ds, { ts: opts.ts, src_ip: opts.src, dst_ip: opts.dst, dst_port: 8080, proto: 'tcp', bytes_sent: opts.sent ?? 100, bytes_recv: opts.recv ?? 200 });

test('transfer: payload download followed by first-ever contact is flagged', () => {
  withTempDb((db, ds) => {
    // baseline traffic: src already talks to .1 and .2 BEFORE the download
    conn(db, ds, { ts: 1000, src: '10.0.0.5', dst: '10.0.1.1' });
    conn(db, ds, { ts: 2000, src: '10.0.0.5', dst: '10.0.1.2' });
    download(db, ds, { src: '10.0.0.5', ts: 60_000 }); // t+60s, 3 MB .exe
    conn(db, ds, { ts: 60_000 + 180_000, src: '10.0.0.5', dst: '10.0.1.1' }); // known dst, ignore
    conn(db, ds, { ts: 60_000 + 200_000, src: '10.0.0.5', dst: '10.0.1.99' }); // first-ever contact inside window
    const r = huntTransfer(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].src_ip, '10.0.0.5');
    assert.equal(r[0].new_dsts.length, 1);
    assert.equal(r[0].new_dsts[0], '10.0.1.99');
    assert.equal(r[0].first_dst, '10.0.1.99');
    assert.equal(r[0].delta_ms, 200_000);
    assert.ok(r[0].score >= 65);
    assert.ok(r[0].detail.includes('T1105'));
  });
});

test('transfer: contacts that predate the download are not new, download dst is excluded', () => {
  withTempDb((db, ds) => {
    conn(db, ds, { ts: 1000, src: '10.0.0.5', dst: '10.0.1.7' });
    download(db, ds, { src: '10.0.0.5', ts: 60_000, dst: '198.51.100.9' });
    conn(db, ds, { ts: 60_000 + 5_000, src: '10.0.0.5', dst: '10.0.1.7' }); // known
    conn(db, ds, { ts: 60_000 + 6_000, src: '10.0.0.5', dst: '198.51.100.9' }); // the download host itself
    assert.equal(huntTransfer(db, ds).length, 0);
  });
});

test('transfer: contact outside the window does not fire', () => {
  withTempDb((db, ds) => {
    download(db, ds, { src: '10.0.0.5', ts: 0 });
    conn(db, ds, { ts: 16 * 60_000, src: '10.0.0.5', dst: '10.0.1.42' }); // default window is 15 min
    assert.equal(huntTransfer(db, ds).length, 0);
  });
});

test('transfer: window opt and plain-download (non-exec) noise stays quiet', () => {
  withTempDb((db, ds) => {
    download(db, ds, { src: '10.0.0.5', ts: 0, uri: '/big.bin', bytes: 900_000 }); // not a payload ext
    conn(db, ds, { ts: 60_000, src: '10.0.0.5', dst: '10.0.1.42' });
    assert.equal(huntTransfer(db, ds).length, 0);
    // with the window overridden, the same pattern via an exec uri fires
    download(db, ds, { src: '10.0.0.6', ts: 1_000_000 });
    conn(db, ds, { ts: 1_500_000, src: '10.0.0.6', dst: '10.0.1.77' });
    const r = huntTransfer(db, ds, { windowMs: 600_000 });
    assert.equal(r.length, 1);
    assert.equal(r[0].src_ip, '10.0.0.6');
  });
});
