import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { huntPortScan } from '../hunts.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-scan-'));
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

// sweep the first `pairs` (dst, port) combinations from a 12-host x multi-port grid
const sweep = (db: DatabaseSync, ds: number, src: string, pairs: number, sent: number, recv: number): void => {
  const dsts = 12;
  let added = 0;
  for (let h = 0; h < dsts && added < pairs; h++) {
    for (let p = 0; p < 20 && added < pairs; p++) {
      insertEvent(db, ds, { ts: 1000 + added, src_ip: src, dst_ip: `10.0.1.${h + 1}`, dst_port: 20 + p * 3, proto: 'tcp', bytes_sent: sent, bytes_recv: recv });
      added++;
    }
  }
};

test('scan: wide low-byte sweep is flagged and scored by pair count', () => {
  withTempDb((db, ds) => {
    sweep(db, ds, '10.0.0.5', 30, 1, 0);
    const r = huntPortScan(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].src_ip, '10.0.0.5');
    assert.equal(r[0].pairs, 30);
    assert.equal(r[0].conns, 30);
    assert.equal(r[0].score, 75); // 50 + 15 (30 pairs) + 10 (all tiny)
    assert.equal(r[0].samples.length, 3);
    assert.ok(r[0].detail.includes('T1046'));
  });
});

test('scan: same-port fan-out to many hosts is replication, not a scan', () => {
  withTempDb((db, ds) => {
    for (let h = 0; h < 30; h++) insertEvent(db, ds, { ts: 1000 + h, src_ip: '10.0.0.5', dst_ip: `10.0.1.${h + 1}`, dst_port: 445, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    assert.ok(!huntPortScan(db, ds).some((f) => f.src_ip === '10.0.0.5'));
  });
});

test('scan: real traffic across many ports is not a scan', () => {
  withTempDb((db, ds) => {
    sweep(db, ds, '10.0.0.6', 30, 5000, 20000);
    assert.ok(!huntPortScan(db, ds).some((f) => f.src_ip === '10.0.0.6'));
  });
});

test('scan: below pair threshold stays quiet', () => {
  withTempDb((db, ds) => {
    sweep(db, ds, '10.0.0.7', 10, 1, 0);
    assert.ok(!huntPortScan(db, ds).some((f) => f.src_ip === '10.0.0.7'));
  });
});
