import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tenantEpochs } from '../epochs.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-epochs-'));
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
  bytes_sent: number; bytes_recv: number;
}>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, bytes_sent, bytes_recv) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? 'tcp',
    row.bytes_sent ?? null, row.bytes_recv ?? null,
  );
};

const eventsDataset = (db: DatabaseSync, label: string): { id: number } =>
  createDataset(db, 'acme', label, 'events');

// three consecutive ISO weeks: 2026-01-12 = W03, 2026-01-19 = W04, 2026-01-26 = W05
const WEEKS = [Date.UTC(2026, 0, 12, 10), Date.UTC(2026, 0, 19, 10), Date.UTC(2026, 0, 26, 10)] as const;

const byKind = (findings: { kind: string }[], kind: string): { kind: string; subject: string; score: number; detail: string }[] =>
  findings.filter((f) => f.kind === kind) as { kind: string; subject: string; score: number; detail: string }[];

test('host gone from the latest week after two active weeks is flagged', () => {
  withTempDb((db) => {
    WEEKS.forEach((ts, i) => {
      const w = eventsDataset(db, `week-${i}`);
      if (i < 2) {
        insertEvent(db, w.id, { ts, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443, bytes_sent: 100, bytes_recv: 100 });
      } else {
        insertEvent(db, w.id, { ts, src_ip: '10.7.0.9', dst_ip: '10.7.0.100', dst_port: 443, bytes_sent: 100, bytes_recv: 100 });
      }
    });
    db.prepare(`INSERT INTO assets (tenant, kind, name, ip, role, site) VALUES ('acme', 'host', 'OLDPC', '10.7.0.5', 'workstation', 'HQ')`).run();
    const r = tenantEpochs(db, 'acme');
    const gone = byKind(r.findings, 'host-gone');
    assert.equal(gone.length, 1, `expected the gone host, got ${JSON.stringify(r.findings)}`);
    assert.equal(gone[0].subject, '10.7.0.5');
    assert.equal(gone[0].score, 60);
    assert.match(gone[0].detail, /2026-W03/);
    assert.match(gone[0].detail, /2026-W05/);
    assert.match(gone[0].detail, /declared as OLDPC/);
    assert.equal(r.summary.gone, 1);
    assert.equal(r.summary.weeks.length, 3);
  });
});

test('hosts active in the latest week or only one prior week are not flagged', () => {
  withTempDb((db) => {
    WEEKS.forEach((ts, i) => {
      const w = eventsDataset(db, `week-${i}`);
      insertEvent(db, w.id, { ts, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 }); // active every week
      if (i === 1) insertEvent(db, w.id, { ts, src_ip: '10.7.0.6', dst_ip: '10.7.0.9', dst_port: 443 }); // one prior week only
      if (i === 2) insertEvent(db, w.id, { ts, src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 443 }); // new in latest
    });
    const r = tenantEpochs(db, 'acme');
    assert.equal(byKind(r.findings, 'host-gone').length, 0, `nothing should be gone: ${JSON.stringify(r.findings)}`);
    assert.equal(r.summary.new, 1);
    assert.equal(r.summary.active, 3); // 10.7.0.5, 10.7.0.7 (src) + 10.7.0.9 (dst) in the latest week
  });
});

test('week-spike: latest week conns above 3x the prior-week median', () => {
  withTempDb((db) => {
    WEEKS.forEach((ts, i) => {
      const w = eventsDataset(db, `week-${i}`);
      const conns = i === 2 ? 100 : 10;
      for (let c = 0; c < conns; c++) {
        insertEvent(db, w.id, { ts, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 });
      }
    });
    const r = tenantEpochs(db, 'acme');
    const spike = byKind(r.findings, 'week-spike');
    assert.equal(spike.length, 1);
    assert.equal(spike[0].subject, '2026-W05');
    assert.equal(spike[0].score, 50);
  });
});

test('comparable weeks do not spike; external hosts are never subjects', () => {
  withTempDb((db) => {
    WEEKS.forEach((ts, i) => {
      const w = eventsDataset(db, `week-${i}`);
      insertEvent(db, w.id, { ts, src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 });
      insertEvent(db, w.id, { ts, src_ip: '203.0.113.9', dst_ip: '10.7.0.5', dst_port: 443 }); // external, gone in W05
    });
    const r = tenantEpochs(db, 'acme');
    assert.equal(byKind(r.findings, 'host-gone').length, 0, 'internal host stayed active; external host must not be a subject');
    assert.equal(byKind(r.findings, 'week-spike').length, 0);
    assert.deepEqual(r.findings, []);
  });
});

test('honest note with fewer than two weeks', () => {
  withTempDb((db) => {
    const empty = tenantEpochs(db, 'acme');
    assert.match(empty.note ?? '', /no events datasets/);
    const w = eventsDataset(db, 'lone-week');
    insertEvent(db, w.id, { ts: WEEKS[0], src_ip: '10.7.0.5', dst_ip: '10.7.0.9', dst_port: 443 });
    const r = tenantEpochs(db, 'acme');
    assert.match(r.note ?? '', /two weeks|at least two/);
    assert.deepEqual(r.findings, []);
    assert.equal(r.summary.weeks.length, 1);
  });
});
