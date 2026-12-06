import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tenantPeers } from '../peers.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-peers-'));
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
  dst_host: string; bytes_sent: number; bytes_recv: number;
}>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, dst_host, bytes_sent, bytes_recv) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? 'tcp',
    row.dst_host ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null,
  );
};

const eventsDataset = (db: DatabaseSync, label: string): { id: number } =>
  createDataset(db, 'acme', label, 'events');

const declareAsset = (db: DatabaseSync, name: string, ip: string, role: string, site: string): void => {
  db.prepare(`INSERT INTO assets (tenant, kind, name, ip, role, site) VALUES ('acme', 'host', ?, ?, ?, ?)`).run(name, ip, role, site);
};

// three calm workstations + an outlier, all in folded history (learned state)
function makePeers(db: DatabaseSync): void {
  const week = eventsDataset(db, 'learn-week');
  const row = (ip: string, conns: number, bytes: number): void => {
    for (let i = 0; i < conns; i++) {
      insertEvent(db, week.id, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: ip, dst_ip: '10.7.0.200', dst_port: 443, bytes_sent: bytes, bytes_recv: bytes });
    }
  };
  row('10.7.0.1', 30, 100);
  row('10.7.0.2', 30, 100);
  row('10.7.0.3', 30, 100);
  row('10.7.0.9', 40, 5000); // bytes/conn ~50x peers, conns above the floor
}

const byKind = (findings: { kind: string }[], kind: string): { kind: string; subject: string; score: number; detail: string }[] =>
  findings.filter((f) => f.kind === kind) as { kind: string; subject: string; score: number; detail: string }[];

test('declared host deviating from its peer group is flagged', () => {
  withTempDb((db) => {
    makePeers(db);
    for (const [n, ip] of [['PC-01', '10.7.0.1'], ['PC-02', '10.7.0.2'], ['PC-03', '10.7.0.3'], ['PC-09', '10.7.0.9']] as const) {
      declareAsset(db, n, ip, 'workstation', 'HQ');
    }
    const r = tenantPeers(db, 'acme');
    const out = byKind(r.findings, 'peer-outlier');
    assert.equal(out.length, 1, `expected only the outlier, got ${JSON.stringify(r.findings)}`);
    assert.equal(out[0].subject, '10.7.0.9');
    assert.equal(out[0].score, 60);
    assert.match(out[0].detail, /workstation @ hq/i);
    assert.match(out[0].detail, /declared as PC-09/);
    assert.equal(r.summary.groups, 1);
    assert.equal(r.summary.hostsScored, 4);
  });
});

test('zero-history declared hosts do not dilute peer medians', () => {
  withTempDb((db) => {
    const week = eventsDataset(db, 'learn-week');
    const row = (ip: string, conns: number, bytes: number): void => {
      for (let i = 0; i < conns; i++) {
        insertEvent(db, week.id, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: ip, dst_ip: '10.7.0.200', dst_port: 443, bytes_sent: bytes, bytes_recv: bytes });
      }
    };
    row('10.7.0.1', 30, 100);
    row('10.7.0.9', 40, 300); // bytes/conn 600 = 3x the active peer: must NOT fire
    row('10.7.0.10', 40, 2500); // bytes/conn 5000: must fire, median 600
    // byte-less learned hosts: conns recorded but no byte columns -> bpc 0 in the median
    for (const ip of ['10.7.0.11', '10.7.0.12', '10.7.0.13']) {
      for (let i = 0; i < 30; i++) {
        insertEvent(db, week.id, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: ip, dst_ip: '10.7.0.200', dst_port: 443 });
      }
    }
    declareAsset(db, 'PC-01', '10.7.0.1', 'workstation', 'hq');
    declareAsset(db, 'PC-09', '10.7.0.9', 'workstation', 'hq');
    declareAsset(db, 'PC-10', '10.7.0.10', 'workstation', 'hq');
    declareAsset(db, 'PC-11', '10.7.0.11', 'workstation', 'hq');
    declareAsset(db, 'PC-12', '10.7.0.12', 'workstation', 'hq');
    declareAsset(db, 'PC-13', '10.7.0.13', 'workstation', 'hq');
    const r = tenantPeers(db, 'acme');
    const out = byKind(r.findings, 'peer-outlier');
    assert.ok(!out.some((f) => f.subject === '10.7.0.9'), '3x active peers must stay under the gate once silent hosts are excluded');
    const hit = out.find((f) => f.subject === '10.7.0.10');
    assert.ok(hit, 'extreme outlier must still fire');
    assert.match(hit.detail, /peer median 600/);
  });
});

test('conns deviation fires the same finding kind', () => {
  withTempDb((db) => {
    const week = eventsDataset(db, 'learn-week');
    const row = (ip: string, conns: number, bytes: number): void => {
      for (let i = 0; i < conns; i++) {
        insertEvent(db, week.id, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: ip, dst_ip: '10.7.0.200', dst_port: 443, bytes_sent: bytes, bytes_recv: bytes });
      }
    };
    row('10.7.1.1', 30, 100);
    row('10.7.1.2', 30, 100);
    row('10.7.1.3', 30, 100);
    row('10.7.1.9', 300, 100); // same bpc, 10x conns
    for (const [n, ip] of [['PC-11', '10.7.1.1'], ['PC-12', '10.7.1.2'], ['PC-13', '10.7.1.3'], ['PC-19', '10.7.1.9']] as const) {
      declareAsset(db, n, ip, 'workstation', 'Branch');
    }
    const r = tenantPeers(db, 'acme');
    const out = byKind(r.findings, 'peer-outlier');
    assert.equal(out.length, 1);
    assert.equal(out[0].subject, '10.7.1.9');
    assert.match(out[0].detail, /conns/);
  });
});

test('groups below the minimum are not scored; undeclared hosts are never subjects', () => {
  withTempDb((db) => {
    makePeers(db);
    declareAsset(db, 'PC-01', '10.7.0.1', 'workstation', 'HQ');
    declareAsset(db, 'PC-02', '10.7.0.2', 'workstation', 'HQ');
    // 10.7.0.9 (the outlier) deliberately undeclared; 10.7.0.3 undeclared too
    const r = tenantPeers(db, 'acme');
    assert.equal(byKind(r.findings, 'peer-outlier').length, 0, 'group of 2 must not score');
    assert.equal(r.summary.groups, 0);
  });
});

test('low-conns host stays under the absolute floor even with huge ratio', () => {
  withTempDb((db) => {
    const week = eventsDataset(db, 'learn-week');
    const row = (ip: string, conns: number, bytes: number): void => {
      for (let i = 0; i < conns; i++) {
        insertEvent(db, week.id, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: ip, dst_ip: '10.7.0.200', dst_port: 443, bytes_sent: bytes, bytes_recv: bytes });
      }
    };
    row('10.7.2.1', 30, 100);
    row('10.7.2.2', 30, 100);
    row('10.7.2.3', 30, 100);
    row('10.7.2.9', 5, 10000); // 100x bpc but only 5 conns
    for (const [n, ip] of [['PC-21', '10.7.2.1'], ['PC-22', '10.7.2.2'], ['PC-23', '10.7.2.3'], ['PC-29', '10.7.2.9']] as const) {
      declareAsset(db, n, ip, 'workstation', 'HQ');
    }
    const r = tenantPeers(db, 'acme');
    assert.equal(byKind(r.findings, 'peer-outlier').length, 0, '5-conn host must stay under the floor');
  });
});

test('honest notes: no events, no learned state, no peer groups', () => {
  withTempDb((db) => {
    const empty = tenantPeers(db, 'acme');
    assert.match(empty.note ?? '', /no events datasets/);
    const week = eventsDataset(db, 'learn-week');
    insertEvent(db, week.id, { ts: Date.UTC(2026, 0, 12, 10), src_ip: '10.7.0.1', dst_ip: '10.7.0.9', dst_port: 443 });
    const r = tenantPeers(db, 'acme');
    assert.match(r.note ?? '', /no peer groups yet/);
    assert.match(r.note ?? '', /inventory-import/);
    assert.deepEqual(r.findings, []);
  });
});
