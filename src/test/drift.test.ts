import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tenantDrift } from '../drift.js';
import { tenantEpochs } from '../epochs.js';
import { runEnsemble } from '../ensemble.js';
import { openDb, createDataset, deleteDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync) => void | Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'th-drift-'));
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

// Normal week: 4 hosts, office hours 09-17 UTC, plain names.
function makeBaseline(db: DatabaseSync, label = 'base-week'): { id: number } {
  const ds = eventsDataset(db, label);
  const at = (h: number): number => Date.UTC(2026, 0, 5, h, 0, 0);
  for (let i = 1; i <= 4; i++) {
    insertEvent(db, ds.id, { ts: at(9 + i), src_ip: `10.7.0.${i}`, dst_ip: `10.7.0.9`, dst_port: 443, bytes_sent: 10, bytes_recv: 10 });
  }
  insertEvent(db, ds.id, { ts: at(12), src_ip: '10.7.0.1', dst_ip: '203.0.113.1', dst_port: 443, dst_host: 'Portal.Example.com', bytes_sent: 5, bytes_recv: 5 });
  // volume-gate fixture: host with 12 learned conns of tiny bytes (bytes/conn = 10)
  for (let i = 0; i < 12; i++) {
    insertEvent(db, ds.id, { ts: at(10 + (i % 7)), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, bytes_sent: 5, bytes_recv: 5 });
  }
  // fanout-gate fixture: host with 6 learned peers
  for (let p = 1; p <= 6; p++) {
    insertEvent(db, ds.id, { ts: at(11), src_ip: '10.7.0.6', dst_ip: `10.8.0.${p}`, dst_port: 80, bytes_sent: 5, bytes_recv: 5 });
  }
  return ds;
}

const byKind = (findings: { kind: string; subject: string; score: number; detail: string }[], kind: string) =>
  findings.filter((f) => f.kind === kind);

test('new-host/new-pair/new-name pinned with undeclared annotation', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.9.9.9', dst_ip: '203.0.113.9', dst_port: 443, dst_host: 'fresh.example.com' });
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 5, 0), src_ip: '10.7.0.1', dst_ip: '10.9.9.9', dst_port: 445 });
    const r = tenantDrift(db, 'acme');
    const host = byKind(r.findings, 'new-host');
    assert.equal(host.length, 1);
    assert.equal(host[0].subject, '10.9.9.9');
    assert.equal(host[0].score, 70);
    assert.match(host[0].detail, /not in declared inventory/);
    const pair = byKind(r.findings, 'new-pair');
    assert.ok(pair.some((f) => f.subject === '10.9.9.9|203.0.113.9' && f.score === 55));
    const name = byKind(r.findings, 'new-name');
    assert.equal(name.length, 1);
    assert.equal(name[0].subject, 'fresh.example.com');
    assert.equal(name[0].score, 45);
  });
});

test('external ip never becomes a subject; its pair still surfaces', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.7.0.2', dst_ip: '198.51.100.5', dst_port: 443 });
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 1, 0), src_ip: '10.7.0.2', dst_ip: '198.51.100.5', dst_port: 443 });
    const r = tenantDrift(db, 'acme');
    assert.ok(!r.findings.some((f) => f.subject === '198.51.100.5'), 'external host must not be a subject');
    assert.ok(byKind(r.findings, 'new-pair').some((f) => f.subject === '10.7.0.2|198.51.100.5'));
  });
});

test('volume-spike gated at 10 learned conns', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    for (let i = 0; i < 3; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, i, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, bytes_sent: 1000, bytes_recv: 1000 });
    }
    // learned conns = 3 < gate: never fires even with huge bytes
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.7.0.8', dst_ip: '10.7.0.9', dst_port: 80, bytes_sent: 50000, bytes_recv: 50000 });
    const r = tenantDrift(db, 'acme');
    const spikes = byKind(r.findings, 'volume-spike');
    assert.ok(spikes.some((f) => f.subject === '10.7.0.7' && f.score === 65));
    assert.ok(!spikes.some((f) => f.subject === '10.7.0.8'), '3-conn host must stay under the gate');
  });
});

test('volume-spike needs a minimum number of subject conns (reviewer M4)', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    // 10.7.0.7 learned bpc = 10; a SINGLE big conn would fire today - must stay quiet
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, bytes_sent: 5000, bytes_recv: 5000 });
    let r = tenantDrift(db, 'acme');
    assert.ok(!byKind(r.findings, 'volume-spike').some((f) => f.subject === '10.7.0.7'), 'single-conn host must not fire');
    // 3 conns of the same size: real behavior change, should fire
    const subject2 = eventsDataset(db, 'subject-week2');
    for (let i = 0; i < 3; i++) {
      insertEvent(db, subject2.id, { ts: Date.UTC(2026, 0, 12, 10, i, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, bytes_sent: 5000, bytes_recv: 5000 });
    }
    r = tenantDrift(db, 'acme');
    assert.ok(byKind(r.findings, 'volume-spike').some((f) => f.subject === '10.7.0.7'), '3-conn spike must fire');
  });
});

test('fanout-spike gated at 5 learned peers', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    const ts = Date.UTC(2026, 0, 12, 11, 0, 0);
    for (let p = 10; p <= 29; p++) {
      insertEvent(db, subject.id, { ts, src_ip: '10.7.0.6', dst_ip: `10.8.1.${p}`, dst_port: 80, bytes_sent: 5, bytes_recv: 5 });
    }
    // learned peers = 2 < gate: 7 subject peers would clear the 3x ratio but never fires
    for (let p = 30; p <= 36; p++) {
      insertEvent(db, subject.id, { ts, src_ip: '10.7.0.5', dst_ip: `10.8.1.${p}`, dst_port: 80, bytes_sent: 5, bytes_recv: 5 });
    }
    const r = tenantDrift(db, 'acme');
    const spikes = byKind(r.findings, 'fanout-spike');
    assert.ok(spikes.some((f) => f.subject === '10.7.0.6' && f.score === 65));
    assert.ok(!spikes.some((f) => f.subject === '10.7.0.5'), '2-peer host must stay under the gate');
  });
});

test('off-hours pinned', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 3, 0, 0), src_ip: '10.7.0.1', dst_ip: '10.7.0.9', dst_port: 443 });
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 3, 30, 0), src_ip: '10.7.0.2', dst_ip: '10.7.0.9', dst_port: 443 });
    const r = tenantDrift(db, 'acme');
    const off = byKind(r.findings, 'off-hours');
    assert.equal(off.length, 1);
    assert.equal(off[0].subject, '03:00 UTC');
    assert.equal(off[0].score, 60);
  });
});

test('declared context annotation', () => {
  withTempDb((db) => {
    makeBaseline(db);
    db.prepare(`INSERT INTO assets (tenant, kind, name, ip, role, site) VALUES ('acme', 'host', 'NEWBOX', '10.9.9.9', 'workstation', 'Branch')`).run();
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.9.9.9', dst_ip: '10.7.0.9', dst_port: 443 });
    const r = tenantDrift(db, 'acme');
    const host = byKind(r.findings, 'new-host').find((f) => f.subject === '10.9.9.9');
    assert.ok(host, 'new-host finding expected');
    assert.match(host.detail, /declared as NEWBOX \(workstation, Branch\)/);
  });
});

test('honest note when there is nothing learned yet', () => {
  withTempDb((db) => {
    const only = eventsDataset(db, 'lone-week');
    insertEvent(db, only.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.7.0.1', dst_ip: '10.7.0.9', dst_port: 443 });
    const r = tenantDrift(db, 'acme');
    assert.match(r.note ?? '', /no learned baseline yet/);
    assert.deepEqual(r.findings, []);
  });
});

test('sorted desc and newest dataset named as subject', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 3, 0, 0), src_ip: '10.9.9.9', dst_ip: '10.7.0.9', dst_port: 443 });
    const r = tenantDrift(db, 'acme');
    assert.equal(r.summary.subject, 'subject-week');
    const scores = r.findings.map((f) => f.score);
    for (let i = 1; i < scores.length; i++) assert.ok(scores[i - 1] >= scores[i], 'findings sorted desc');
    assert.ok(r.summary.hosts > 0 && r.summary.pairs > 0 && r.summary.names > 0);
    assert.deepEqual(r.summary.folded, ['base-week']);
  });
});

test('ensemble includes drift rows', async () => {
  await withTempDb(async (db) => {
    makeBaseline(db);
    // two prior weeks (one dataset each - epochs bucket a dataset by its max ts) so
    // host-gone (10.7.0.8 silent in base-week) and week-spike (W02 volume) both fire
    for (const label of ['old-w51', 'old-w52']) {
      const wk = eventsDataset(db, label);
      insertEvent(db, wk.id, { ts: label === 'old-w51' ? Date.UTC(2025, 11, 22, 10, 0, 0) : Date.UTC(2025, 11, 29, 10, 0, 0), src_ip: '10.7.0.8', dst_ip: '10.7.0.9', dst_port: 443 });
    }
    const subject = eventsDataset(db, 'subject-week');
    for (let i = 0; i < 100; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, i), src_ip: '10.9.9.9', dst_ip: '203.0.113.9', dst_port: 443 });
    }
    const { rows } = await runEnsemble(db, subject.id, join(tmpdir(), 'unused-model'), 'acme', 50);
    const driftRows = rows.filter((r) => r.hunt === 'drift');
    assert.ok(driftRows.some((r) => r.subject === '10.9.9.9' && r.score === 70), 'new-host drift row expected in ensemble');
    assert.ok(rows.some((r) => r.hunt === 'epochs' && r.detail.startsWith('week-spike:')), 'week-spike epoch row expected in ensemble');
    assert.ok(!rows.some((r) => r.hunt === 'peers'), 'no peers rows without declared inventory');
  });
});

test('drift findings are stable after an epochs run folded the subject (self-healing baseline)', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.9.9.9', dst_ip: '203.0.113.9', dst_port: 443 });
    const fresh = tenantDrift(db, 'acme');
    assert.ok(fresh.findings.some((f) => f.kind === 'new-host' && f.subject === '10.9.9.9'));
    tenantEpochs(db, 'acme'); // folds everything, including the drift subject
    const after = tenantDrift(db, 'acme');
    assert.deepEqual(after.findings, fresh.findings, 'epochs fold must not poison the drift baseline');
    assert.deepEqual(after.summary.folded, ['base-week']);
  });
});

test('repeat drift run returns the same findings (fold count 0 is not an empty baseline)', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.9.9.9', dst_ip: '203.0.113.9', dst_port: 443 });
    const first = tenantDrift(db, 'acme');
    const second = tenantDrift(db, 'acme');
    assert.equal(second.note, undefined, 'second run must not claim an empty baseline');
    assert.deepEqual(second.findings, first.findings);
    assert.equal(second.summary.subject, first.summary.subject);
    assert.equal(second.summary.hosts, first.summary.hosts);
    assert.equal(second.summary.pairs, first.summary.pairs);
    assert.equal(second.summary.names, first.summary.names);
  });
});

test('after a dataset delete the newest dataset stays the drift subject', () => {
  withTempDb((db) => {
    const w1 = makeBaseline(db, 'w1');
    makeBaseline(db, 'w2');
    const w3 = makeBaseline(db, 'w3');
    insertEvent(db, w3.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.9.9.9', dst_ip: '203.0.113.9', dst_port: 443 });
    deleteDataset(db, w1.id);
    const r = tenantDrift(db, 'acme');
    assert.equal(r.summary.subject, 'w3');
    assert.ok(byKind(r.findings, 'new-host').some((f) => f.subject === '10.9.9.9'), 'subject rows must not leak into the learned baseline');
  });
});

test('hour-spike compares same UTC hour against learned per-day rate', () => {
  withTempDb((db) => {
    const base = eventsDataset(db, 'base-five-days');
    for (let d = 0; d < 5; d++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5 + d, 10, 0, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, bytes_sent: 5, bytes_recv: 5 });
    }
    const subject = eventsDataset(db, 'subject-day');
    for (let i = 0; i < 6; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, i, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445, bytes_sent: 5, bytes_recv: 5 });
    }
    const r = tenantDrift(db, 'acme');
    const spikes = byKind(r.findings, 'hour-spike');
    assert.ok(spikes.some((f) => f.subject === '10.7.0.7' && f.score === 60 && /10:00 UTC/.test(f.detail)), JSON.stringify(spikes));
    const row = db.prepare(`SELECT stats FROM netbase WHERE tenant = 'acme' AND kind = 'host' AND key = '10.7.0.7'`).get() as { stats: string };
    assert.equal((JSON.parse(row.stats) as { days: string[] }).days.length, 5);
  });
});

test('hour-spike judges weekday and weekend activity against their own day-class baseline', () => {
  withTempDb((db) => {
    const base = eventsDataset(db, 'base-two-weeks');
    // 10 weekdays (2026-01-05..16) 20 conns at 09:00 UTC, 4 weekend days 20 conns at 14:00 UTC
    for (const ip of ['10.7.0.7', '10.7.0.8', '10.7.0.9']) {
      for (let d = 0; d < 10; d++) {
        for (let i = 0; i < 20; i++) insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5 + d, 9, i, 0), src_ip: ip, dst_ip: '10.7.0.5', dst_port: 443 });
      }
      for (const day of [10, 11, 17, 18]) {
        for (let i = 0; i < 20; i++) insertEvent(db, base.id, { ts: Date.UTC(2026, 0, day, 14, i, 0), src_ip: ip, dst_ip: '10.7.0.5', dst_port: 443 });
      }
    }
    const subject = eventsDataset(db, 'subject-week');
    // normal weekend volume: 20 conns at 14:00 on a Saturday matches the weekend rate (20/day)
    for (let i = 0; i < 20; i++) insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 24, 14, i, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.5', dst_port: 443 });
    // weekend spike: 80 conns vs learned weekend rate
    for (let i = 0; i < 80; i++) insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 25, 14, i % 60, i / 60 | 0), src_ip: '10.7.0.8', dst_ip: '10.7.0.5', dst_port: 443 });
    // weekday spike: 80 conns vs learned weekday rate
    for (let i = 0; i < 80; i++) insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 19, 9, i % 60, i / 60 | 0), src_ip: '10.7.0.9', dst_ip: '10.7.0.5', dst_port: 443 });
    const spikes = byKind(tenantDrift(db, 'acme').findings, 'hour-spike');
    assert.ok(!spikes.some((f) => f.subject === '10.7.0.7'), 'normal weekend volume must not fire against a diluted all-days baseline');
    assert.ok(spikes.some((f) => f.subject === '10.7.0.8' && /weekend/.test(f.detail)), JSON.stringify(spikes));
    assert.ok(spikes.some((f) => f.subject === '10.7.0.9' && /weekday/.test(f.detail)), JSON.stringify(spikes));
  });
});

test('hour-spike flags activity on a day class the host never showed', () => {
  withTempDb((db) => {
    const base = eventsDataset(db, 'base-weekdays');
    for (const ip of ['10.7.0.7', '10.7.0.8']) {
      for (let d = 0; d < 5; d++) {
        for (let i = 0; i < 10; i++) insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5 + d, 10, i, 0), src_ip: ip, dst_ip: '10.7.0.9', dst_port: 445 });
      }
    }
    const subject = eventsDataset(db, 'subject-saturday');
    for (let i = 0; i < 6; i++) insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 10, 10, i, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445 });
    for (let i = 0; i < 4; i++) insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 10, 10, i, 0), src_ip: '10.7.0.8', dst_ip: '10.7.0.9', dst_port: 445 });
    const spikes = byKind(tenantDrift(db, 'acme').findings, 'hour-spike');
    assert.ok(spikes.some((f) => f.subject === '10.7.0.7' && /never active on weekends/.test(f.detail)), JSON.stringify(spikes));
    assert.ok(!spikes.some((f) => f.subject === '10.7.0.8'), 'below the 5-conn floor must stay quiet');
  });
});

test('hour-spike falls back to the combined baseline for legacy learned rows', () => {
  withTempDb((db) => {
    const base = eventsDataset(db, 'base-legacy');
    for (let d = 0; d < 5; d++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5 + d, 10, 0, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445 });
    }
    const subject = eventsDataset(db, 'subject-legacy');
    for (let i = 0; i < 6; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, i, 0), src_ip: '10.7.0.7', dst_ip: '10.7.0.9', dst_port: 445 });
    }
    tenantDrift(db, 'acme'); // folds base-legacy, storing the day-class split
    const row = db.prepare(`SELECT stats FROM netbase WHERE tenant = 'acme' AND kind = 'host' AND key = '10.7.0.7'`).get() as { stats: string };
    const stats = JSON.parse(row.stats) as Record<string, unknown>;
    delete stats.weekdayHours;
    delete stats.weekendHours;
    db.prepare(`UPDATE netbase SET stats = ? WHERE tenant = 'acme' AND kind = 'host' AND key = '10.7.0.7'`).run(JSON.stringify(stats));
    const spikes = byKind(tenantDrift(db, 'acme').findings, 'hour-spike');
    assert.ok(spikes.some((f) => f.subject === '10.7.0.7' && f.score === 60), JSON.stringify(spikes));
  });
});

test('port-entropy flags port concentration and diversification against learned spread', () => {
  withTempDb((db) => {
    const base = eventsDataset(db, 'base-ports');
    // 10.0.0.21 learned on 4 ports evenly (2 bits); 10.0.0.22 learned on 2 ports (1 bit)
    for (let i = 0; i < 24; i++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5, 10, i, 0), src_ip: '10.0.0.21', dst_ip: '10.0.0.9', dst_port: [80, 443, 8080, 8443][i % 4] });
    }
    for (let i = 0; i < 24; i++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5, 10, i, 0), src_ip: '10.0.0.22', dst_ip: '10.0.0.9', dst_port: [80, 443][i % 2] });
    }
    const subject = eventsDataset(db, 'subject-ports');
    // concentration: 10 conns all on 443 (0 bits) -> delta 2 bits
    for (let i = 0; i < 10; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, i, 0), src_ip: '10.0.0.21', dst_ip: '10.0.0.9', dst_port: 443 });
    }
    // narrow learned spread (1 bit): drop to one port is under the 2-bit floor
    for (let i = 0; i < 10; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, i, 0), src_ip: '10.0.0.22', dst_ip: '10.0.0.9', dst_port: 443 });
    }
    // diversification: learned 4 ports, subject sweeps 12 ports on the same peer
    for (let i = 0; i < 16; i++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 11, i, 0), src_ip: '10.0.0.23', dst_ip: '10.0.0.9', dst_port: 4000 + i });
    }
    for (let i = 0; i < 24; i++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5, 10, i, 0), src_ip: '10.0.0.23', dst_ip: '10.0.0.9', dst_port: [80, 443, 8080, 8443][i % 4] });
    }
    const r = tenantDrift(db, 'acme');
    const f = byKind(r.findings, 'port-entropy');
    assert.ok(f.some((x) => x.subject === '10.0.0.21' && x.score === 50 && /concentrated/.test(x.detail)), JSON.stringify(f));
    assert.ok(f.some((x) => x.subject === '10.0.0.23' && /diversified/.test(x.detail)), JSON.stringify(f));
    assert.ok(!f.some((x) => x.subject === '10.0.0.22'), 'narrow learned spread must stay under the entropy floor');
  });
});

test('new-pair-burst flags a host contacting many never-seen peers vs its learned rate', () => {
  withTempDb((db) => {
    const base = eventsDataset(db, 'base-burst');
    // 10.0.0.31: 4 learned external pairs over 5 days (0.8/day)
    for (let d = 0; d < 4; d++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5 + d, 10, 0, 0), src_ip: '10.0.0.31', dst_ip: `203.0.113.${10 + d}`, dst_port: 443 });
    }
    // 10.0.0.32: 30 learned pairs in a single day (30/day) - 6 new pairs must not fire
    for (let i = 0; i < 30; i++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5, 10, i, 0), src_ip: '10.0.0.32', dst_ip: `203.0.113.${100 + i}`, dst_port: 443 });
    }
    // 10.0.0.33: same 0.8/day rate, used for the below-floor case
    for (let d = 0; d < 4; d++) {
      insertEvent(db, base.id, { ts: Date.UTC(2026, 0, 5 + d, 10, 0, 0), src_ip: '10.0.0.33', dst_ip: `203.0.113.${40 + d}`, dst_port: 443 });
    }
    const subject = eventsDataset(db, 'subject-burst');
    for (let p = 0; p < 8; p++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, p, 0), src_ip: '10.0.0.31', dst_ip: `198.51.100.${p + 1}`, dst_port: 443 });
    }
    // 2 new pairs: below the 5-pair floor
    for (let p = 0; p < 2; p++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, p, 0), src_ip: '10.0.0.33', dst_ip: `198.51.100.${20 + p}`, dst_port: 443 });
    }
    for (let p = 0; p < 6; p++) {
      insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, p, 0), src_ip: '10.0.0.32', dst_ip: `198.51.100.${40 + p}`, dst_port: 443 });
    }
    const r = tenantDrift(db, 'acme');
    const f = byKind(r.findings, 'new-pair-burst');
    assert.ok(f.some((x) => x.subject === '10.0.0.31' && x.score === 60 && /8 new peers/.test(x.detail)), JSON.stringify(f));
    assert.ok(!f.some((x) => x.subject === '10.0.0.32'), 'high learned rate must not fire');
  });
});

test('self-pair (src == dst) never becomes a permanent new-pair', () => {
  withTempDb((db) => {
    makeBaseline(db);
    const subject = eventsDataset(db, 'subject-week');
    insertEvent(db, subject.id, { ts: Date.UTC(2026, 0, 12, 10, 0, 0), src_ip: '10.7.0.1', dst_ip: '10.7.0.1', dst_port: 443 });
    const r = tenantDrift(db, 'acme');
    assert.ok(!byKind(r.findings, 'new-pair').some((f) => f.subject === '10.7.0.1|10.7.0.1'), 'self-pair must not be flagged');
  });
});
