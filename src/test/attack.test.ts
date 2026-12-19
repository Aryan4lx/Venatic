import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { attackCoverage, attackCoverageDrift, TECHNIQUES } from '../attack.js';

function withTempDb(fn: (db: DatabaseSync, dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-attack-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    fn(db, dir);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<{ ts: number; src_ip: string; dst_ip: string; dst_port: number; proto: string; dst_host: string; uri: string; status: number }>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, dst_host, uri, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId, row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null,
    row.proto ?? null, row.dst_host ?? null, row.uri ?? null, row.status ?? null,
  );
};

test('attack coverage map matches the hunt catalog with no drift', () => {
  assert.deepEqual(attackCoverageDrift(), []);
  assert.equal(new Set(TECHNIQUES.map((x) => x.id)).size, TECHNIQUES.length, 'technique ids are unique');
});

test('attack coverage: network-only dataset covers network techniques and marks missing-log techniques blind', () => {
  withTempDb((db, dir) => {
    const ds = createDataset(db, 'acme', 'flows', 'events');
    insertEvent(db, ds.id, { ts: Date.UTC(2026, 9, 31, 10, 0, 0), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp' });
    insertEvent(db, ds.id, { ts: Date.UTC(2026, 9, 31, 10, 1, 0), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp' });

    const r = attackCoverage(db, join(dir, 'unused-model'), 'acme');
    assert.equal(r.dataset?.label, 'flows');
    const sources = new Map(r.sources.map((s) => [s.id, s]));
    assert.equal(sources.get('network-events')?.available, true);
    assert.equal(sources.get('http-events')?.available, false);
    assert.equal(sources.get('dns-events')?.available, false);
    assert.equal(sources.get('host-telemetry')?.available, false);
    assert.match(sources.get('host-telemetry')?.detail ?? '', /not ingested/);

    const tech = new Map(r.techniques.map((x) => [x.id, x]));
    const scanning = tech.get('T1046');
    assert.equal(scanning?.status, 'covered');
    assert.equal(scanning?.basis, 'evidence', 'scan is direct evidence, not inference');
    const c2 = tech.get('T1071');
    assert.equal(c2?.status, 'covered');
    assert.equal(c2?.basis, 'mixed', 'beaconing/fft-beacons are inference, long-conns is direct evidence');
    assert.equal(c2?.hunts.find((h) => h.id === 'long-conns')?.basis, 'evidence');
    assert.equal(c2?.hunts.find((h) => h.id === 'beaconing')?.basis, 'inference');

    const web = tech.get('T1071.001');
    assert.equal(web?.status, 'blind');
    assert.deepEqual(web?.missingSources, ['http-events']);
    const host = tech.get('T1059');
    assert.equal(host?.status, 'blind');
    assert.deepEqual(host?.missingSources, ['host-telemetry']);

    const dos = tech.get('T1498');
    assert.equal(dos?.status, 'untested', 'network logs exist but no detector is mapped');
    assert.equal(dos?.basis, null);
    assert.match(dos?.reason ?? '', /no detector mapped/);

    assert.equal(r.summary.total, r.techniques.length);
    assert.equal(r.summary.covered + r.summary.blind + r.summary.untested, r.summary.total);
    assert.ok(r.supportingHunts.some((h) => h.id === 'coverage'));
    assert.equal(r.techniques.some((x) => x.hunts.some((h) => h.id === 'coverage')), false, 'visibility hunts are not counted as technique coverage');
  });
});

test('attack coverage: http and dns events unlock web, auth and DNS techniques', () => {
  withTempDb((db, dir) => {
    const ds = createDataset(db, 'acme', 'full', 'events');
    insertEvent(db, ds.id, { ts: Date.UTC(2026, 9, 31, 10, 0, 0), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', dst_host: 'evil.example', uri: '/login', status: 401 });
    insertEvent(db, ds.id, { ts: Date.UTC(2026, 9, 31, 10, 1, 0), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', dst_host: 'evil.example', uri: '/login', status: 401 });

    const r = attackCoverage(db, join(dir, 'unused-model'), 'acme', { dataset: 'full' });
    const sources = new Map(r.sources.map((s) => [s.id, s]));
    assert.equal(sources.get('http-events')?.available, true);
    assert.equal(sources.get('dns-events')?.available, true);
    const tech = new Map(r.techniques.map((x) => [x.id, x]));
    assert.equal(tech.get('T1110')?.status, 'covered');
    assert.equal(tech.get('T1110')?.basis, 'evidence');
    assert.equal(tech.get('T1071.004')?.status, 'covered');
    assert.equal(tech.get('T1071.004')?.basis, 'inference');
    assert.equal(tech.get('T1568.002')?.status, 'covered');
  });
});

test('attack coverage: dataset scope and empty tenant stay honest', () => {
  withTempDb((db, dir) => {
    const httpDs = createDataset(db, 'acme', 'web-only', 'events');
    insertEvent(db, httpDs.id, { ts: Date.UTC(2026, 9, 31, 10, 0, 0), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', uri: '/login', status: 401 });
    const flowDs = createDataset(db, 'acme', 'flows-only', 'events');
    insertEvent(db, flowDs.id, { ts: Date.UTC(2026, 9, 31, 10, 0, 0), src_ip: '10.0.0.5', dst_ip: '203.0.113.66', proto: 'tcp' });

    const webReport = attackCoverage(db, join(dir, 'unused-model'), 'acme', { dataset: 'web-only' });
    assert.equal(webReport.techniques.find((x) => x.id === 'T1110')?.status, 'covered');
    const flowReport = attackCoverage(db, join(dir, 'unused-model'), 'acme', { dataset: 'flows-only' });
    assert.equal(flowReport.techniques.find((x) => x.id === 'T1110')?.status, 'blind', 'other dataset http rows do not leak in');
    assert.throws(() => attackCoverage(db, join(dir, 'unused-model'), 'acme', { dataset: 'ghost' }), /no dataset 'ghost'/);
    assert.throws(() => attackCoverage(db, join(dir, 'unused-model'), '  '), /tenant is required/);

    const empty = attackCoverage(db, join(dir, 'unused-model'), 'nobody');
    assert.equal(empty.dataset, null);
    assert.ok(empty.sources.every((s) => s.available === false));
    assert.equal(empty.techniques.some((x) => x.status === 'covered'), false);
    assert.ok(empty.supportingHunts.every((h) => h.ready === false));
  });
});
