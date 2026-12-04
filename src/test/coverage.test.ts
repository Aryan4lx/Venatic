import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ip2long, isPrivateV4, v4Prefix, tenantRanges } from '../ranges.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-cov-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'rcode' | 'qtype' | 'dst_host', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, rcode, qtype, dst_host) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null,
    row.rcode ?? null, row.qtype ?? null, row.dst_host ?? null,
  );
};

const eventsDataset = (db: DatabaseSync, label: string): number => createDataset(db, 'acme', label, 'events').id;

test('capability probes are scoped per dataset (dns rcode probe must not leak across datasets)', () => {
  withTempDb((db) => {
    const traffic = eventsDataset(db, 'traffic-only');
    insertEvent(db, traffic, { ts: 1000, src_ip: '10.20.1.5', dst_ip: '203.0.113.9', dst_port: 443 });
    const dns = eventsDataset(db, 'dns-only');
    insertEvent(db, dns, { ts: 1000, src_ip: '10.20.1.5', dst_ip: '10.20.1.53', qtype: 'A', rcode: 0 });
    const r = tenantRanges(db, 'acme');
    const byLabel = new Map(r.datasets.map((d) => [d.label, d.capabilities]));
    assert.deepEqual(byLabel.get('traffic-only'), ['traffic', 'egress']);
    assert.ok(byLabel.get('dns-only')?.includes('dns'));
  });
});

test('ip2long and v4Prefix math', () => {
  assert.equal(ip2long('10.0.0.5'), 167772165);
  assert.equal(ip2long('not-an-ip'), null);
  assert.equal(v4Prefix('10.1.2.3', 24), '10.1.2.0/24');
  assert.equal(v4Prefix('10.1.2.3', 16), '10.1.0.0/16');
  assert.equal(v4Prefix('fe80::1', 24), null);
});

test('isPrivateV4 covers RFC1918 boundaries only', () => {
  assert.equal(isPrivateV4('10.1.2.3'), true);
  assert.equal(isPrivateV4('172.16.0.9'), true);
  assert.equal(isPrivateV4('172.31.255.1'), true);
  assert.equal(isPrivateV4('192.168.1.1'), true);
  assert.equal(isPrivateV4('172.15.0.9'), false);
  assert.equal(isPrivateV4('172.32.1.1'), false);
  assert.equal(isPrivateV4('203.0.113.9'), false);
  assert.equal(isPrivateV4('fe80::1'), false);
});

test('matrix: /24 row aggregates hosts, conns, per-range capabilities and source datasets', () => {
  withTempDb((db) => {
    const a = eventsDataset(db, 'zeek-week');
    const b = eventsDataset(db, 'dns-week');
    for (let i = 0; i < 3; i++) insertEvent(db, a, { src_ip: '10.1.1.5', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
    insertEvent(db, a, { src_ip: '10.1.1.5', dst_ip: '10.1.1.9', dst_port: 445, proto: 'tcp' });
    insertEvent(db, b, { src_ip: '10.1.1.5', dst_ip: null, rcode: 0, qtype: 1, dst_host: 'portal.example.com' });

    const res = tenantRanges(db, 'acme');
    assert.equal(res.note, undefined);
    assert.deepEqual(res.capabilities.includes('traffic'), true);
    assert.deepEqual(res.capabilities.includes('dns'), true);
    assert.deepEqual(res.capabilities.includes('egress'), true);
    assert.deepEqual(res.capabilities.includes('http'), false);
    const row = res.matrix.find((r) => r.range === '10.1.1.0/24');
    assert.ok(row, 'matrix must contain 10.1.1.0/24');
    assert.equal(row.origin, 'auto24');
    assert.equal(row.hosts, 2); // 10.1.1.5 + 10.1.1.9
    assert.equal(row.conns, 6); // endpoint-touch sum: 5 rows touch .5 + 1 touches .9 (the .5->.9 row counts per endpoint)
    assert.deepEqual([...row.capabilities].sort(), ['dns', 'egress', 'traffic']);
    assert.deepEqual(row.datasets, ['zeek-week', 'dns-week']);
  });
});

test('matrix: /16 rollup at 8 subnets, no rollup below it', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    for (let i = 0; i < 8; i++) insertEvent(db, ds, { src_ip: `10.2.${i}.7`, dst_ip: '10.2.0.1', dst_port: 445, proto: 'tcp' });
    let res = tenantRanges(db, 'acme');
    assert.deepEqual(res.matrix.map((r) => [r.range, r.origin]), [['10.2.0.0/16', 'auto16']]);
    assert.equal(res.matrix[0].hosts, 9); // 8 srcs + the 10.2.0.1 gateway

    for (let i = 0; i < 7; i++) insertEvent(db, ds, { src_ip: `10.3.${i}.7`, dst_ip: '10.3.6.1', dst_port: 80, proto: 'tcp' });
    res = tenantRanges(db, 'acme');
    const rolled = res.matrix.filter((r) => r.range.startsWith('10.3.'));
    assert.equal(rolled.length, 7); // 7 /24s stay unrolled
    assert.ok(rolled.every((r) => r.origin === 'auto24'));
  });
});

test('dns-dark: traffic-visible range with zero dns capability anywhere scores 60', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'zeek-only');
    insertEvent(db, ds, { src_ip: '10.1.1.5', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.1.1.6', dst_ip: '10.1.1.9', dst_port: 445, proto: 'tcp' });
    const res = tenantRanges(db, 'acme');
    const f = res.findings.find((x) => x.kind === 'dns-dark' && x.range === '10.1.1.0/24');
    assert.ok(f, 'expected a dns-dark finding for 10.1.1.0/24');
    assert.equal(f.score, 60);
    assert.match(f.detail, /DNS/);
  });
});

test('narrow-coverage: range seen by exactly one capability while the tenant has two or more', () => {
  withTempDb((db) => {
    const t = eventsDataset(db, 'traffic');
    const d = eventsDataset(db, 'dns');
    insertEvent(db, t, { src_ip: '10.1.1.5', dst_ip: '203.0.113.9', dst_port: 443, proto: 'tcp' });
    insertEvent(db, d, { src_ip: '10.3.3.7', dst_ip: null, rcode: 0, qtype: 1, dst_host: 'hr.example.com' });
    const res = tenantRanges(db, 'acme');
    const narrow = res.findings.find((x) => x.kind === 'narrow-coverage' && x.range === '10.3.3.0/24');
    assert.ok(narrow, 'expected narrow-coverage for the dns-only range');
    assert.equal(narrow.score, 50);
    assert.match(narrow.detail, /traffic/);
    // the traffic-only range is dns-dark at the same time
    assert.ok(res.findings.some((x) => x.kind === 'dns-dark' && x.range === '10.1.1.0/24'));
  });
});

test('public-only tenant: honest note, empty matrix', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'ext');
    insertEvent(db, ds, { src_ip: '203.0.113.5', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp' });
    const res = tenantRanges(db, 'acme');
    assert.deepEqual(res.matrix, []);
    assert.match(res.note ?? '', /no internal IPv4/);
    assert.deepEqual(res.findings, []);
  });
});
