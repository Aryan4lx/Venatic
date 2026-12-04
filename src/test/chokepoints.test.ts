import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tenantChokepoints } from '../chokepoints.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-chk-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'rcode' | 'qtype' | 'dst_host', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, src_ip, dst_ip, dst_port, proto, rcode, qtype, dst_host) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(datasetId, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? 'tcp', row.rcode ?? null, row.qtype ?? null, row.dst_host ?? null);
};

const eventsDataset = (db: DatabaseSync, label: string): number => createDataset(db, 'acme', label, 'events').id;

// inbound from `clients` distinct workstations to the hop on proxy port 3128
const proxyClients = (db: DatabaseSync, ds: number, hop: string, clients: number): void => {
  for (let i = 1; i <= clients; i++) insertEvent(db, ds, { src_ip: `10.1.1.${i}`, dst_ip: hop, dst_port: 3128 });
};
// hop fetching `n` distinct external targets
const hopFetches = (db: DatabaseSync, ds: number, hop: string, n: number, port = 443): void => {
  for (let i = 1; i <= n; i++) insertEvent(db, ds, { src_ip: hop, dst_ip: `203.0.113.${i}`, dst_port: port });
};

test('proxy hop: reused inferProxies gate (3+ clients on proxy ports, 8+ external web targets)', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    proxyClients(db, ds, '10.1.0.1', 3);
    hopFetches(db, ds, '10.1.0.1', 8);
    const res = tenantChokepoints(db, 'acme');
    const hop = res.hops.find((h) => h.ip === '10.1.0.1');
    assert.ok(hop, 'expected 10.1.0.1 to be detected as a hop');
    assert.equal(hop.kind, 'proxy');
    assert.equal(hop.clients, 3);
    assert.equal(hop.extTargets, 8);
  });
});

test('nat hop: 5+ internal srcs any ports and the hop fans out to 8+ external ips on 3+ ports', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    for (let i = 1; i <= 5; i++) insertEvent(db, ds, { src_ip: `10.4.1.${i}`, dst_ip: '10.4.0.9', dst_port: [22, 445, 80, 123, 21][i - 1] });
    for (let i = 1; i <= 8; i++) insertEvent(db, ds, { src_ip: '10.4.0.9', dst_ip: `198.51.100.${i}`, dst_port: [443, 993, 587][i % 3] });
    const res = tenantChokepoints(db, 'acme');
    const hop = res.hops.find((h) => h.ip === '10.4.0.9');
    assert.ok(hop, 'expected 10.4.0.9 as NAT hop');
    assert.equal(hop.kind, 'nat');
    assert.equal(hop.clients, 5);
    assert.equal(hop.extTargets, 8);
  });
});

test('resolver-shaped hop (80%+ external conns on :53) is excluded and reported as resolverHops', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    for (let i = 1; i <= 6; i++) insertEvent(db, ds, { src_ip: `10.5.1.${i}`, dst_ip: '10.5.0.53', dst_port: 53, proto: 'udp' });
    for (let i = 1; i <= 9; i++) insertEvent(db, ds, { src_ip: '10.5.0.53', dst_ip: `198.51.100.${i}`, dst_port: 53, proto: 'udp' }); // 9 of 11 ext conns on :53
    insertEvent(db, ds, { src_ip: '10.5.0.53', dst_ip: '203.0.113.200', dst_port: 443 });
    insertEvent(db, ds, { src_ip: '10.5.0.53', dst_ip: '203.0.113.201', dst_port: 995 });
    const res = tenantChokepoints(db, 'acme');
    assert.equal(res.hops.length, 0);
    assert.deepEqual(res.resolverHops, ['10.5.0.53']);
  });
});

test('range funnel: 70%+ of external-reaching hosts mediated by the SAME single hop scores 70', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    proxyClients(db, ds, '10.1.0.1', 3); // .1 .2 .3 are the proxy users AND the mediated hosts
    hopFetches(db, ds, '10.1.0.1', 8);
    insertEvent(db, ds, { src_ip: '10.1.1.8', dst_ip: '203.0.113.9', dst_port: 443 }); // direct host
    const res = tenantChokepoints(db, 'acme');
    const f = res.findings.find((x) => x.kind === 'range-funnel' && x.range === '10.1.1.0/24');
    assert.ok(f, 'expected range-funnel finding');
    assert.equal(f.score, 70);
    assert.match(f.detail, /10\.1\.0\.1/);
    assert.match(f.detail, /visibility depends/);
    const row = res.ranges.find((r) => r.range === '10.1.1.0/24');
    assert.ok(row);
    assert.equal(row.funnelHop, '10.1.0.1');
    assert.ok(Math.abs(row.funnelRatio - 0.75) < 0.001);
    assert.equal(row.extHosts, 4);
    assert.equal(row.direct, 1);
    assert.equal(row.viaHop, 3);
  });
});

test('no funnel below 70%: 2 of 4 hosts via hop produces no finding', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    proxyClients(db, ds, '10.1.0.1', 3);
    hopFetches(db, ds, '10.1.0.1', 8);
    insertEvent(db, ds, { src_ip: '10.1.1.7', dst_ip: '203.0.113.10', dst_port: 443 }); // direct
    insertEvent(db, ds, { src_ip: '10.1.1.8', dst_ip: '203.0.113.11', dst_port: 443 }); // direct
    const res = tenantChokepoints(db, 'acme');
    assert.equal(res.findings.filter((f) => f.kind === 'range-funnel').length, 0);
    const row = res.ranges.find((r) => r.range === '10.1.1.0/24');
    assert.ok(row);
    assert.equal(row.funnelHop, null);
    assert.equal(row.extHosts, 5); // .1 .2 .3 via hop + .7 .8 direct
    assert.equal(row.direct, 2);
    assert.equal(row.viaHop, 3); // ratio 3/5 = 0.6, below the 0.7 gate
  });
});

test('bypasser: direct-egress host inside a funnel range scores 75', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    proxyClients(db, ds, '10.1.0.1', 3);
    hopFetches(db, ds, '10.1.0.1', 8);
    insertEvent(db, ds, { src_ip: '10.1.1.8', dst_ip: '203.0.113.9', dst_port: 443 }); // direct
    insertEvent(db, ds, { src_ip: '10.1.1.8', dst_ip: '10.1.0.1', dst_port: 3128 }); // also uses the hop
    const res = tenantChokepoints(db, 'acme');
    const b = res.findings.find((x) => x.kind === 'bypasser');
    assert.ok(b, 'expected bypasser finding');
    assert.equal(b.score, 75);
    assert.match(b.detail, /10\.1\.1\.8/);
  });
});

test('proxy and nat gates on the same ip dedupe to one hop with kind proxy', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    for (let i = 1; i <= 5; i++) insertEvent(db, ds, { src_ip: `10.6.1.${i}`, dst_ip: '10.6.0.1', dst_port: 8080 }); // 5 srcs, proxy + nat fan-in
    hopFetches(db, ds, '10.6.0.1', 8, 443); // 8 ext web ips -> proxy gate
    insertEvent(db, ds, { src_ip: '10.6.0.1', dst_ip: '198.51.100.50', dst_port: 993 }); // 3rd ext port
    insertEvent(db, ds, { src_ip: '10.6.0.1', dst_ip: '198.51.100.51', dst_port: 587 });
    const res = tenantChokepoints(db, 'acme');
    const entries = res.hops.filter((h) => h.ip === '10.6.0.1');
    assert.equal(entries.length, 1);
    assert.equal(entries[0].kind, 'proxy');
  });
});

test('dark hop: hop invisible to DNS query data scores 65; a DNS-visible hop does not', () => {
  withTempDb((db) => {
    const ds = eventsDataset(db, 'w1');
    const dd = eventsDataset(db, 'dns');
    proxyClients(db, ds, '10.1.0.1', 3);
    hopFetches(db, ds, '10.1.0.1', 8);
    proxyClients(db, ds, '10.1.0.2', 3);
    hopFetches(db, ds, '10.1.0.2', 8);
    insertEvent(db, dd, { src_ip: '10.1.0.2', rcode: 0, qtype: 1, dst_host: 'portal.example.com' }); // second hop resolves names
    const res = tenantChokepoints(db, 'acme');
    const dark = res.findings.find((x) => x.kind === 'dark-hop' && (x as { ip?: string }).ip === '10.1.0.1');
    assert.ok(dark, 'expected dark-hop for 10.1.0.1');
    assert.equal(dark.score, 65);
    assert.equal(res.findings.some((x) => x.kind === 'dark-hop' && (x as { ip?: string }).ip === '10.1.0.2'), false);
  });
});
