import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { hostRoles, hostInventory, netEdges, zoneFlows } from '../netmap.js';
import { huntLateral } from '../hunts.js';
import { openDb, createDataset } from '../store.js';

function withTempDb(fn: (db: DatabaseSync, datasetId: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-netmap-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 't1', 'events1', 'events');
    fn(db, ds.id);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'duration_ms' | 'bytes_sent' | 'bytes_recv' | 'rcode' | 'qtype' | 'dst_host' | 'src_zone' | 'dst_zone', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, duration_ms, bytes_sent, bytes_recv, rcode, qtype, dst_host, src_zone, dst_zone) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null,
    row.duration_ms ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null, row.rcode ?? null,
    row.qtype ?? null, row.dst_host ?? null, row.src_zone ?? null, row.dst_zone ?? null,
  );
};

test('roles: service fan-in from 3 distinct peers is server, pure initiator client, single-event unknown', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.6', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.7', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.2.9', dst_port: 60111, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.8', dst_ip: '10.0.1.5', dst_port: 49152, proto: 'tcp' }); // .5 seen once as dst, non-service
    const roles = hostRoles(db, ds);
    assert.equal(roles.get('10.0.1.10'), 'server'); // :445 from 3 distinct peers
    assert.equal(roles.get('10.0.1.5'), 'client'); // 4 events, never receives a service port
    assert.equal(roles.get('10.0.1.8'), 'unknown'); // 1 event
    assert.equal(roles.get('10.0.2.9'), 'unknown'); // 1 event
    assert.equal(roles.get('10.0.1.6'), 'unknown'); // 1 event
    assert.equal(roles.get('10.0.1.7'), 'unknown'); // 1 event
  });
});

test('roles: service fan-in below 3 distinct peers stays client (a workstation hit by one spreading host is not a server)', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.6', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    assert.equal(hostRoles(db, ds).get('10.0.1.10'), 'client');
  });
});

test('roles: unknown wins even when the single event is a service-port hit', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.9.9', dst_port: 443, proto: 'tcp' });
    assert.equal(hostRoles(db, ds).get('10.0.9.9'), 'unknown');
  });
});

test('inventory aggregates peers, conns, bytes, names and first/last seen', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp', bytes_sent: 100, bytes_recv: 200 });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp', bytes_sent: 10, bytes_recv: 20, dst_host: 'file01.corp.local' });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.1.7', dst_ip: '10.0.1.5', dst_port: 5985, proto: 'tcp', bytes_sent: 5, bytes_recv: 5 });
    const inv = hostInventory(db, ds);
    assert.deepEqual(inv.map((r) => r.ip), ['10.0.1.5', '10.0.1.10', '10.0.1.7']); // bytes desc: 340, 330, 10
    const s = inv[0];
    assert.equal(s.role, 'client'); // receives :5985 from a single peer - fan-in below 3
    assert.equal(s.peers, 2); // .10 and .7
    assert.equal(s.conns, 3);
    assert.equal(s.bytes, 340);
    assert.deepEqual(s.names, ['file01.corp.local']);
    assert.equal(s.firstSeenMs, 1000);
    assert.equal(s.lastSeenMs, 3000);
    const srv = inv[1];
    assert.equal(srv.role, 'client'); // :445 from one client only
    assert.equal(srv.peers, 1);
    assert.equal(srv.bytes, 330);
    assert.equal(srv.firstSeenMs, 1000);
    assert.equal(srv.lastSeenMs, 2000);
    const lone = inv[2];
    assert.equal(lone.role, 'unknown');
    assert.deepEqual(lone.names, []);
  });
});

test('inventory of an empty dataset is an empty list', () => {
  withTempDb((db, ds) => {
    assert.deepEqual(hostInventory(db, ds), []);
    assert.equal(hostRoles(db, ds).size, 0);
  });
});

test('lateral: client->client :445 cross-subnet late edge scores 80, outranks a plain pair, server endpoints excluded', () => {
  withTempDb((db, ds) => {
    // a real server: :445 fan-in from 3 distinct peers - excluded from lateral
    insertEvent(db, ds, { ts: 0, src_ip: '10.0.1.1', dst_ip: '10.0.1.200', dst_port: 445, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.2', dst_ip: '10.0.1.200', dst_port: 445, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.3', dst_ip: '10.0.1.200', dst_port: 445, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
    // client A touches the server once (A keeps events, never receives)
    insertEvent(db, ds, { ts: 30000, src_ip: '10.0.1.50', dst_ip: '10.0.1.200', dst_port: 445, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    // the lateral edge: A -> B, cross-subnet, late in the window
    insertEvent(db, ds, { ts: 80000, src_ip: '10.0.1.50', dst_ip: '10.9.9.9', dst_port: 445, proto: 'tcp', bytes_sent: 50, bytes_recv: 50 });
    insertEvent(db, ds, { ts: 80500, src_ip: '10.0.1.50', dst_ip: '10.9.9.9', dst_port: 445, proto: 'tcp', bytes_sent: 50, bytes_recv: 50 });
    insertEvent(db, ds, { ts: 81000, src_ip: '10.0.1.50', dst_ip: '10.9.9.9', dst_port: 445, proto: 'tcp', bytes_sent: 50, bytes_recv: 50 });
    // plain peer traffic, same subnet, early window: base score only
    insertEvent(db, ds, { ts: 30000, src_ip: '10.0.1.50', dst_ip: '10.0.1.60', dst_port: 60222, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    insertEvent(db, ds, { ts: 31000, src_ip: '10.0.1.50', dst_ip: '10.0.1.60', dst_port: 60222, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    insertEvent(db, ds, { ts: 32000, src_ip: '10.0.1.50', dst_ip: '10.0.1.60', dst_port: 60222, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });

    const findings = huntLateral(db, ds);
    assert.equal(findings[0].src_ip, '10.0.1.50');
    assert.equal(findings[0].dst_ip, '10.9.9.9');
    assert.equal(findings[0].dst_port, 445);
    assert.equal(findings[0].conns, 3);
    assert.equal(findings[0].bytes, 300);
    assert.equal(findings[0].firstSeenMs, 80000);
    assert.equal(findings[0].crossSubnet, true);
    assert.equal(findings[0].score, 80); // 40 both-client + 15 lateral port + 15 cross-subnet + 10 late
    assert.equal(findings[1].dst_ip, '10.0.1.60');
    assert.equal(findings[1].score, 40);
    assert.equal(findings[1].crossSubnet, false);
    assert.ok(!findings.some((f) => f.src_ip === '10.0.1.200' || f.dst_ip === '10.0.1.200')); // server-side edges excluded
  });
});

test('lateral: IPv6 pair scores with crossSubnet false, no crash', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: 'fe80::1', dst_ip: 'fe80::2', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { ts: 2000, src_ip: 'fe80::1', dst_ip: 'fe80::2', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { ts: 3000, src_ip: 'fe80::1', dst_ip: 'fe80::2', dst_port: 445, proto: 'tcp' });
    const findings = huntLateral(db, ds);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].crossSubnet, false);
    assert.equal(findings[0].score, 55); // 40 both-client + 15 port, no subnet boost, min ts below the late quarter
  });
});

test('lateral: self-edges are excluded', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.5', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.5', dst_ip: '10.0.1.5', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.1.5', dst_ip: '10.0.1.5', dst_port: 445, proto: 'tcp' });
    assert.deepEqual(huntLateral(db, ds), []);
  });
});

test('lateral: minConns filters sparse pairs', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.2.7', dst_port: 3389, proto: 'tcp' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.5', dst_ip: '10.0.2.7', dst_port: 3389, proto: 'tcp' });
    assert.deepEqual(huntLateral(db, ds, { minConns: 3 }), []);
    const f = huntLateral(db, ds, { minConns: 2 });
    assert.equal(f.length, 1);
    assert.equal(f[0].dst_port, 3389);
  });
});

test('inventory: peers counts a bidirectional pair once and never the host itself', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.10', dst_ip: '10.0.1.5', dst_port: 12345, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.1.5', dst_ip: '10.0.1.5', dst_port: 80, proto: 'tcp', bytes_sent: 5, bytes_recv: 5 }); // self traffic
    const rows = hostInventory(db, ds);
    const byIp = new Map(rows.map((r) => [r.ip, r]));
    assert.equal(byIp.get('10.0.1.5')?.peers, 1);
    assert.equal(byIp.get('10.0.1.10')?.peers, 1);
  });
});

test('netEdges aggregates directed pairs: ports ascending distinct, bytes summed, window seen', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 443, proto: 'tcp', bytes_sent: 100, bytes_recv: 100 });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp', bytes_sent: 50, bytes_recv: 50 });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 443, proto: 'tcp', bytes_sent: 10, bytes_recv: 10 });
    const edges = netEdges(db, ds);
    assert.equal(edges.length, 1);
    assert.equal(edges[0].src_ip, '10.0.1.5');
    assert.equal(edges[0].dst_ip, '10.0.1.10');
    assert.deepEqual(edges[0].ports, [443, 445]);
    assert.equal(edges[0].conns, 3);
    assert.equal(edges[0].bytes, 320);
    assert.equal(edges[0].firstSeenMs, 1000);
    assert.equal(edges[0].lastSeenMs, 3000);
  });
});

test('netEdges excludes self-edges', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.5', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.5', dst_ip: '10.0.1.5', dst_port: 445, proto: 'tcp' });
    assert.deepEqual(netEdges(db, ds), []);
  });
});

test('netEdges cap is applied in SQL: limit 1 returns exactly the biggest edge', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 443, proto: 'tcp', bytes_sent: 500, bytes_recv: 0 });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.2.1', dst_ip: '10.0.2.2', dst_port: 80, proto: 'tcp', bytes_sent: 1000, bytes_recv: 0 });
    const edges = netEdges(db, ds, { limit: 1 });
    assert.equal(edges.length, 1);
    assert.equal(edges[0].src_ip, '10.0.2.1');
    assert.equal(edges[0].bytes, 1000);
  });
});

test('netEdges with all-null ts yields null timestamps', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    const edges = netEdges(db, ds);
    assert.equal(edges.length, 1);
    assert.equal(edges[0].firstSeenMs, null);
    assert.equal(edges[0].lastSeenMs, null);
  });
});

test('zoneFlows groups by zone pair, drops zone-less events, orders by bytes', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 443, proto: 'tcp', bytes_sent: 100, bytes_recv: 100, src_zone: 'LAN', dst_zone: 'WAN' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.1.6', dst_ip: '10.0.1.11', dst_port: 80, proto: 'tcp', bytes_sent: 100, bytes_recv: 100, src_zone: 'LAN', dst_zone: 'WAN' });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.1.5', dst_ip: '10.0.1.12', dst_port: 80, proto: 'tcp', bytes_sent: 10, bytes_recv: 10, src_zone: 'LAN', dst_zone: 'DMZ' });
    insertEvent(db, ds, { ts: 4000, src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp', bytes_sent: 5, bytes_recv: 5 }); // no zones
    const flows = zoneFlows(db, ds);
    assert.equal(flows.length, 2);
    assert.deepEqual(flows[0], { src_zone: 'LAN', dst_zone: 'WAN', flows: 2, conns: 2, bytes: 400 });
    assert.deepEqual(flows[1], { src_zone: 'LAN', dst_zone: 'DMZ', flows: 1, conns: 1, bytes: 20 });
  });
});
