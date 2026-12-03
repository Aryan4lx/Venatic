import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { hostRoles, hostInventory } from '../netmap.js';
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

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'duration_ms' | 'bytes_sent' | 'bytes_recv' | 'rcode' | 'qtype' | 'dst_host', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, duration_ms, bytes_sent, bytes_recv, rcode, qtype, dst_host) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null,
    row.duration_ms ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null, row.rcode ?? null,
    row.qtype ?? null, row.dst_host ?? null,
  );
};

test('roles: service-port receiver is server, pure initiator is client, single-event host is unknown', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.6', dst_ip: '10.0.1.10', dst_port: 445, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.5', dst_ip: '10.0.2.9', dst_port: 60111, proto: 'tcp' });
    insertEvent(db, ds, { src_ip: '10.0.1.8', dst_ip: '10.0.1.5', dst_port: 49152, proto: 'tcp' }); // .5 seen once as dst, non-service
    const roles = hostRoles(db, ds);
    assert.equal(roles.get('10.0.1.10'), 'server'); // received :445 twice
    assert.equal(roles.get('10.0.1.5'), 'client'); // only initiates (its single dst sighting is non-service, but it has 4 events)
    assert.equal(roles.get('10.0.1.8'), 'unknown'); // 1 event
    assert.equal(roles.get('10.0.2.9'), 'unknown'); // 1 event
    assert.equal(roles.get('10.0.1.6'), 'unknown'); // 1 event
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
    assert.equal(s.role, 'server'); // received :5985
    assert.equal(s.peers, 2); // .10 and .7
    assert.equal(s.conns, 3);
    assert.equal(s.bytes, 340);
    assert.deepEqual(s.names, ['file01.corp.local']);
    assert.equal(s.firstSeenMs, 1000);
    assert.equal(s.lastSeenMs, 3000);
    const srv = inv[1];
    assert.equal(srv.role, 'server');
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
