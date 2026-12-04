import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { isInternalIp, tenantProfile } from '../profile.js';

function withTwoDatasets(fn: (db: DatabaseSync, historyId: number, windowId: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-profile-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const history = createDataset(db, 't1', 'week1', 'events');
    const window = createDataset(db, 't1', 'week2', 'events');
    fn(db, history.id, window.id);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<Record<'ts' | 'src_ip' | 'dst_ip' | 'dst_port' | 'proto' | 'bytes_sent' | 'bytes_recv', number | string | null>>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, bytes_sent, bytes_recv) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(datasetId, row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null);
};

test('isInternalIp: RFC1918 and loopback internal, public/IPv6/garbage external', () => {
  assert.equal(isInternalIp('10.1.2.3'), true);
  assert.equal(isInternalIp('172.16.0.1'), true);
  assert.equal(isInternalIp('172.31.255.9'), true);
  assert.equal(isInternalIp('192.168.4.4'), true);
  assert.equal(isInternalIp('127.0.0.1'), true);
  assert.equal(isInternalIp('172.32.0.1'), false); // just outside RFC1918
  assert.equal(isInternalIp('203.0.113.9'), false);
  assert.equal(isInternalIp('fe80::1'), false);
  assert.equal(isInternalIp('not-an-ip'), false);
  assert.equal(isInternalIp(null), false);
});

test('tenantProfile: aggregates across all events datasets of the tenant', () => {
  withTwoDatasets((db, historyId, windowId) => {
    // history: .5 -> file server + one external; .6 -> file server over ssh
    insertEvent(db, historyId, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445, bytes_sent: 100, bytes_recv: 200 });
    insertEvent(db, historyId, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.9', dst_port: 443, bytes_sent: 10, bytes_recv: 50 });
    insertEvent(db, historyId, { ts: 1500, src_ip: '10.0.0.6', dst_ip: '10.0.0.2', dst_port: 22 });
    // window: .5 keeps the file server, adds a brand-new external peer
    insertEvent(db, windowId, { ts: 3000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445, bytes_sent: 20, bytes_recv: 30 });
    insertEvent(db, windowId, { ts: 4000, src_ip: '10.0.0.5', dst_ip: '198.51.100.7', dst_port: 8443, bytes_sent: 5, bytes_recv: 5 });

    const all = tenantProfile(db, 't1');
    const p5 = all.get('10.0.0.5');
    assert.ok(p5);
    assert.equal(p5.peers, 3);
    assert.deepEqual([...p5.peerIps].sort(), ['10.0.0.2', '198.51.100.7', '203.0.113.9']);
    assert.deepEqual([...p5.ports].sort((a, b) => a - b), [443, 445, 8443]);
    assert.equal(p5.extPeerCount, 2);
    assert.equal(p5.conns, 4);
    assert.equal(p5.bytes, 420);
    assert.equal(p5.firstSeenMs, 1000);
    assert.equal(p5.lastSeenMs, 4000);
    assert.equal(p5.datasetsSeen, 2);

    // file server learns inbound service stats from both datasets...
    const p2 = all.get('10.0.0.2');
    assert.ok(p2);
    assert.equal(p2.inboundServiceConns, 3);
    assert.equal(p2.inboundServicePeers, 2);
    assert.equal(p2.datasetsSeen, 2);
    // ...and its stamps/traffic come from being a DST too (reviewer P1/P2: dst-only hosts)
    assert.equal(p2.conns, 3);
    assert.equal(p2.bytes, 350);
    assert.equal(p2.firstSeenMs, 1000);
    assert.equal(p2.lastSeenMs, 3000);
  });
});

test('tenantProfile: excludeDatasetId removes the window so history is learnable', () => {
  withTwoDatasets((db, historyId, windowId) => {
    insertEvent(db, historyId, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, windowId, { ts: 3000, src_ip: '10.0.0.5', dst_ip: '198.51.100.7', dst_port: 8443 });

    const history = tenantProfile(db, 't1', windowId);
    assert.equal(history.size, 2); // .5 (src) and .2 (received :445 in history)
    const p5 = history.get('10.0.0.5');
    assert.ok(p5);
    assert.deepEqual([...p5.peerIps], ['10.0.0.2']);
    assert.equal(p5.ports.has(8443), false);
    assert.equal(p5.datasetsSeen, 1);
  });
});

test('tenantProfile: other tenants and non-events datasets are ignored', () => {
  withTwoDatasets((db, historyId) => {
    const other = createDataset(db, 'other', 'week1', 'events').id;
    const dns = createDataset(db, 't1', 'baseline', 'dns').id;
    insertEvent(db, historyId, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    insertEvent(db, other, { ts: 1000, src_ip: '10.9.9.9', dst_ip: '10.9.9.1', dst_port: 80 });
    insertEvent(db, dns, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 53 });
    const profile = tenantProfile(db, 't1');
    assert.equal(profile.size, 2); // .5 and .2 only
    assert.equal(profile.has('10.9.9.9'), false);
  });
});

test('tenantProfile: empty tenant -> empty map; null timestamps -> null stamps', () => {
  withTwoDatasets((db) => {
    assert.equal(tenantProfile(db, 'ghost').size, 0);
    insertEvent(db, createDataset(db, 't1', 'week3', 'events').id, { src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    const p = tenantProfile(db, 't1').get('10.0.0.5');
    assert.ok(p);
    assert.equal(p.firstSeenMs, null);
    assert.equal(p.lastSeenMs, null);
  });
});
