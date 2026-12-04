import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { huntPolicy } from '../policy.js';

function withTwoDatasets(fn: (db: DatabaseSync, historyId: number, windowId: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-policy-'));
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

const kinds = (db: DatabaseSync, tenant: string, ds: number) => huntPolicy(db, tenant, ds);
const find = (fs: ReturnType<typeof kinds>, kind: string, src: string, dst?: string) =>
  fs.filter((f) => f.kind === kind && f.src_ip === src && (dst === undefined || f.dst_ip === dst));

test('client-as-server: client receiving service-port fan-in from 2 peers flagged, server-role host not', () => {
  withTwoDatasets((db, _h, w) => {
    insertEvent(db, w, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 445 });
    insertEvent(db, w, { ts: 1100, src_ip: '10.0.0.6', dst_ip: '10.0.0.9', dst_port: 445 });
    insertEvent(db, w, { ts: 1200, src_ip: '10.0.0.5', dst_ip: '10.0.0.10', dst_port: 445 });
    insertEvent(db, w, { ts: 1300, src_ip: '10.0.0.6', dst_ip: '10.0.0.10', dst_port: 445 });
    insertEvent(db, w, { ts: 1400, src_ip: '10.0.0.7', dst_ip: '10.0.0.10', dst_port: 445 });
    const fs = kinds(db, 't1', w);
    const cas = find(fs, 'client-as-server', '10.0.0.9');
    assert.equal(cas.length, 1);
    assert.equal(cas[0].score, 60);
    assert.equal(cas[0].conns, 2);
    assert.equal(find(fs, 'client-as-server', '10.0.0.10').length, 0); // 3 peers = server role
  });
});

test('proxy-bypass: client with proxy history going direct to ext flagged, stranger hosts not', () => {
  withTwoDatasets((db, h, w) => {
    // three internal clients use 10.0.0.8:3128 as proxy; P reaches 8 external targets on 443
    for (const c of ['10.0.0.5', '10.0.0.6', '10.0.0.7']) insertEvent(db, h, { ts: 1000, src_ip: c, dst_ip: '10.0.0.8', dst_port: 3128 });
    for (let i = 1; i <= 8; i++) insertEvent(db, h, { ts: 2000, src_ip: '10.0.0.8', dst_ip: `203.0.113.${i}`, dst_port: 443 });
    // window: .5 goes direct to a target the proxy already reaches (100) and a brand-new one (70)
    insertEvent(db, w, { ts: 3000, src_ip: '10.0.0.5', dst_ip: '203.0.113.3', dst_port: 443 });
    insertEvent(db, w, { ts: 3100, src_ip: '10.0.0.5', dst_ip: '203.0.113.200', dst_port: 443 });
    // .9 never used the proxy - direct outbound is not a bypass for it
    insertEvent(db, w, { ts: 3200, src_ip: '10.0.0.9', dst_ip: '198.51.100.5', dst_port: 443 });

    const fs = kinds(db, 't1', w);
    const known = find(fs, 'proxy-bypass', '10.0.0.5', '203.0.113.3');
    assert.equal(known.length, 1);
    assert.equal(known[0].score, 100); // same target the proxy already reaches
    const fresh = find(fs, 'proxy-bypass', '10.0.0.5', '203.0.113.200');
    assert.equal(fresh.length, 1);
    assert.equal(fresh[0].score, 70); // direct target not seen via proxy
    assert.equal(find(fs, 'proxy-bypass', '10.0.0.9').length, 0);
    assert.equal(find(fs, 'proxy-bypass', '10.0.0.8').length, 0); // the proxy itself is never flagged
  });
});

test('first-contact: established host reaching a never-seen peer flagged, brand-new host not', () => {
  withTwoDatasets((db, h, w) => {
    // .5 is established: 5 distinct history peers
    insertEvent(db, h, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 });
    for (let i = 11; i <= 14; i++) insertEvent(db, h, { ts: 1000, src_ip: '10.0.0.5', dst_ip: `10.0.0.${i}`, dst_port: 80 });
    insertEvent(db, w, { ts: 3000, src_ip: '10.0.0.5', dst_ip: '198.51.100.7', dst_port: 8443 }); // external + new port -> 70
    insertEvent(db, w, { ts: 3100, src_ip: '10.0.0.5', dst_ip: '10.0.0.99', dst_port: 445 }); // internal, known port -> 45
    insertEvent(db, w, { ts: 3200, src_ip: '10.0.0.77', dst_ip: '198.51.100.9', dst_port: 80 }); // no history -> skip

    const fs = kinds(db, 't1', w);
    const ext = find(fs, 'first-contact', '10.0.0.5', '198.51.100.7');
    assert.equal(ext.length, 1);
    assert.equal(ext[0].score, 70);
    const int = find(fs, 'first-contact', '10.0.0.5', '10.0.0.99');
    assert.equal(int.length, 1);
    assert.equal(int[0].score, 45);
    assert.equal(find(fs, 'first-contact', '10.0.0.77').length, 0);
  });
});

test('silent-host: active across minutes in first half then gone in final quarter flagged, bursts and steady hosts not', () => {
  withTwoDatasets((db, _h, w) => {
    // window 1000..301000: mid 151000, q3 226000
    const minute = 60000;
    for (let k = 0; k < 6; k++) insertEvent(db, w, { ts: 1000 + k * minute, src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 }); // 6 early events across 6 distinct minutes
    for (let k = 0; k < 6; k++) insertEvent(db, w, { ts: 2000 + k * 10, src_ip: '10.0.0.8', dst_ip: '10.0.0.2', dst_port: 445 }); // 6-event burst inside ONE minute = not "went dark"
    for (let t = 1000; t <= 8000; t += 1000) insertEvent(db, w, { ts: t, src_ip: '10.0.0.6', dst_ip: '10.0.0.2', dst_port: 22 }); // minute-poor: also not flagged
    for (const t of [601000, 601500, 602000]) insertEvent(db, w, { ts: t, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 80 }); // late anchor pins the window so .5 stays "first half"
    const fs = kinds(db, 't1', w);
    const silent = find(fs, 'silent-host', '10.0.0.5');
    assert.equal(silent.length, 1);
    assert.equal(silent[0].score, 55);
    assert.equal(find(fs, 'silent-host', '10.0.0.8').length, 0);
    assert.equal(find(fs, 'silent-host', '10.0.0.6').length, 0);
  });
});

test('single-dataset tenant: window-only rules still fire, history rules stay quiet', () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-policy-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 'solo', 'only', 'events').id;
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 445 });
    insertEvent(db, ds, { ts: 1100, src_ip: '10.0.0.6', dst_ip: '10.0.0.9', dst_port: 445 });
    const fs = huntPolicy(db, 'solo', ds);
    assert.equal(find(fs, 'client-as-server', '10.0.0.9').length, 1);
    assert.equal(fs.filter((f) => f.kind === 'first-contact' || f.kind === 'proxy-bypass').length, 0);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('limit caps the ranked findings list', () => {
  withTwoDatasets((db, _h, w) => {
    // 3 client-as-server hosts -> ranked list; limit 2 keeps top 2
    for (const host of ['10.0.0.21', '10.0.0.22', '10.0.0.23']) {
      insertEvent(db, w, { ts: 1000, src_ip: '10.0.0.5', dst_ip: host, dst_port: 445 });
      insertEvent(db, w, { ts: 1100, src_ip: '10.0.0.6', dst_ip: host, dst_port: 445 });
    }
    const fs = huntPolicy(db, 't1', w, { limit: 2 });
    assert.equal(fs.length, 2);
    assert.equal(fs[0].kind, 'client-as-server');
  });
});
