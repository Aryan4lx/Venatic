import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, HostWriter, refreshRowCount } from '../store.js';
import { addIntel, listIntel, removeIntel, importIntel, scanIntel } from '../intel.js';

function withDb<T>(fn: (db: ReturnType<typeof openDb>, dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'th-intel-'));
  const db = openDb(join(dir, 'intel.db'));
  try {
    return fn(db, dir);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

test('intel indicators: normalization, CRUD, tenant isolation, duplicates and validation', () => {
  withDb((db) => {
    assert.deepEqual(listIntel(db, 'acme'), []);
    const domain = addIntel(db, 'acme', { value: '  *.Example.COM. ', note: 'c2' });
    assert.equal(domain.kind, 'domain');
    assert.equal(domain.value, 'example.com');
    assert.equal(domain.note, 'c2');
    const ip = addIntel(db, 'acme', { value: '203.0.113.66' });
    assert.equal(ip.kind, 'ip');
    assert.equal(ip.value, '203.0.113.66');
    const cidr = addIntel(db, 'acme', { value: '203.0.113.77/24' });
    assert.equal(cidr.kind, 'cidr');
    assert.equal(cidr.value, '203.0.113.0/24');
    const v6 = addIntel(db, 'acme', { value: '2001:0DB8:0:0:0:0:0:1' });
    assert.equal(v6.kind, 'ip');
    assert.equal(v6.value, '2001:db8::1');
    assert.equal(listIntel(db, 'acme').length, 4);
    assert.deepEqual(listIntel(db, 'other'), []);

    assert.throws(() => addIntel(db, 'acme', { value: 'EXAMPLE.com' }), /already exists/);
    assert.throws(() => addIntel(db, 'acme', { value: '203.0.113.0/24' }), /already exists/);
    assert.throws(() => addIntel(db, 'acme', { value: '2001:db8::1' }), /already exists/);
    assert.throws(() => addIntel(db, 'acme', { value: 'evil.com', kind: 'ip' }), /does not match/);
    assert.throws(() => addIntel(db, 'acme', { value: 'bad kind', kind: 'url' }), /invalid kind/);
    assert.throws(() => addIntel(db, 'acme', { value: 'http://evil.com/x' }), /invalid indicator/);
    assert.throws(() => addIntel(db, 'acme', { value: 'notevil' }), /invalid indicator/);
    assert.throws(() => addIntel(db, 'acme', { value: '999.1.1.1' }), /invalid indicator/);
    assert.throws(() => addIntel(db, 'acme', { value: '203.0.113.9/33' }), /invalid CIDR/);
    assert.throws(() => addIntel(db, 'acme', { value: '  ' }), /required/);
    assert.throws(() => addIntel(db, '  ', { value: 'evil.com' }), /tenant is required/);
    assert.throws(() => removeIntel(db, 'acme', 0), /positive integer/);

    assert.equal(removeIntel(db, 'other', ip.id), false);
    assert.equal(removeIntel(db, 'acme', ip.id), true);
    assert.equal(listIntel(db, 'acme').length, 3);

    const imp = importIntel(db, 'acme', ['# comment', '', 'new-bad.test', '*..bad.test', 'new-bad.test', '198.51.100.0/24']);
    assert.equal(imp.added, 2);
    assert.equal(imp.skipped, 1);
    assert.equal(imp.invalid.length, 1);
    assert.match(imp.invalid[0], /bad\.test/);
  });
});

test('intel sha256 indicators normalize uppercase hex and reject invalid hashes', () => {
  withDb((db) => {
    const hash = 'A'.repeat(64);
    const added = addIntel(db, 'acme', { value: hash, note: 'dropper' });
    assert.equal(added.kind, 'sha256');
    assert.equal(added.value, 'a'.repeat(64));
    const forced = addIntel(db, 'acme', { value: 'b'.repeat(64).toUpperCase(), kind: 'sha256' });
    assert.equal(forced.kind, 'sha256');
    assert.equal(forced.value, 'b'.repeat(64));
    assert.throws(() => addIntel(db, 'acme', { value: 'a'.repeat(64) }), /already exists/);
    assert.throws(() => addIntel(db, 'acme', { value: 'a'.repeat(63) }), /invalid/);
    assert.throws(() => addIntel(db, 'acme', { value: `${'a'.repeat(63)}z` }), /invalid/);
    assert.throws(() => addIntel(db, 'acme', { value: 'not-a-hash', kind: 'sha256' }), /invalid/);
  });
});

test('scanIntel matches events.file_hash against sha256 indicators only on full hash', () => {
  withDb((db) => {
    const ds = createDataset(db, 'acme', 'events-hash', 'events');
    const hash = '0123456789abcdef'.repeat(4);
    const other = 'fedcba9876543210'.repeat(4);
    const w = new EventWriter(db, ds.id);
    w.add({ ts: 1000, src_ip: '10.0.0.5', dst_ip: '198.51.100.7', file_hash: hash, file_name: 'drop.exe' });
    w.add({ ts: 2000, src_ip: '10.0.0.6', dst_ip: '198.51.100.8', file_hash: hash.toUpperCase(), file_name: 'drop2.exe' });
    w.add({ ts: 3000, src_ip: '10.0.0.7', dst_ip: '198.51.100.9', file_hash: other, file_name: 'clean.bin' });
    w.add({ ts: 4000, src_ip: '10.0.0.8', dst_ip: '198.51.100.10', file_hash: hash.slice(0, 32), file_name: 'partial.bin' });
    w.flush();
    refreshRowCount(db, ds.id);
    addIntel(db, 'acme', { value: hash.toUpperCase(), note: 'known dropper' });

    const res = scanIntel(db, 'acme', ds.id);
    assert.equal(res.hits.length, 1);
    const hit = res.hits[0];
    assert.equal(hit.indicator, hash);
    assert.equal(hit.kind, 'sha256');
    assert.equal(hit.matched, hash);
    assert.equal(hit.via, 'file-hash');
    assert.equal(hit.count, 2);
    assert.equal(hit.firstTs, 1000);
    assert.equal(hit.lastTs, 2000);
    assert.deepEqual(hit.clients, ['10.0.0.6', '10.0.0.5'].sort((a, b) => a.localeCompare(b)));

    addIntel(db, 'acme', { value: other });
    const all = scanIntel(db, 'acme', ds.id);
    assert.equal(all.hits.filter((h) => h.via === 'file-hash').length, 2);
    const noPartial = all.hits.find((h) => h.matched === hash.slice(0, 32));
    assert.equal(noPartial, undefined);
  });
});

test('scanIntel cross-checks DNS baseline hostnames against domain indicators', () => {
  withDb((db) => {
    const ds = createDataset(db, 'acme', 'dns-week');
    const w = new HostWriter(db, ds.id);
    for (const [h, c] of [['evil.com', 2], ['a.evil.com', 4], ['A.EVIL.COM', 1], ['notevil.com', 9], ['safe.test', 1]] as [string, number][]) w.add(h, c);
    w.flush();
    refreshRowCount(db, ds.id);
    addIntel(db, 'acme', { value: 'evil.com', note: 'known c2' });
    addIntel(db, 'acme', { value: '203.0.113.66' });

    const res = scanIntel(db, 'acme', ds.id);
    assert.equal(res.indicatorCount, 2);
    assert.deepEqual(res.dataset, { label: 'dns-week', kind: 'dns' });
    assert.equal(res.hits.length, 2);
    const byHost = new Map(res.hits.map((h) => [h.matched, h]));
    assert.equal(byHost.get('a.evil.com')?.count, 5);
    assert.equal(byHost.get('a.evil.com')?.via, 'hostname');
    assert.equal(byHost.get('a.evil.com')?.firstTs, null);
    assert.deepEqual(byHost.get('a.evil.com')?.clients, []);
    assert.equal(byHost.get('evil.com')?.count, 2);
    assert.equal(byHost.has('notevil.com'), false);
  });
});

test('scanIntel cross-checks events domains, dst/src IPs, CIDRs and DNS answers with aggregation', () => {
  withDb((db) => {
    const ds = createDataset(db, 'acme', 'events-week', 'events');
    const w = new EventWriter(db, ds.id);
    w.add({ ts: 1000, src_ip: '10.0.0.5', dst_ip: '198.51.100.7', dst_port: 443, dst_host: 'C2.Evil.com.', dns_answers: ['203.0.113.66', '203.0.113.66', '203.0.113.99'] });
    w.add({ ts: 2000, src_ip: '10.0.0.6', dst_ip: '198.51.100.7', dst_port: 443, dst_host: 'api.c2.evil.com', dns_answers: ['203.0.113.66'] });
    w.add({ ts: 3000, src_ip: '203.0.113.66', dst_ip: '10.0.0.9', dst_port: 22, dst_host: 'notevil.com' });
    w.add({ ts: 4000, src_ip: '10.0.0.5', dst_ip: '203.0.113.200', dst_port: 8080 });
    w.add({ ts: 5000, src_ip: '10.0.0.5', dst_ip: '2001:db8::1', dst_port: 443 });
    w.flush();
    refreshRowCount(db, ds.id);
    addIntel(db, 'acme', { value: 'evil.com' });
    addIntel(db, 'acme', { value: '203.0.113.66' });
    addIntel(db, 'acme', { value: '203.0.113.192/26' });
    addIntel(db, 'acme', { value: '2001:db8::/64' });

    const res = scanIntel(db, 'acme', ds.id);
    assert.equal(res.indicatorCount, 4);
    const find = (indicator: string, via: string, matched: string) => res.hits.find((h) => h.indicator === indicator && h.via === via && h.matched === matched);

    const host1 = find('evil.com', 'hostname', 'c2.evil.com');
    assert.equal(host1?.count, 1);
    assert.equal(host1?.firstTs, 1000);
    assert.equal(host1?.lastTs, 1000);
    assert.deepEqual(host1?.clients, ['10.0.0.5']);
    assert.equal(find('evil.com', 'hostname', 'api.c2.evil.com')?.count, 1);
    assert.equal(find('evil.com', 'hostname', 'notevil.com'), undefined);

    const dst = find('203.0.113.66', 'dst_ip', '203.0.113.66');
    assert.equal(dst, undefined, '203.0.113.66 only appears as source and DNS answer in this fixture');
    const src = find('203.0.113.66', 'src_ip', '203.0.113.66');
    assert.equal(src?.count, 1);
    assert.equal(src?.firstTs, 3000);

    const answer = find('203.0.113.66', 'dns-answer', '203.0.113.66');
    assert.equal(answer?.count, 2);
    assert.equal(answer?.firstTs, 1000);
    assert.equal(answer?.lastTs, 2000);
    assert.deepEqual(answer?.clients, []);

    const cidr = find('203.0.113.192/26', 'dst_ip', '203.0.113.200');
    assert.equal(cidr?.count, 1);
    assert.equal(cidr?.firstTs, 4000);
    const v6 = find('2001:db8::/64', 'dst_ip', '2001:db8::1');
    assert.equal(v6?.count, 1);

    const limited = scanIntel(db, 'acme', ds.id, { limit: 1 });
    assert.equal(limited.hits.length, 1);
    assert.equal(limited.hits[0].count, 2);

    const empty = scanIntel(db, 'other', ds.id);
    assert.equal(empty.indicatorCount, 0);
    assert.deepEqual(empty.hits, []);
  });
});
