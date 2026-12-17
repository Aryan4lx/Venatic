import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { huntMisconfig } from '../misconfig.js';

function withDataset(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-misconfig-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 't1', 'events1', 'events');
    fn(db, ds.id);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type Ev = Partial<Record<'src_ip' | 'dst_ip' | 'dst_port' | 'bytes_sent' | 'bytes_recv' | 'src_zone' | 'dst_zone', string | number | null>>;

const add = (db: DatabaseSync, ds: number, e: Ev): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, bytes_sent, bytes_recv, src_zone, dst_zone) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(ds, 1000, e.src_ip ?? null, e.dst_ip ?? null, e.dst_port ?? null, e.bytes_sent ?? null, e.bytes_recv ?? null, e.src_zone ?? null, e.dst_zone ?? null);
};

const byKind = (fs: ReturnType<typeof huntMisconfig>, kind: string) => fs.filter((f) => f.kind === kind);

test('dns-bypass: internal client hitting external resolver flagged, internal resolver and external client not', () => {
  withDataset((db, ds) => {
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '8.8.8.8', dst_port: 53, bytes_sent: 60, bytes_recv: 120 });
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '1.1.1.1', dst_port: 53, bytes_sent: 60, bytes_recv: 120 });
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 53 }); // internal resolver - fine
    add(db, ds, { src_ip: '203.0.113.9', dst_ip: '8.8.8.8', dst_port: 53 }); // external src - ignore

    const rows = byKind(huntMisconfig(db, ds), 'dns-bypass');
    assert.equal(rows.length, 1);
    const r = rows[0];
    assert.equal(r.src_ip, '10.0.0.5');
    assert.equal(r.peers, 2);
    assert.equal(r.conns, 2);
    assert.equal(r.bytes, 360);
    assert.equal(r.dst_port, 53);
    assert.equal(r.score, 60); // base 55 + 5 for second resolver
  });
});

test('cleartext-egress: internal legacy protocol to external flagged, internal-only and secure ports not', () => {
  withDataset((db, ds) => {
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '198.51.100.7', dst_port: 21 });
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '198.51.100.8', dst_port: 21 });
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 445 });
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '10.0.0.2', dst_port: 445 }); // internal SMB - not cleartext egress
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 443 }); // TLS - not legacy
    add(db, ds, { src_ip: '203.0.113.5', dst_ip: '198.51.100.9', dst_port: 21 }); // external src - ignore

    const rows = byKind(huntMisconfig(db, ds), 'cleartext-egress');
    assert.equal(rows.length, 2);
    const ftp = rows.find((r) => r.dst_port === 21)!;
    assert.equal(ftp.src_ip, '10.0.0.5');
    assert.equal(ftp.peers, 2);
    assert.equal(ftp.conns, 2);
    assert.equal(ftp.score, 80); // FTP base 75 + 5 for multiple destinations
    const smb = rows.find((r) => r.dst_port === 445)!;
    assert.equal(smb.peers, 1);
    assert.equal(smb.score, 90);
  });
});

test('exposed-service: external sources reaching internal service port flagged and aggregated by destination', () => {
  withDataset((db, ds) => {
    for (const src of ['203.0.113.1', '203.0.113.2', '203.0.113.3']) {
      add(db, ds, { src_ip: src, dst_ip: '10.0.0.9', dst_port: 6379 });
    }
    add(db, ds, { src_ip: '203.0.113.1', dst_ip: '10.0.0.9', dst_port: 445 });
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 6379 }); // internal - not exposure
    add(db, ds, { src_ip: '203.0.113.4', dst_ip: '10.0.0.9', dst_port: 443 }); // not in risky set
    add(db, ds, { src_ip: '203.0.113.5', dst_ip: '198.51.100.5', dst_port: 6379 }); // external->external - ignore

    const rows = byKind(huntMisconfig(db, ds), 'exposed-service');
    const redis = rows.find((r) => r.dst_port === 6379)!;
    assert.equal(redis.dst_ip, '10.0.0.9');
    assert.equal(redis.peers, 3);
    assert.equal(redis.conns, 3);
    assert.equal(redis.score, 90); // Redis base 85 + 5 for 3+ sources
    assert.equal(rows.find((r) => r.dst_port === 445)?.peers, 1);
    assert.equal(rows.find((r) => r.dst_port === 443), undefined);
    assert.equal(rows.some((r) => r.dst_ip === '198.51.100.5'), false);
  });
});

test('zone-crossing: guest zone reaching internal zone flagged, guest->wan/guest->guest/lan->lan not', () => {
  withDataset((db, ds) => {
    add(db, ds, { src_ip: '10.10.0.5', dst_ip: '10.0.0.9', src_zone: 'guest', dst_zone: 'lan' });
    add(db, ds, { src_ip: '10.10.0.6', dst_ip: '10.0.0.10', src_zone: 'guest', dst_zone: 'lan' });
    add(db, ds, { src_ip: '10.10.0.7', dst_ip: '10.0.0.11', src_zone: 'guest', dst_zone: 'lan' });
    add(db, ds, { src_ip: '10.10.0.5', dst_ip: '203.0.113.5', dst_zone: 'wan', src_zone: 'guest' }); // internet access is expected
    add(db, ds, { src_ip: '10.10.0.5', dst_ip: '10.10.0.20', src_zone: 'guest', dst_zone: 'guest' }); // same zone
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '10.0.0.9', src_zone: 'lan', dst_zone: 'lan' }); // not a crossing
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '10.20.0.9', src_zone: 'lan', dst_zone: 'dmz' }); // not guest-originated

    const rows = byKind(huntMisconfig(db, ds), 'zone-crossing');
    assert.equal(rows.length, 1);
    const r = rows[0];
    assert.equal(r.zones, 'guest -> lan');
    assert.equal(r.peers, 3);
    assert.equal(r.conns, 3);
    assert.equal(r.score, 70); // base 65 + 5 for 3+ source hosts
    assert.equal(r.dst_ip, '10.0.0.10'); // MIN() is lexicographic over IP text
    assert.equal(r.dst_port, null);
  });
});

test('ip-visibility-gap: active host in a DNS-covered range with only traffic rows is flagged', () => {
  withDataset((db, ds) => {
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '10.0.0.1', dst_port: 53 });
    add(db, ds, { src_ip: '10.0.0.6', dst_ip: '10.0.0.1', dst_port: 53 });
    for (let i = 0; i < 3; i++) add(db, ds, { src_ip: '10.0.0.7', dst_ip: '198.51.100.9', dst_port: 443 });
    add(db, ds, { src_ip: '10.0.0.7', dst_ip: '198.51.100.9', dst_port: 443 });
    // a host with too few events is not flagged
    add(db, ds, { src_ip: '10.0.0.8', dst_ip: '198.51.100.9', dst_port: 443 });
    // a different range has no DNS baseline, so its traffic-only host is not flagged
    for (let i = 0; i < 3; i++) add(db, ds, { src_ip: '10.0.1.9', dst_ip: '198.51.100.9', dst_port: 443 });

    const rows = byKind(huntMisconfig(db, ds), 'ip-visibility-gap');
    assert.equal(rows.length, 1);
    assert.equal(rows[0].src_ip, '10.0.0.7');
    assert.equal(rows[0].peers, 2);
    assert.equal(rows[0].conns, 4);
    assert.equal(rows[0].score, 55);
    assert.match(rows[0].detail, /10\.0\.0\.0\/24/);
  });
});

test('zone-path-outlier: two range clients via a non-usual zone flagged, single outlier not', () => {
  withDataset((db, ds) => {
    for (const ip of ['10.0.1.10', '10.0.1.11', '10.0.1.12']) {
      add(db, ds, { src_ip: ip, dst_ip: '10.0.1.1', src_zone: 'lan', dst_zone: 'lan' });
    }
    add(db, ds, { src_ip: '10.0.1.20', dst_ip: '10.0.1.1', src_zone: 'core', dst_zone: 'lan' });
    add(db, ds, { src_ip: '10.0.1.21', dst_ip: '10.0.1.1', src_zone: 'core', dst_zone: 'lan' });
    add(db, ds, { src_ip: '10.0.1.30', dst_ip: '10.0.1.1', src_zone: 'dmz', dst_zone: 'lan' }); // only one host

    const rows = byKind(huntMisconfig(db, ds), 'zone-path-outlier');
    assert.equal(rows.length, 1);
    assert.equal(rows[0].zones, 'core (range usual: lan)');
    assert.equal(rows[0].src_ip, '10.0.1.20');
    assert.equal(rows[0].peers, 2);
    assert.equal(rows[0].conns, 2);
    assert.equal(rows[0].score, 60);
    assert.match(rows[0].detail, /10\.0\.1\.0\/24/);
  });
});

test('sorting: highest-native score first and limit respected', () => {
  withDataset((db, ds) => {
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '8.8.8.8', dst_port: 53 }); // dns-bypass 55
    add(db, ds, { src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 23 }); // telnet egress 90
    add(db, ds, { src_ip: '203.0.113.1', dst_ip: '10.0.0.9', dst_port: 23 }); // exposed telnet 90 (more conns? equal)
    const all = huntMisconfig(db, ds);
    assert.equal(all[0].score, 90);
    assert.equal(all[all.length - 1].score, 55);
    assert.equal(huntMisconfig(db, ds, { limit: 1 }).length, 1);
  });
});
