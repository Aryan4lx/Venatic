import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset } from '../store.js';
import { huntDenySpike, huntExfilApp, huntFileIntel, huntNetworkAuth, huntPolicyAnomaly, huntSmbLateral, huntTlsAnomaly, isExternalIp } from '../nethunts.js';
import { addIntel } from '../intel.js';
import { executeHunt } from '../huntpayload.js';
import { HUNT_CATALOG } from '../huntcatalog.js';

function withTempDb(fn: (db: DatabaseSync, ds: number, dbPath: string) => void | Promise<void>): Promise<void> | void {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-nethunts-'));
  const dbPath = join(dir, 'test.db');
  const db = openDb(dbPath);
  const done = () => {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  };
  try {
    const ds = createDataset(db, 't1', 'events1', 'events').id;
    const result = fn(db, ds, dbPath);
    if (result instanceof Promise) return result.finally(done);
    done();
  } catch (err) {
    done();
    throw err;
  }
}

const insertEvent = (
  db: DatabaseSync,
  datasetId: number,
  row: { ts?: number; src_ip?: string; dst_ip?: string; dst_port?: number; proto?: string; action?: string; dst_host?: string; file_hash?: string; file_name?: string; bytes_sent?: number; bytes_recv?: number; duration_ms?: number; app?: string; app_category?: string; rule_id?: string; rule_name?: string; src_zone?: string; dst_zone?: string; auth_result?: string; user_name?: string; error_msg?: string; tls_version?: string; tls_validation?: string; tls_sni_match?: number; tls_cert_subject?: string; tls_cert_issuer?: string; tls_ja3?: string; tls_ja3s?: string },
): void => {
  const keys = Object.keys(row) as (keyof typeof row)[];
  db.prepare(`INSERT INTO events (dataset_id, ${keys.join(', ')}) VALUES (?, ${keys.map(() => '?').join(', ')})`)
    .run(datasetId, ...keys.map((k) => row[k] ?? null));
};

test('deny-spike flags a source with many denies across many ports and ignores allowed traffic', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 25; i++) {
      insertEvent(db, ds, { ts: 1000 + i, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 20 + (i % 10), action: 'deny' });
    }
    for (let i = 0; i < 25; i++) {
      insertEvent(db, ds, { ts: 2000 + i, src_ip: '10.0.0.6', dst_ip: '203.0.113.50', dst_port: 20 + (i % 2), action: 'deny' });
    }
    for (let i = 0; i < 25; i++) {
      insertEvent(db, ds, { ts: 3000 + i, src_ip: '10.0.0.7', dst_ip: '203.0.113.50', dst_port: 443, action: 'allow' });
    }
    const findings = huntDenySpike(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'deny-spike');
    assert.equal(f.subject, '10.0.0.5');
    assert.equal(f.denies, 25);
    assert.equal(f.distinctDsts, 1);
    assert.equal(f.distinctPorts, 10);
    assert.deepEqual(f.samplePorts, [20, 21, 22, 23, 24]);
    assert.equal(f.firstTs, 1000);
    assert.equal(f.lastTs, 1024);
    assert.equal(f.score, 77);
    assert.match(f.detail, /25 denies to 1 dst\(s\) across 10 port\(s\) \(20, 21, 22, 23, 24\)/);
  });
});

test('deny-spike respects thresholds and limit', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 22, action: 'drop' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 23, action: 'reject' });
    assert.equal(huntDenySpike(db, ds, { minDenies: 2, minPorts: 2 }).length, 1);
    assert.equal(huntDenySpike(db, ds, { minDenies: 3, minPorts: 2 }).length, 0);
    for (let i = 0; i < 30; i++) {
      insertEvent(db, ds, { ts: 10 + i, src_ip: '10.0.0.9', dst_ip: '203.0.113.51', dst_port: 30 + (i % 12), action: 'deny' });
    }
    const top = huntDenySpike(db, ds, { limit: 1, minDenies: 2, minPorts: 2 });
    assert.equal(top.length, 1);
    assert.equal(top[0].src_ip, '10.0.0.9');
  });
});

test('exfil-app flags large upload-dominant allowed egress and ignores internal, denied and small flows', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.50', dst_port: 443, action: 'allow', app: 'ssl', bytes_sent: 30_000_000, bytes_recv: 1_000_000, duration_ms: 5000 });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, action: 'allow', app: 'ssl', bytes_sent: 500_000, bytes_recv: 100_000 });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.0.7', dst_ip: '203.0.113.52', dst_port: 443, action: 'deny', app: 'ssl', bytes_sent: 30_000_000, bytes_recv: 0 });
    insertEvent(db, ds, { ts: 4000, src_ip: '10.0.0.8', dst_ip: '10.0.0.2', dst_port: 443, action: 'allow', app: 'ssl', bytes_sent: 30_000_000, bytes_recv: 1_000_000 });
    const findings = huntExfilApp(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'exfil-app');
    assert.equal(f.subject, '10.0.0.66 -> 203.0.113.50');
    assert.equal(f.src_ip, '10.0.0.66');
    assert.equal(f.dst_ip, '203.0.113.50');
    assert.equal(f.app, 'ssl');
    assert.equal(f.sentBytes, 30_000_000);
    assert.equal(f.recvBytes, 1_000_000);
    assert.equal(f.ratio, 30);
    assert.equal(f.flows, 1);
    assert.equal(f.maxDurationMs, 5000);
    assert.equal(f.score, 67);
    assert.match(f.detail, /ssl sent 28\.6 MB vs 976\.6 KB back \(30\.0:1\)/);
  });
});

test('exfil-app matches web app categories, uses dst_host in subject, and handles one-way transfers', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.10', dst_ip: '198.51.100.10', dst_host: 'files.example.com', dst_port: 443, action: 'ALLOW', app: 'custom', app_category: 'Web Media', bytes_sent: 20_000_000, bytes_recv: 0, duration_ms: 200 });
    const f = huntExfilApp(db, ds, {});
    assert.equal(f.length, 1);
    assert.equal(f[0].subject, '10.0.0.10 -> files.example.com');
    assert.equal(f[0].dst_host, 'files.example.com');
    assert.equal(f[0].ratio, Infinity);
    assert.equal(f[0].score, 100);
    assert.ok(f[0].detail.includes('one-way'));
    assert.equal(huntExfilApp(db, ds, { minBytes: 25_000_000 }).length, 0);
    assert.equal(huntExfilApp(db, ds, { minBytes: 20_000_000, ratio: 5 }).length, 1);
  });
});

test('isExternalIp excludes private, loopback, link-local and non-IP values', () => {
  for (const ip of ['10.0.0.1', '172.16.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '0.0.0.0', '::1', 'fe80::1', 'fd00::1', 'not-an-ip']) assert.equal(isExternalIp(ip), false, ip);
  for (const ip of ['203.0.113.50', '8.8.8.8', '2001:4860:4860::8888']) assert.equal(isExternalIp(ip), true, ip);
});

test('deny-spike with no denies returns empty', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, action: 'allow' });
    assert.deepEqual(huntDenySpike(db, ds), []);
  });
});

test('policy-anomaly flags first-seen rules and ignores rules seen in other tenant windows', () => {
  withTempDb((db, ds) => {
    const prev = createDataset(db, 't1', 'events0', 'events').id;
    insertEvent(db, prev, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, rule_id: '1', rule_name: 'allow-web', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, rule_id: '1', rule_name: 'allow-web', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.66', dst_ip: '203.0.113.52', dst_port: 8443, rule_id: '77', rule_name: 'secret-egress', src_zone: 'inside', dst_zone: 'outside', bytes_sent: 5000, bytes_recv: 1000 });
    insertEvent(db, ds, { ts: 4, src_ip: '10.0.0.67', dst_ip: '203.0.113.52', dst_port: 8443, rule_id: '77', rule_name: 'secret-egress', src_zone: 'inside', dst_zone: 'outside', bytes_sent: 1000, bytes_recv: 0 });
    const findings = huntPolicyAnomaly(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'policy-anomaly');
    assert.equal(f.subject, 'secret-egress');
    assert.equal(f.rule_id, '77');
    assert.equal(f.rule_name, 'secret-egress');
    assert.equal(f.src_zone, 'inside');
    assert.equal(f.dst_zone, 'outside');
    assert.equal(f.hits, 2);
    assert.equal(f.bytes, 7000);
    assert.equal(f.distinctSrcs, 2);
    assert.equal(f.isNew, true);
    assert.equal(f.isDefault, false);
    assert.equal(f.score, 60);
    assert.match(f.detail, /2 hits.*2 src\(s\), zone inside -> outside \[new\]/);
  });
});

test('policy-anomaly flags default rules and treats rules in a tenant with one events dataset as known', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, rule_id: '0', rule_name: 'Any-Any', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.6', dst_ip: '203.0.113.50', dst_port: 443, rule_id: '-1', rule_name: 'cleanup', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.7', dst_ip: '203.0.113.50', dst_port: 443, rule_id: '9', rule_name: 'Implicit Deny', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 4, src_ip: '10.0.0.8', dst_ip: '203.0.113.50', dst_port: 443, rule_id: '42', rule_name: 'custom', src_zone: 'inside', dst_zone: 'outside' });
    const findings = huntPolicyAnomaly(db, ds, {});
    assert.equal(findings.length, 3);
    assert.ok(findings.every((f) => f.isDefault && !f.isNew));
    assert.ok(findings.every((f) => f.score >= 70));
    assert.ok(!findings.some((f) => f.subject === 'custom'));
  });
});

test('policy-anomaly marks a new default rule with the combined score and respects limit', () => {
  withTempDb((db, ds) => {
    const prev = createDataset(db, 't1', 'events0', 'events').id;
    insertEvent(db, prev, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, rule_id: '1', rule_name: 'known', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.66', dst_ip: '203.0.113.51', dst_port: 443, rule_id: '0', rule_name: 'Default Deny', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.67', dst_ip: '203.0.113.51', dst_port: 443, rule_id: '0', rule_name: 'Default Deny', src_zone: 'inside', dst_zone: 'outside' });
    insertEvent(db, ds, { ts: 4, src_ip: '10.0.0.68', dst_ip: '203.0.113.52', dst_port: 80, rule_id: '78', rule_name: 'first-seen', src_zone: 'inside', dst_zone: 'outside' });
    const both = huntPolicyAnomaly(db, ds, { limit: 1 });
    assert.equal(both.length, 1);
    assert.equal(both[0].subject, 'Default Deny');
    assert.equal(both[0].isNew, true);
    assert.equal(both[0].isDefault, true);
    assert.ok(both[0].score >= 85);
    assert.match(both[0].detail, /\[new\] \[default\]/);
  });
});

test('smb-lateral flags an internal source touching three internal SMB targets', () => {
  withTempDb((db, ds) => {
    for (const dst of ['10.0.0.23', '10.0.0.21', '10.0.0.22']) {
      insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.77', dst_ip: dst, dst_port: 445, proto: 'tcp', app: 'smb', action: 'allow' });
    }
    const findings = huntSmbLateral(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'smb-lateral');
    assert.equal(f.subject, '10.0.0.77');
    assert.equal(f.src_ip, '10.0.0.77');
    assert.equal(f.distinctDsts, 3);
    assert.deepEqual(f.targets, ['10.0.0.21', '10.0.0.22', '10.0.0.23']);
    assert.equal(f.adminShareHits, 0);
    assert.deepEqual(f.fileActions, []);
    assert.equal(f.score, 55);
    assert.match(f.detail, /3 internal SMB target\(s\), 0 admin-share hit/);
  });
});

test('smb-lateral ignores external targets and requires more than two targets without an admin share', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 445, proto: 'tcp', app: 'smb' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.6', dst_ip: '10.0.0.21', dst_port: 445, proto: 'tcp', app: 'smb' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.6', dst_ip: '10.0.0.22', dst_port: 445, proto: 'tcp', app: 'smb' });
    assert.deepEqual(huntSmbLateral(db, ds, {}), []);
    assert.equal(huntSmbLateral(db, ds, { minTargets: 2 }).length, 1);
  });
});

test('smb-lateral flags ADMIN$ writes on one target and scores admin-share multi-target higher', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.8', dst_ip: '10.0.0.21', dst_port: 445, proto: 'tcp', app: 'smb', action: 'SMB_FILE_OPEN', file_name: '\\\\filesrv\\ADMIN$\\payload.bin' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.9', dst_ip: '10.0.0.21', dst_port: 445, proto: 'tcp', app: 'smb', action: 'SMB_FILE_OPEN', file_name: '\\\\filesrv\\C$\\a.txt' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.9', dst_ip: '10.0.0.22', dst_port: 445, proto: 'tcp', app: 'smb', action: 'SMB_FILE_WRITE', file_name: '\\\\filesrv\\IPC$\\b.txt' });
    insertEvent(db, ds, { ts: 4, src_ip: '10.0.0.9', dst_ip: '10.0.0.22', dst_port: 445, proto: 'tcp', app: 'smb', action: 'SMB_FILE_OPEN', file_name: '\\\\filesrv\\C$\\b.txt' });
    const findings = huntSmbLateral(db, ds, {});
    assert.equal(findings.length, 2);
    const single = findings.find((f) => f.src_ip === '10.0.0.8');
    assert.ok(single);
    assert.equal(single.adminShareHits, 1);
    assert.equal(single.distinctDsts, 1);
    assert.equal(single.score, 65);
    assert.deepEqual(single.fileActions, ['SMB_FILE_OPEN']);
    const multi = findings.find((f) => f.src_ip === '10.0.0.9');
    assert.ok(multi);
    assert.equal(multi.adminShareHits, 3);
    assert.equal(multi.distinctDsts, 2);
    assert.equal(multi.score, 75);
    assert.deepEqual(multi.fileActions, ['SMB_FILE_OPEN', 'SMB_FILE_WRITE']);
  });
});

test('network-auth flags a Kerberos failure burst and reports apps, top error and distinct targets', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 12; i++) {
      insertEvent(db, ds, { ts: 1000 + i, src_ip: '10.0.0.5', dst_ip: i % 2 ? '10.0.0.20' : '10.0.0.21', dst_port: 88, app: 'kerberos', auth_result: 'fail', user_name: 'jsmith', error_msg: i < 8 ? 'KDC_ERR_PREAUTH_FAILED' : 'KDC_ERR_C_PRINCIPAL_UNKNOWN' });
    }
    const findings = huntNetworkAuth(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'network-auth');
    assert.equal(f.subject, '10.0.0.5 jsmith');
    assert.equal(f.src_ip, '10.0.0.5');
    assert.equal(f.user_name, 'jsmith');
    assert.equal(f.fails, 12);
    assert.equal(f.distinctDsts, 2);
    assert.deepEqual(f.apps, ['kerberos']);
    assert.equal(f.errorMsg, 'KDC_ERR_PREAUTH_FAILED');
    assert.equal(f.firstTs, 1000);
    assert.equal(f.lastTs, 1011);
    assert.equal(f.score, 56);
    assert.match(f.detail, /12 failed kerberos auth from 10.0.0.5 for jsmith \(2 dst\(s\)\) \[KDC_ERR_PREAUTH_FAILED\]/);
  });
});

test('network-auth ignores 9 fails, counts Kerberos and NTLM together, and ignores successes', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 9; i++) {
      insertEvent(db, ds, { ts: 1000 + i, src_ip: '10.0.0.6', dst_ip: '10.0.0.20', dst_port: 88, app: 'kerberos', auth_result: 'fail', user_name: 'bob' });
    }
    for (let i = 0; i < 6; i++) {
      insertEvent(db, ds, { ts: 2000 + i, src_ip: '10.0.0.7', dst_ip: '10.0.0.20', dst_port: 88, app: 'kerberos', auth_result: 'fail', user_name: 'alice' });
      insertEvent(db, ds, { ts: 3000 + i, src_ip: '10.0.0.7', dst_ip: '10.0.0.21', dst_port: 445, app: 'ntlm', auth_result: 'fail', user_name: 'alice' });
    }
    for (let i = 0; i < 20; i++) {
      insertEvent(db, ds, { ts: 4000 + i, src_ip: '10.0.0.8', dst_ip: '10.0.0.20', dst_port: 88, app: 'kerberos', auth_result: 'success', user_name: 'carol' });
    }
    const findings = huntNetworkAuth(db, ds, {});
    assert.equal(findings.length, 1);
    assert.equal(findings[0].subject, '10.0.0.7 alice');
    assert.equal(findings[0].fails, 12);
    assert.deepEqual(findings[0].apps, ['kerberos', 'ntlm']);
    assert.equal(huntNetworkAuth(db, ds, { minFails: 5 }).length, 2);
  });
});

test('network-auth groups by user when src_ip is absent and respects limit', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 10; i++) {
      insertEvent(db, ds, { ts: 1000 + i, user_name: 'asmith', dst_ip: '10.0.0.20', dst_port: 88, app: 'ntlm', auth_result: 'fail' });
    }
    for (let i = 0; i < 12; i++) {
      insertEvent(db, ds, { ts: 2000 + i, src_ip: '10.0.0.9', dst_ip: '10.0.0.20', dst_port: 88, app: 'kerberos', auth_result: 'fail', user_name: 'bmith' });
    }
    const findings = huntNetworkAuth(db, ds, { limit: 1 });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].subject, '10.0.0.9 bmith');
    const all = huntNetworkAuth(db, ds, {});
    assert.ok(all.some((f) => f.subject === '- asmith' && f.src_ip === null && f.distinctDsts === 1));
  });
});

test('file-intel flags events whose SHA-256 matches a tenant indicator', () => {
  const hash = 'a'.repeat(64);
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, file_hash: hash, file_name: 'dropper.exe' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, file_hash: hash, file_name: 'dropper.exe' });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.0.6', dst_ip: '203.0.113.50', dst_port: 443, file_hash: 'b'.repeat(64), file_name: 'other.exe' });
    assert.deepEqual(huntFileIntel(db, 't1', ds, {}), []);
    addIntel(db, 't1', { value: hash.toUpperCase(), note: 'known dropper' });
    const findings = huntFileIntel(db, 't1', ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'file-intel');
    assert.equal(f.subject, `dropper.exe (${hash.slice(0, 12)}...)`);
    assert.equal(f.file_hash, hash);
    assert.equal(f.file_name, 'dropper.exe');
    assert.equal(f.src_ip, '10.0.0.5');
    assert.equal(f.flows, 2);
    assert.deepEqual(f.dsts, ['203.0.113.50', '203.0.113.51']);
    assert.equal(f.firstTs, 1000);
    assert.equal(f.lastTs, 2000);
    assert.equal(f.note, 'known dropper');
    assert.equal(f.score, 90);
    assert.equal(huntFileIntel(db, 'other', ds, {}).length, 0);
  });
});

test('file-intel groups by source and file name, scores unnamed matches lower, and respects limit', () => {
  const hash = 'c'.repeat(64);
  withTempDb((db, ds) => {
    addIntel(db, 't1', { value: hash, note: 'tool' });
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.6', dst_ip: '203.0.113.50', file_hash: hash, file_name: 'tool.bin' });
    insertEvent(db, ds, { ts: 1500, src_ip: '10.0.0.6', dst_ip: '203.0.113.51', file_hash: hash, file_name: 'tool.bin' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.0.7', dst_ip: '203.0.113.50', file_hash: hash });
    insertEvent(db, ds, { ts: 3000, src_ip: '10.0.0.6', dst_ip: '203.0.113.50', file_hash: hash, file_name: 'other.bin' });
    const all = huntFileIntel(db, 't1', ds, {});
    assert.equal(all.length, 3);
    const named = all.find((f) => f.src_ip === '10.0.0.6' && f.file_name === 'tool.bin');
    assert.ok(named);
    assert.equal(named.flows, 2);
    const unnamed = all.find((f) => f.src_ip === '10.0.0.7');
    assert.ok(unnamed);
    assert.equal(unnamed.subject, hash);
    assert.equal(unnamed.score, 85);
    assert.match(unnamed.detail, /unnamed file/);
    assert.equal(huntFileIntel(db, 't1', ds, { limit: 1 }).length, 1);
  });
});

test('tls-anomaly flags invalid cert and SNI mismatch on external TLS flows', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.99', dst_host: 'bad.example', tls_validation: 'invalid', tls_sni_match: 0, tls_version: 'TLSv12', tls_cert_issuer: 'CN=Self', tls_cert_subject: 'CN=bad.example', tls_ja3: 'abc', tls_ja3s: 'def' });
    insertEvent(db, ds, { ts: 2000, src_ip: '10.0.0.66', dst_ip: '203.0.113.99', dst_host: 'bad.example', tls_validation: 'invalid', tls_sni_match: 0, tls_version: 'TLSv12', tls_cert_issuer: 'CN=Self', tls_cert_subject: 'CN=bad.example', tls_ja3: 'abc', tls_ja3s: 'def' });
    const findings = huntTlsAnomaly(db, ds, {});
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.hunt, 'tls-anomaly');
    assert.equal(f.subject, '10.0.0.66 -> bad.example');
    assert.equal(f.src_ip, '10.0.0.66');
    assert.equal(f.dst_ip, '203.0.113.99');
    assert.equal(f.dst_host, 'bad.example');
    assert.deepEqual(f.flags, ['invalid-cert', 'sni-mismatch']);
    assert.equal(f.flows, 2);
    assert.deepEqual(f.validations, ['invalid']);
    assert.deepEqual(f.versions, ['TLSv12']);
    assert.deepEqual(f.issuers, ['CN=Self']);
    assert.deepEqual(f.subjects, ['CN=bad.example']);
    assert.deepEqual(f.ja3, ['abc']);
    assert.deepEqual(f.ja3s, ['def']);
    assert.equal(f.score, 85);
    assert.match(f.detail, /invalid-cert \+ sni-mismatch/);
    assert.match(f.detail, /validation invalid; TLSv12/);
  });
});

test('tls-anomaly ignores valid external endpoints and internal destinations, and scores sni mismatch and weak versions', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.20', dst_host: 'good.example', tls_validation: 'ok', tls_sni_match: 1, tls_version: 'TLSv13' });
    insertEvent(db, ds, { ts: 1100, src_ip: '10.0.0.5', dst_ip: '10.0.0.20', dst_host: 'internal.local', tls_validation: 'invalid', tls_sni_match: 0, tls_version: 'TLSv12' });
    insertEvent(db, ds, { ts: 1200, src_ip: '10.0.0.6', dst_ip: '203.0.113.21', dst_host: 'sni.example', tls_validation: 'ok', tls_sni_match: 0, tls_version: 'TLSv12' });
    insertEvent(db, ds, { ts: 1300, src_ip: '10.0.0.7', dst_ip: '203.0.113.22', dst_host: 'weak.example', tls_validation: 'expired', tls_sni_match: 1, tls_version: 'TLSv10' });
    insertEvent(db, ds, { ts: 1400, src_ip: '10.0.0.8', dst_ip: '203.0.113.23', dst_host: 'worse.example', tls_validation: 'invalid', tls_sni_match: 0, tls_version: 'SSLv3' });
    const findings = huntTlsAnomaly(db, ds, {});
    assert.equal(findings.length, 3);
    const sniOnly = findings.find((f) => f.dst_ip === '203.0.113.21');
    assert.ok(sniOnly);
    assert.deepEqual(sniOnly.flags, ['sni-mismatch']);
    assert.equal(sniOnly.score, 60);
    const invalidWeak = findings.find((f) => f.dst_ip === '203.0.113.22');
    assert.ok(invalidWeak);
    assert.deepEqual(invalidWeak.flags, ['invalid-cert']);
    assert.equal(invalidWeak.score, 75);
    const bothWeak = findings.find((f) => f.dst_ip === '203.0.113.23');
    assert.ok(bothWeak);
    assert.equal(bothWeak.score, 90);
    assert.equal(huntTlsAnomaly(db, ds, { limit: 1 })[0].dst_ip, '203.0.113.23');
  });
});

test('every network family hunt executes through huntPayload', async () => {
  await withTempDb(async (db, ds, dbPath) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, action: 'deny' });
    const ids = HUNT_CATALOG.filter((h) => h.family === 'network').map((h) => h.id);
    assert.ok(ids.includes('deny-spike'));
    assert.ok(ids.includes('exfil-app'));
    assert.ok(ids.includes('policy-anomaly'));
    assert.ok(ids.includes('smb-lateral'));
    assert.ok(ids.includes('network-auth'));
    for (const id of ids) {
      const payload = await executeHunt(db, dbPath, 't1', new URLSearchParams({ hunt: id, label: 'events1', limit: '5' }));
      assert.ok(payload && typeof payload === 'object' && Array.isArray((payload as { findings?: unknown }).findings), `${id} returns findings array`);
    }
  });
});
