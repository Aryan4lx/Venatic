import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { huntDdnsC2, huntResponseOutlier, huntPcr, huntIngress, huntRareUri, huntDga, huntAuthBrute, huntFastFlux, huntDnsTunnel } from '../hunts.js';
import { openDb, createDataset } from '../store.js';

// Bianco ThreatHunting Project adoptions: #7 dynamic-DNS C2, #12 response-size
// outliers, #1 PCR (pushed-connection-remote). Sanitized fixtures per privacy rule.

function withTempDb(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-bianco-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const ds = createDataset(db, 't1', 'events1', 'events').id;
    fn(db, ds);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

type EvRow = Partial<{
  ts: number; src_ip: string; dst_ip: string; dst_port: number; proto: string;
  rcode: string; qtype: string; dst_host: string; method: string; uri: string;
  status: number; bytes_sent: number; bytes_recv: number; dns_answers: string[];
}>;

const insertEvent = (db: DatabaseSync, datasetId: number, row: EvRow): void => {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, proto, rcode, qtype, dst_host, method, uri, status, bytes_sent, bytes_recv, dns_answers) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(
    datasetId,
    row.ts ?? null, row.src_ip ?? null, row.dst_ip ?? null, row.dst_port ?? null, row.proto ?? null,
    row.rcode ?? null, row.qtype ?? null, row.dst_host ?? null, row.method ?? null, row.uri ?? null,
    row.status ?? null, row.bytes_sent ?? null, row.bytes_recv ?? null,
    row.dns_answers ? JSON.stringify(row.dns_answers) : null,
  );
};

const dnsQuery = (db: DatabaseSync, ds: number, row: { ts: number; src: string; q: string; qtype?: string; rcode?: string; answers?: string[] }) =>
  insertEvent(db, ds, { ts: row.ts, src_ip: row.src, dst_ip: '198.51.100.53', dst_port: 53, proto: 'udp', dst_host: row.q, qtype: row.qtype ?? 'A', rcode: row.rcode ?? '0', dns_answers: row.answers });

const httpGet = (db: DatabaseSync, ds: number, row: { ts: number; src: string; host: string; uri: string; status: number; recv: number }) =>
  insertEvent(db, ds, { ts: row.ts, src_ip: row.src, dst_ip: '10.0.1.20', dst_port: 80, proto: 'tcp', dst_host: row.host, method: 'GET', uri: row.uri, status: row.status, bytes_recv: row.recv, bytes_sent: 500 });

// ---------- A4: #21 external remote-services ingress (conn-level) ----------

const conn = (db: DatabaseSync, ds: number, row: { ts: number; src: string; dst: string; port: number; sent?: number; recv?: number }) =>
  insertEvent(db, ds, { ts: row.ts, src_ip: row.src, dst_ip: row.dst, dst_port: row.port, proto: 'tcp', bytes_sent: row.sent ?? 1000, bytes_recv: row.recv ?? 5000 });

test('ingress: external src reaching internal remote-management ports is flagged', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 3; i++) conn(db, ds, { ts: 1000 + i, src: '203.0.113.50', dst: '10.0.1.20', port: 3389 });
    for (let i = 0; i < 2; i++) conn(db, ds, { ts: 2000 + i, src: '203.0.113.50', dst: '10.0.1.21', port: 22 });
    conn(db, ds, { ts: 1500, src: '10.0.0.5', dst: '10.0.1.20', port: 3389 }); // internal lateral, not ingress
    const r = huntIngress(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].src_ip, '203.0.113.50');
    assert.equal(r[0].dsts, 2);
    assert.equal(r[0].conns, 5);
    assert.deepEqual(r[0].ports, [22, 3389]);
    assert.ok(r[0].score >= 50);
    assert.ok(r[0].detail.includes('T1133'));
  });
});

test('ingress: internal and outbound traffic never fires', () => {
  withTempDb((db, ds) => {
    conn(db, ds, { ts: 1000, src: '10.0.0.5', dst: '198.51.100.9', port: 3389 }); // internal -> external
    conn(db, ds, { ts: 1001, src: '10.0.0.5', dst: '10.0.1.20', port: 22 }); // internal -> internal
    assert.equal(huntIngress(db, ds).length, 0);
  });
});

test('ingress: ordinary external web traffic is ignored', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 4; i++) conn(db, ds, { ts: 1000 + i, src: '203.0.113.51', dst: '10.0.1.20', port: i % 2 ? 443 : 80 });
    assert.equal(huntIngress(db, ds).length, 0);
  });
});

// ---------- A5: #10 rare-URI stack counting ----------

test('rare-uri: one-off sensitive URI is flagged, static assets are not', () => {
  withTempDb((db, ds) => {
    httpGet(db, ds, { ts: 1000, src: '10.0.0.5', host: 'intranet.example', uri: '/admin/backup.zip', status: 200, recv: 3000 });
    httpGet(db, ds, { ts: 1001, src: '10.0.0.5', host: 'intranet.example', uri: '/assets/app.9f2c1.js', status: 200, recv: 800 });
    for (let i = 0; i < 15; i++) httpGet(db, ds, { ts: 2000 + i, src: `10.0.0.${i % 5}`, host: 'intranet.example', uri: '/app/report.php', status: 200, recv: 2500 });
    const r = huntRareUri(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].uri, '/admin/backup.zip');
    assert.equal(r[0].sensitive, true);
    assert.ok(r[0].detail.includes('T1190'));
  });
});

test('rare-uri: frequently requested URIs and multi-source URIs stay quiet', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 20; i++) httpGet(db, ds, { ts: 1000 + i, src: `10.0.0.${i % 4}`, host: 'intranet.example', uri: '/app/list.php', status: 200, recv: 2500 });
    httpGet(db, ds, { ts: 2000, src: '10.0.0.5', host: 'intranet.example', uri: '/about', status: 200, recv: 1200 });
    httpGet(db, ds, { ts: 2001, src: '10.0.0.6', host: 'intranet.example', uri: '/about', status: 200, recv: 1200 });
    assert.equal(huntRareUri(db, ds).length, 0);
  });
});

test('rare-uri: rareMax option widens the net', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 3; i++) httpGet(db, ds, { ts: 1000 + i, src: '10.0.0.5', host: 'intranet.example', uri: '/debug/trace.php', status: 200, recv: 900 });
    assert.equal(huntRareUri(db, ds).length, 0);
    assert.equal(huntRareUri(db, ds, { rareMax: 5 }).length, 1);
  });
});

// ---------- P2: per-src DNS hardening (DGA-shaped NXDOMAIN noise) ----------

test('dga: one src with many unique NXDOMAIN queries is flagged', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 60; i++) dnsQuery(db, ds, { ts: 1000 + i, src: '10.0.0.5', q: `rand${i}.example`, rcode: 'NXDOMAIN' });
    dnsQuery(db, ds, { ts: 2000, src: '10.0.0.6', q: 'normal.example' });
    const r = huntDga(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].src_ip, '10.0.0.5');
    assert.equal(r[0].queries, 60);
    assert.equal(r[0].nxDomains, 60);
    assert.ok(r[0].detail.includes('T1568.002'));
  });
});

test('dga: repeated names and low NXDOMAIN share stay quiet', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 60; i++) dnsQuery(db, ds, { ts: 1000 + i, src: '10.0.0.5', q: 'intranet.example' }); // repeated, no NXDOMAIN
    for (let i = 0; i < 60; i++) dnsQuery(db, ds, { ts: 2000 + i, src: '10.0.0.6', q: `host${i % 3}.corp.example`, rcode: i % 2 ? 'NXDOMAIN' : '0' }); // half NXDOMAIN, 3 unique
    assert.equal(huntDga(db, ds).length, 0);
  });
});

test('dga: below the query floor stays silent', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 10; i++) dnsQuery(db, ds, { ts: 1000 + i, src: '10.0.0.5', q: `x${i}.example`, rcode: 'NXDOMAIN' });
    assert.equal(huntDga(db, ds).length, 0);
    assert.equal(huntDga(db, ds, { minQueries: 5 }).length, 1);
  });
});

// ---------- P2: HTTP auth brute / spray ----------

test('auth-brute: failure-heavy src/host pair is flagged', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 20; i++) httpGet(db, ds, { ts: 1000 + i, src: '10.0.0.9', host: 'desktop-ex01.example', uri: '/api/login', status: 401, recv: 400 });
    httpGet(db, ds, { ts: 2000, src: '10.0.0.5', host: 'desktop-ex01.example', uri: '/app/report.php', status: 200, recv: 3000 });
    const r = huntAuthBrute(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].src, '10.0.0.9');
    assert.equal(r[0].host, 'desktop-ex01.example');
    assert.equal(r[0].failures, 20);
    assert.equal(r[0].successes, 0);
    assert.ok(r[0].detail.includes('T1110'));
  });
});

test('auth-brute: mixed success and occasional failures stay quiet', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 30; i++) httpGet(db, ds, { ts: 1000 + i, src: '10.0.0.5', host: 'desktop-ex01.example', uri: '/app/report.php', status: 200, recv: 3000 });
    httpGet(db, ds, { ts: 2000, src: '10.0.0.5', host: 'desktop-ex01.example', uri: '/admin', status: 403, recv: 300 });
    httpGet(db, ds, { ts: 2001, src: '10.0.0.6', host: 'desktop-ex01.example', uri: '/admin', status: 401, recv: 300 });
    assert.equal(huntAuthBrute(db, ds).length, 0);
  });
});

test('auth-brute: below the failure floor stays silent', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 5; i++) httpGet(db, ds, { ts: 1000 + i, src: '10.0.0.9', host: 'desktop-ex01.example', uri: '/api/login', status: 401, recv: 400 });
    assert.equal(huntAuthBrute(db, ds).length, 0);
    assert.equal(huntAuthBrute(db, ds, { minFailures: 3 }).length, 1);
  });
});

// ---------- #7 dynamic-DNS C2 ----------

test('ddns: low-source access to a dynamic-DNS domain is flagged', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 5; i++) dnsQuery(db, ds, { ts: 1000 + i * 600, src: '10.0.0.5', q: 'mybox.hopto.org' });
    dnsQuery(db, ds, { ts: 1001, src: '10.0.0.6', q: 'intranet.example' });
    const r = huntDdnsC2(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].domain, 'hopto.org');
    assert.ok(r[0].score >= 50);
    assert.ok(r[0].detail.includes('T1071.004'));
    assert.equal(r[0].srcs, 1);
  });
});

test('ddns: TXT queries score higher; many-source domains stay quiet', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 5; i++) dnsQuery(db, ds, { ts: 2000 + i, src: '10.0.0.5', q: 'evil.ddns.net', qtype: 'TXT' });
    for (let i = 0; i < 6; i++) dnsQuery(db, ds, { ts: 3000 + i, src: `10.0.1.${i}`, q: 'corp.duckdns.org' });
    const r = huntDdnsC2(db, ds);
    assert.equal(r.length, 1); // corp.duckdns.org: 6 unique srcs > default maxSrcs 3
    assert.equal(r[0].domain, 'ddns.net');
    assert.equal(r[0].txtShare, 1);
  });
});

test('ddns: custom suffix option is honored', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 5; i++) dnsQuery(db, ds, { ts: 1000 + i, src: '10.0.0.5', q: 'box.myfreenas.example' });
    assert.equal(huntDdnsC2(db, ds).length, 0);
    assert.equal(huntDdnsC2(db, ds, { suffixes: ['myfreenas.example'] }).length, 1);
  });
});

// ---------- #12 response-size outliers ----------

test('resp-outlier: one huge 200 on a known path is the large form (SQLi dump)', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 10; i++) httpGet(db, ds, { ts: 1000 + i * 30, src: '10.0.0.5', host: 'intranet.example', uri: '/app/index.php', status: 200, recv: 3000 });
    httpGet(db, ds, { ts: 1400, src: '10.0.0.7', host: 'intranet.example', uri: '/app/index.php?export=all', status: 200, recv: 20_000_000 });
    const r = huntResponseOutlier(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].form, 'large');
    assert.ok(r[0].uri.includes('export=all'));
    assert.ok(r[0].score >= 60);
    assert.ok(r[0].detail.includes('T1190'));
  });
});

test('resp-outlier: repeated errors far below the site median are the error form', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 30; i++) httpGet(db, ds, { ts: 1000 + i * 5, src: '10.0.0.9', host: 'intranet.example', uri: `/api/item.php?id=${i}`, status: 500, recv: 400 });
    for (let i = 0; i < 12; i++) httpGet(db, ds, { ts: 1200 + i * 5, src: '10.0.0.5', host: 'intranet.example', uri: '/app/index.php', status: 200, recv: 8000 });
    const r = huntResponseOutlier(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].form, 'error');
    assert.equal(r[0].srcs, 1);
    assert.ok(r[0].detail.includes('T1190'));
  });
});

test('resp-outlier: low-volume path stays silent', () => {
  withTempDb((db, ds) => {
    httpGet(db, ds, { ts: 1000, src: '10.0.0.5', host: 'intranet.example', uri: '/x.php', status: 200, recv: 100 });
    assert.equal(huntResponseOutlier(db, ds).length, 0);
  });
});

// ---------- #1 PCR ----------

test('pcr: upload-heavy host flagged network form; balanced host quiet', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 10; i++) insertEvent(db, ds, { ts: 1000 + i * 100, src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', bytes_sent: 5_000_000, bytes_recv: 10_000 });
    insertEvent(db, ds, { ts: 1500, src_ip: '10.0.0.5', dst_ip: '10.0.1.2', dst_port: 80, proto: 'tcp', bytes_sent: 5_000, bytes_recv: 400_000 });
    for (let i = 0; i < 5; i++) insertEvent(db, ds, { ts: 1000 + i * 100, src_ip: '10.0.0.6', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', bytes_sent: 100_000, bytes_recv: 100_000 });
    const r = huntPcr(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].host, '10.0.0.5');
    assert.ok(r[0].pcr > 0.5);
    assert.equal(r[0].form, 'network');
    assert.ok(r[0].detail.includes('T1041'));
  });
});

test('pcr: DNS-dominant host is flagged as the dns form', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 60; i++) dnsQuery(db, ds, { ts: 1000 + i * 20, src: '10.0.2.5', q: `beacon${i}.evil.example` });
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.2.5', dst_ip: '10.0.1.2', dst_port: 80, proto: 'tcp', bytes_sent: 100, bytes_recv: 50_000 });
    const r = huntPcr(db, ds);
    assert.equal(r.length, 1);
    assert.equal(r[0].form, 'dns');
    assert.ok(r[0].pcr > 0);
    assert.ok(r[0].detail.includes('T1048.003'));
  });
});

test('pcr: below the byte floor stays silent', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1000, src_ip: '10.0.0.5', dst_ip: '198.51.100.9', dst_port: 443, proto: 'tcp', bytes_sent: 5_000, bytes_recv: 10 });
    assert.equal(huntPcr(db, ds).length, 0);
  });
});

// ---------- fast-flux (T1568.001) + dnstunnel resolved-IP join ----------

test('fast-flux: churning answer sets flag, stable CDN sets stay quiet', () => {
  withTempDb((db, ds) => {
    let ts = 1_760_000_000_000;
    // flux: first half of lookups resolves to one pair, second half to a different pair
    for (let i = 0; i < 4; i++) dnsQuery(db, ds, { ts: (ts += 1000), src: '10.0.0.5', q: 'flux.evil-c2.net', answers: ['1.2.3.4', '5.6.7.8'] });
    for (let i = 0; i < 4; i++) dnsQuery(db, ds, { ts: (ts += 1000), src: '10.0.0.5', q: 'flux.evil-c2.net', answers: ['9.10.11.12', '13.14.15.16'] });
    // cdn: 4 stable IPs across all lookups - same distinct count, zero churn
    for (let i = 0; i < 8; i++) dnsQuery(db, ds, { ts: (ts += 1000), src: '10.0.0.9', q: 'cdn.example.com', answers: ['101.1.1.1', '102.2.2.2', '103.3.3.3', '104.4.4.4'] });
    const r = huntFastFlux(db, ds);
    const flux = r.find((f) => f.qname === 'flux.evil-c2.net');
    assert.ok(flux, 'flux qname must be flagged');
    assert.equal(flux.lookups, 8);
    assert.equal(flux.distinctIps, 4);
    assert.ok(!r.some((f) => f.qname === 'cdn.example.com'), 'stable cdn set must stay quiet');
  });
});

test('fast-flux: below the lookup floor stays silent', () => {
  withTempDb((db, ds) => {
    let ts = 1_760_000_000_000;
    for (let i = 0; i < 2; i++) dnsQuery(db, ds, { ts: (ts += 1000), src: '10.0.0.5', q: 'flux.evil-c2.net', answers: ['1.2.3.4', '5.6.7.8'] });
    for (let i = 0; i < 2; i++) dnsQuery(db, ds, { ts: (ts += 1000), src: '10.0.0.5', q: 'flux.evil-c2.net', answers: ['9.10.11.12', '13.14.15.16'] });
    assert.equal(huntFastFlux(db, ds).length, 0);
  });
});

test('dnstunnel: conns to resolved IPs boost the score and record the join', () => {
  withTempDb((db, ds) => {
    let ts = 1_760_000_000_000;
    let seed = 42;
    const next = (): number => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    for (let i = 0; i < 40; i++) {
      const label = Array.from({ length: 24 }, () => chars[Math.floor(next() * chars.length)]).join('');
      dnsQuery(db, ds, { ts: (ts += 1000), src: '10.0.0.5', q: `${label}.x7q9k2.evil-c2.net`, rcode: 'NOERROR', answers: ['6.6.6.6'] });
    }
    const before = huntDnsTunnel(db, ds, { minConns: 30 }).find((f) => f.base === 'evil-c2.net');
    assert.ok(before);
    assert.ok(!before.joinedConns, 'no conn traffic yet: no join recorded');
    const unboosted = before.score;
    for (let i = 0; i < 5; i++) insertEvent(db, ds, { ts: (ts += 1000), src_ip: '10.0.0.5', dst_ip: '6.6.6.6', dst_port: 443, proto: 'tcp' });
    const after = huntDnsTunnel(db, ds, { minConns: 30 }).find((f) => f.base === 'evil-c2.net');
    assert.ok(after);
    assert.equal(after.joinedConns, 5);
    assert.equal(after.resolvedIps, 1);
    assert.ok(after.score > unboosted, `join must boost score (${after.score} vs ${unboosted})`);
  });
});
