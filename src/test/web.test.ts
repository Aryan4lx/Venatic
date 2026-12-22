import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync, readdirSync, readFileSync, existsSync, mkdirSync, utimesSync, openSync, ftruncateSync, closeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, deleteDataset, HostWriter, EventWriter, refreshRowCount } from '../store.js';
import { eventsCsv, EVENT_CSV_COLUMNS, type EventRow } from '../events.js';
import { installShutdownHandlers, startServe, sweepStaleStage, callLlm, briefingEndpointAllowed, normalizeLlmEndpoint } from '../web/server.js';
import { HUNT_CATALOG, HUNT_NAMES } from '../huntcatalog.js';
import { addIntel } from '../intel.js';

// fixture db: one tenant with two dns datasets and one events dataset
const dir = mkdtempSync(join(tmpdir(), 'th-web-'));
const dbPath = join(dir, 'web.db');
const db = openDb(dbPath);

const week1 = createDataset(db, 'acme', 'week1');
const w1 = new HostWriter(db, week1.id);
for (const [h, c] of [['alpha.com', 10], ['beta.com', 5]] as [string, number][]) w1.add(h, c);
w1.flush();
refreshRowCount(db, week1.id);

const week2 = createDataset(db, 'acme', 'week2');
const w2 = new HostWriter(db, week2.id);
for (const [h, c] of [['alpha.com', 30], ['new-c2.evil.net', 99]] as [string, number][]) w2.add(h, c);
w2.flush();
refreshRowCount(db, week2.id);

const ev = createDataset(db, 'acme', 'zeek-test', 'events');
const ew = new EventWriter(db, ev.id);
// a 45-connection beacon at 60s intervals (enough for a high score) + one 2h connection
const start = Date.parse('2026-10-31T10:00:00Z');
for (let i = 0; i < 45; i++) {
  ew.add({ ts: start + i * 60000 + (i % 2) * 500, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
}
ew.add({ ts: start, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 22, proto: 'tcp', duration_ms: 7200000, bytes_sent: 1, bytes_recv: 1 });
ew.flush();

// ml training needs >= 30 hosts with source IPs - dedicated tenant for that test
const mlEv = createDataset(db, 'ml-gui', 'ml-events', 'events');
const mlw = new EventWriter(db, mlEv.id);
for (let i = 0; i < 30; i++) {
  mlw.add({ ts: start + i * 60000, src_ip: `10.1.0.${i + 1}`, dst_ip: '10.1.9.1', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
}
mlw.flush();

// deterministic tenant for the profile/baseline endpoints: two events windows
const prof1 = createDataset(db, 'prof-test', 'prof-w1', 'events');
const p1 = new EventWriter(db, prof1.id);
p1.add({ ts: 1000, src_ip: '10.5.0.5', dst_ip: '10.5.0.2', dst_port: 445, proto: 'tcp' });
p1.add({ ts: 1500, src_ip: '10.5.0.6', dst_ip: '10.5.0.2', dst_port: 445, proto: 'tcp' });
p1.flush();
const prof2 = createDataset(db, 'prof-test', 'prof-w2', 'events');
const p2 = new EventWriter(db, prof2.id);
p2.add({ ts: 2000, src_ip: '10.5.0.5', dst_ip: '10.5.0.2', dst_port: 445, proto: 'tcp' });
p2.add({ ts: 2500, src_ip: '10.5.0.5', dst_ip: '10.5.0.2', dst_port: 445, proto: 'tcp' });
p2.add({ ts: 2600, src_ip: '10.5.0.7', dst_ip: '10.5.0.9', dst_port: 80, proto: 'tcp', raw_line: 'type=traffic policyid=77 msg="custom raw token"' });
p2.flush();

const server = await startServe({ db: dbPath, port: 0, open: false });
const base = `http://127.0.0.1:${server.port}`;

async function getJson(path: string): Promise<{ status: number; body: any }> {
  const res = await fetch(base + path);
  return { status: res.status, body: await res.json() };
}

test('server serves the dashboard html and chart.js asset', async () => {
  const html = await (await fetch(`${base}/`)).text();
  assert.ok(html.includes('venatic'), 'app html served');
  assert.ok(html.includes('class="skip-link" href="#main"'), 'skip link present');
  assert.ok(html.includes('<main id="main" tabindex="-1">'), 'main landmark target present');
  assert.ok(html.includes('<div class="subnav-list" role="tablist">'), 'view tablist wrapped in navigation landmark');
  assert.ok(html.includes('<label class="lbl" for="diffFrom">baseline</label>'), 'diff select labelled');
  assert.ok(html.includes('id="volumeChart" role="img"'), 'volume chart has accessible fallback');
  const js = await fetch(`${base}/chart.umd.js`);
  assert.equal(js.status, 200);
  assert.match(js.headers.get('content-type') ?? '', /javascript/);
});

test('security headers and hashed CSP protect HTML and API responses', async () => {
  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(page.headers.get('x-frame-options'), 'DENY');
  assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
  const html = await page.text();
  const csp = page.headers.get('content-security-policy') ?? '';
  const inline = [...html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter((m) => !/\bsrc\s*=/i.test(m[1]))
    .map((m) => m[2]);
  assert.equal(inline.length, 1, 'one inline script to hash');
  const { createHash } = await import('node:crypto');
  const hash = createHash('sha256').update(inline[0].replace(/\r\n?/g, '\n'), 'utf8').digest('base64');
  assert.ok(csp.includes(`'sha256-${hash}'`), 'CSP carries the inline script hash');
  assert.match(csp, /script-src 'self' 'sha256-/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /object-src 'none'/);
  const api = await fetch(`${base}/api/tenants`);
  assert.equal(api.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(api.headers.get('x-frame-options'), 'DENY');
  assert.equal(api.headers.get('referrer-policy'), 'no-referrer');
  assert.match(api.headers.get('content-security-policy') ?? '', /default-src 'none'/);
});

test('writes reject foreign origins, other localhost ports and same-site metadata', async () => {
  const statusFor = async (headers: Record<string, string>): Promise<number> => {
    const res = await fetch(`${base}/api/import-sample`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: '{}',
    });
    return res.status;
  };
  assert.equal(await statusFor({ origin: 'http://evil.example' }), 403);
  assert.equal(await statusFor({ origin: 'http://127.0.0.1:9' }), 403);
  assert.equal(await statusFor({ origin: 'null' }), 403);
  assert.equal(await statusFor({ 'sec-fetch-site': 'same-site', origin: `http://localhost:${server.port}` }), 403);
  // same-origin passes the guard and reaches the handler (which rejects the missing tenant)
  assert.equal(await statusFor({ origin: `http://127.0.0.1:${server.port}`, 'sec-fetch-site': 'same-origin' }), 400);
});

test('JSON request bodies over the cap are rejected with 413', async () => {
  const body = JSON.stringify({ tenant: 'acme', pad: 'x'.repeat(2 * 1024 * 1024) });
  const res = await fetch(`${base}/api/import`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
  });
  assert.equal(res.status, 413);
  assert.equal((await res.json() as { code?: string }).code, 'payload_too_large');
  const invalid = await fetch(`${base}/api/import`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{bad',
  });
  assert.equal(invalid.status, 400);
});

test('streamed JSON bodies over the cap are rejected without a Content-Length', async () => {
  const enc = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(enc.encode('{"tenant":"acme","pad":"'));
      c.enqueue(enc.encode('x'.repeat(2 * 1024 * 1024)));
      c.enqueue(enc.encode('"}'));
      c.close();
    },
  });
  const res = await fetch(`${base}/api/import`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: stream,
    duplex: 'half',
  } as RequestInit);
  assert.equal(res.status, 413);
  assert.equal((await res.json() as { code?: string }).code, 'payload_too_large');
});

test('inventory import rejects directories and oversized files', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'th-inv-cap-'));
  const big = join(tmp, 'big.xlsx');
  const fd = openSync(big, 'w');
  ftruncateSync(fd, 50 * 1024 * 1024 + 1);
  closeSync(fd);
  try {
    const over = await postJson('/api/import-inventory', { tenant: 'acme', path: big });
    assert.equal(over.status, 413);
    assert.match(over.body.error, /50 MB/);
    const dirRes = await postJson('/api/import-inventory', { tenant: 'acme', path: tmp });
    assert.equal(dirRes.status, 400);
    assert.match(dirRes.body.error, /regular file/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('stage rejects control characters in names', async () => {
  const s = await postRaw('/api/stage?name=bad%00.log', 'x');
  assert.equal(s.status, 400);
  assert.match(s.body.error, /control characters/);
});

test('GET /api/tenants lists tenants with distinct host counts from events', async () => {
  const { body } = await getJson('/api/tenants');
  assert.deepEqual(body, [
    { tenant: 'acme', datasets: 3, hosts: 4 }, // 10.0.0.5, 10.0.0.9, 10.0.0.2, 203.0.113.66 - dns rows are not hosts
    { tenant: 'ml-gui', datasets: 1, hosts: 31 },
    { tenant: 'prof-test', datasets: 2, hosts: 5 },
  ]);
});

test('GET /api/datasets filters by tenant', async () => {
  const { body } = await getJson('/api/datasets?tenant=acme');
  assert.equal(body.length, 3);
  assert.ok(body.every((d: any) => d.tenant === 'acme'));
  const { body: none } = await getJson('/api/datasets?tenant=nope');
  assert.deepEqual(none, []);
});

test('POST /api/datasets/delete removes a dataset and validates input', async () => {
  const extra = createDataset(db, 'del-test', 'doomed');
  const ew = new HostWriter(db, extra.id);
  ew.add('x.test', 1);
  ew.flush();
  refreshRowCount(db, extra.id);
  assert.equal((await postJson('/api/datasets/delete', { tenant: 'del-test' })).status, 400);
  assert.match((await postJson('/api/datasets/delete', { tenant: ' ', label: 'doomed' })).body.error, /tenant is required/);
  const wrongScope = await postJson('/api/datasets/delete', { tenant: 'acme', label: 'doomed' });
  assert.equal(wrongScope.status, 400);
  assert.match(wrongScope.body.error, /no dataset 'doomed' for tenant 'acme'/);
  const del = await postJson('/api/datasets/delete', { tenant: 'del-test', label: 'doomed' });
  assert.equal(del.status, 200);
  assert.deepEqual({ ok: del.body.ok, label: del.body.label, kind: del.body.kind, rows: del.body.rows }, { ok: true, label: 'doomed', kind: 'dns', rows: 1 });
  assert.deepEqual((await getJson('/api/datasets?tenant=del-test')).body, []);
  assert.ok(!(await getJson('/api/tenants')).body.some((t: any) => t.tenant === 'del-test'));
  const again = await postJson('/api/datasets/delete', { tenant: 'del-test', label: 'doomed' });
  assert.equal(again.status, 400);
});

test('GET /api/diff returns counts and sorted sections', async () => {
  const { status, body } = await getJson('/api/diff?tenant=acme&from=week1&to=week2');
  assert.equal(status, 200);
  assert.deepEqual(body.counts, { added: 1, removed: 1, changed: 1, unchanged: 0 });
  assert.equal(body.added[0].hostname, 'new-c2.evil.net');
  assert.equal(body.added[0].count, 99);
  assert.equal(body.removed[0].hostname, 'beta.com');
  assert.equal(body.changed[0].hostname, 'alpha.com');
  assert.deepEqual([body.changed[0].oldCount, body.changed[0].newCount, body.changed[0].delta], [10, 30, 20]);
  assert.equal(body.baseline.label, 'week1');
  assert.equal(body.incoming.label, 'week2');
  assert.equal(body.limit, 100);
  assert.equal(body.offset, 0);
  const next = await getJson('/api/diff?tenant=acme&from=week1&to=week2&limit=1&offset=1');
  assert.equal(next.status, 200);
  assert.deepEqual(next.body.counts, body.counts);
  assert.equal(next.body.limit, 1);
  assert.equal(next.body.offset, 1);
  assert.deepEqual([next.body.added.length, next.body.removed.length, next.body.changed.length], [0, 0, 0]);
  for (const bad of ['limit=0', 'limit=501', 'limit=abc', 'offset=-1', 'offset=abc']) {
    const res = await getJson(`/api/diff?tenant=acme&from=week1&to=week2&${bad}`);
    assert.equal(res.status, 400, bad);
  }
});

test('GET /api/diff errors are clean 400s', async () => {
  const r1 = await getJson('/api/diff?tenant=acme&from=missing&to=week2');
  assert.equal(r1.status, 400);
  assert.match(r1.body.error, /no dataset 'missing'/);
  const r2 = await getJson('/api/diff');
  assert.equal(r2.status, 400);
  assert.match(r2.body.error, /tenant is required/);
});

test('GET /api/diff-csv streams the full diff as spreadsheet-safe CSV', async () => {
  const res = await fetch(`${base}/api/diff-csv?tenant=acme&from=week1&to=week2`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') ?? '', /text\/csv/);
  assert.match(res.headers.get('content-disposition') ?? '', /attachment; filename="venatic-week1-vs-week2\.csv"/);
  const raw = Buffer.from(await res.arrayBuffer());
  assert.deepEqual([...raw.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
  const text = raw.toString('utf8').replace(/^\uFEFF/, '');
  assert.ok(text.startsWith('type,hostname,count_baseline,count_incoming\r\n'));
  const lines = text.trimEnd().split('\r\n');
  assert.deepEqual(lines.slice(1).sort(), [
    'changed,alpha.com,10,30',
    'new,new-c2.evil.net,,99',
    'removed,beta.com,5,',
  ].sort());
  const mixed = await fetch(`${base}/api/diff-csv?tenant=acme&from=week1&to=zeek-test`);
  assert.equal(mixed.status, 400);
  assert.match((await mixed.json()).error, /cannot diff/);
});

test('GET /api/diff supports events datasets by destination', async () => {
  const { status, body } = await getJson('/api/diff?tenant=prof-test&from=prof-w1&to=prof-w2');
  assert.equal(status, 200);
  assert.equal(body.kind, 'events');
  assert.deepEqual(body.counts, { added: 1, removed: 0, changed: 0, unchanged: 1 });
  assert.equal(body.added[0].hostname, '10.5.0.9');
  assert.equal(body.added[0].count, 1);
  const dflt = await getJson('/api/diff?tenant=prof-test&from=prof-w1');
  assert.equal(dflt.status, 200);
  assert.equal(dflt.body.incoming.label, 'prof-w2');
});

test('GET /api/diff rejects mixed DNS/events kinds and non-diffable datasets', async () => {
  const mixed = await getJson('/api/diff?tenant=acme&from=week1&to=zeek-test');
  assert.equal(mixed.status, 400);
  assert.match(mixed.body.error, /cannot diff 'week1' \(dns\) against 'zeek-test' \(events\)/);
  const za = createDataset(db, 'za-test', 'zeek-assets', 'zeek-assets');
  try {
    const bad = await getJson('/api/diff?tenant=za-test&from=zeek-assets');
    assert.equal(bad.status, 400);
    assert.match(bad.body.error, /only dns baselines and events datasets can be diffed/);
  } finally {
    deleteDataset(db, za.id);
  }
});

test('GET /api/hunt runs each hunt and resolves latest events dataset', async () => {
  const beacon = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
  assert.equal(beacon.status, 200);
  assert.equal(beacon.body.dataset.label, 'zeek-test');
  assert.ok(beacon.body.findings.length >= 1, 'planted beacon found');
  const b = beacon.body.findings[0];
  assert.equal(b.dst_ip, '203.0.113.66');
  assert.ok(b.cv < 0.01);
  assert.ok(b.score >= 70);

  const longs = await getJson('/api/hunt?tenant=acme&hunt=long-conns');
  assert.equal(longs.body.findings.length, 1);
  assert.equal(longs.body.findings[0].durationMs, 7200000);

  const volume = await getJson('/api/hunt?tenant=acme&hunt=volume');
  const hog = volume.body.findings[0];
  assert.equal(hog.ip, '10.0.0.5');
  assert.equal(hog.medianRatio, 1); // median across 2 hosts is the hog itself

  const dns = await getJson('/api/hunt?tenant=acme&hunt=dnstunnel');
  assert.deepEqual(dns.body.findings, []); // no dns events planted

  const bad = await getJson('/api/hunt?tenant=acme&hunt=nonsense');
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /unknown hunt/);
});

test('GET /api/hunt runs deny-spike over network event filters', async () => {
  const denyDs = createDataset(db, 'deny-test', 'deny-events', 'events');
  const dw = new EventWriter(db, denyDs.id);
  for (let i = 0; i < 25; i++) {
    dw.add({ ts: 10_000 + i * 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.50', dst_port: 20 + (i % 10), proto: 'tcp', action: 'deny' });
  }
  for (let i = 0; i < 25; i++) {
    dw.add({ ts: 20_000 + i * 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, proto: 'tcp', action: 'allow' });
  }
  dw.flush();
  try {
    const res = await getJson('/api/hunt?tenant=deny-test&hunt=deny-spike&label=deny-events');
    assert.equal(res.status, 200);
    assert.equal(res.body.findings.length, 1);
    assert.equal(res.body.findings[0].src_ip, '10.0.0.66');
    assert.equal(res.body.findings[0].denies, 25);
    assert.equal(res.body.findings[0].distinctPorts, 10);
  } finally {
    deleteDataset(db, denyDs.id);
  }
});

test('GET /api/hunt runs policy-anomaly across tenant events datasets', async () => {
  const prev = createDataset(db, 'policy-test', 'prev', 'events');
  const pw = new EventWriter(db, prev.id);
  pw.add({ ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.50', dst_port: 443, proto: 'tcp', action: 'allow', rule_id: '1', rule_name: 'allow-web', src_zone: 'inside', dst_zone: 'outside' });
  pw.flush();
  const cur = createDataset(db, 'policy-test', 'cur', 'events');
  const cw = new EventWriter(db, cur.id);
  cw.add({ ts: 2000, src_ip: '10.0.0.5', dst_ip: '203.0.113.51', dst_port: 443, proto: 'tcp', action: 'allow', rule_id: '1', rule_name: 'allow-web', src_zone: 'inside', dst_zone: 'outside' });
  cw.add({ ts: 3000, src_ip: '10.0.0.66', dst_ip: '203.0.113.52', dst_port: 8443, proto: 'tcp', action: 'allow', rule_id: '77', rule_name: 'secret-egress', src_zone: 'inside', dst_zone: 'outside' });
  cw.flush();
  try {
    const res = await getJson('/api/hunt?tenant=policy-test&hunt=policy-anomaly&label=cur');
    assert.equal(res.status, 200);
    assert.equal(res.body.findings.length, 1);
    assert.equal(res.body.findings[0].subject, 'secret-egress');
    assert.equal(res.body.findings[0].isNew, true);
  } finally {
    deleteDataset(db, cur.id);
    deleteDataset(db, prev.id);
  }
});

test('GET /api/hunt runs smb-lateral on internal SMB fan-out', async () => {
  const ds = createDataset(db, 'smb-test', 'smb1', 'events');
  const w = new EventWriter(db, ds.id);
  for (const dst of ['10.0.0.21', '10.0.0.22', '10.0.0.23']) {
    w.add({ ts: 1000, src_ip: '10.0.0.77', dst_ip: dst, dst_port: 445, proto: 'tcp', app: 'smb', action: 'allow' });
  }
  w.flush();
  try {
    const res = await getJson('/api/hunt?tenant=smb-test&hunt=smb-lateral&label=smb1');
    assert.equal(res.status, 200);
    assert.equal(res.body.findings.length, 1);
    assert.equal(res.body.findings[0].src_ip, '10.0.0.77');
    assert.equal(res.body.findings[0].distinctDsts, 3);
  } finally {
    deleteDataset(db, ds.id);
  }
});

test('GET /api/hunt runs network-auth on Kerberos/NTLM failure bursts', async () => {
  const ds = createDataset(db, 'auth-test', 'auth1', 'events');
  const w = new EventWriter(db, ds.id);
  for (let i = 0; i < 12; i++) {
    w.add({ ts: 1000 + i, src_ip: '10.0.0.88', dst_ip: i % 2 ? '10.0.0.20' : '10.0.0.21', dst_port: 88, proto: 'udp', app: 'kerberos', auth_result: 'fail', user_name: 'jsmith', error_msg: 'KDC_ERR_PREAUTH_FAILED' });
  }
  w.flush();
  try {
    const res = await getJson('/api/hunt?tenant=auth-test&hunt=network-auth&label=auth1');
    assert.equal(res.status, 200);
    assert.equal(res.body.findings.length, 1);
    assert.equal(res.body.findings[0].subject, '10.0.0.88 jsmith');
    assert.equal(res.body.findings[0].fails, 12);
  } finally {
    deleteDataset(db, ds.id);
  }
});

test('GET /api/hunt runs file-intel against SHA-256 indicators', async () => {
  const hash = 'd'.repeat(64);
  const ds = createDataset(db, 'fileintel-test', 'fi1', 'events');
  addIntel(db, 'fileintel-test', { value: hash, note: 'known dropper' });
  const w = new EventWriter(db, ds.id);
  w.add({ ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.50', dst_port: 443, proto: 'tcp', action: 'allow', file_hash: hash, file_name: 'dropper.exe' });
  w.flush();
  try {
    const res = await getJson('/api/hunt?tenant=fileintel-test&hunt=file-intel&label=fi1');
    assert.equal(res.status, 200);
    assert.equal(res.body.findings.length, 1);
    assert.equal(res.body.findings[0].subject, `dropper.exe (${hash.slice(0, 12)}...)`);
    assert.equal(res.body.findings[0].file_hash, hash);
    assert.equal(res.body.findings[0].flows, 1);
    assert.equal(res.body.findings[0].score, 90);
  } finally {
    deleteDataset(db, ds.id);
  }
});

test('GET /api/hunt runs tls-anomaly on invalid external certificates', async () => {
  const ds = createDataset(db, 'tls-test', 'tls1', 'events');
  const w = new EventWriter(db, ds.id);
  w.add({ ts: 1000, src_ip: '10.0.0.66', dst_ip: '203.0.113.99', dst_host: 'bad.example', dst_port: 443, proto: 'tcp', tls_validation: 'invalid', tls_sni_match: 0, tls_version: 'TLSv12' });
  w.flush();
  try {
    const res = await getJson('/api/hunt?tenant=tls-test&hunt=tls-anomaly&label=tls1');
    assert.equal(res.status, 200);
    assert.equal(res.body.findings.length, 1);
    assert.equal(res.body.findings[0].subject, '10.0.0.66 -> bad.example');
    assert.deepEqual(res.body.findings[0].flags, ['invalid-cert', 'sni-mismatch']);
    assert.equal(res.body.findings[0].score, 85);
  } finally {
    deleteDataset(db, ds.id);
  }
});

test('allow-list suppressions hide matching findings and are managed over the API', async () => {
  const before = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
  assert.equal(before.status, 200);
  assert.ok(before.body.findings.length >= 1, 'planted beacon present before suppression');
  assert.deepEqual((await getJson('/api/suppressions?tenant=acme')).body, []);

  const added = await postJson('/api/suppressions', { tenant: 'acme', hunt: 'beaconing', pattern: '203.0.113.66', note: 'known test fixture' });
  assert.equal(added.status, 200);
  assert.equal(added.body.rule.hunt, 'beaconing');
  assert.equal(added.body.rule.pattern, '203.0.113.66');
  const id = added.body.rule.id;
  try {
    const dup = await postJson('/api/suppressions', { tenant: 'acme', hunt: 'beaconing', pattern: '203.0.113.66' });
    assert.equal(dup.status, 400);
    assert.match(dup.body.error, /already covers/);
    const blank = await postJson('/api/suppressions', { tenant: 'acme', pattern: '   ' });
    assert.equal(blank.status, 400);

    const after = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    assert.equal(after.status, 200);
    assert.deepEqual(after.body.findings, []);
    assert.equal(after.body.suppressed, 1);
    assert.deepEqual(after.body.ruleImpact.suppressions, { [id]: 1 });

    const ens = await getJson('/api/hunt?tenant=acme&hunt=ensemble');
    assert.equal(ens.status, 200);
    assert.ok(ens.body.suppressed >= 1);
    assert.ok(ens.body.ruleImpact.suppressions[id] >= 1);
    assert.ok(!ens.body.findings.rows.some((r: any) => r.hunt === 'beaconing' && String(r.subject).includes('203.0.113.66')));

    const list = await getJson('/api/suppressions?tenant=acme');
    assert.equal(list.body.length, 1);
    assert.equal(list.body[0].pattern, '203.0.113.66');
    assert.deepEqual((await getJson('/api/suppressions?tenant=ml-gui')).body, []);

    const del = await postJson('/api/suppressions/delete', { tenant: 'acme', id });
    assert.equal(del.status, 200);
    const restored = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    assert.ok(restored.body.findings.length >= 1);
    assert.equal(restored.body.suppressed, undefined);
  } finally {
    await postJson('/api/suppressions/delete', { tenant: 'acme', id }).catch(() => {});
  }
});

test('feedback adjusts finding scores and is managed over the API', async () => {
  const before = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
  assert.equal(before.status, 200);
  const base = before.body.findings[0];
  assert.equal(base.feedback, undefined);
  assert.deepEqual((await getJson('/api/feedback?tenant=acme')).body, []);

  const bad = await postJson('/api/feedback', { tenant: 'acme', pattern: '203.0.113.66', verdict: 'maybe' });
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /invalid verdict/);

  const added = await postJson('/api/feedback', { tenant: 'acme', hunt: 'beaconing', pattern: '203.0.113.66', verdict: 'confirmed', note: 'known C2 lab fixture' });
  assert.equal(added.status, 200);
  const id = added.body.rule.id;
  try {
    assert.equal(added.body.rule.hunt, 'beaconing');
    assert.equal(added.body.rule.verdict, 'confirmed');

    const list = await getJson('/api/feedback?tenant=acme');
    assert.equal(list.body.length, 1);
    assert.equal(list.body[0].note, 'known C2 lab fixture');
    assert.deepEqual((await getJson('/api/feedback?tenant=ml-gui')).body, []);

    const confirmed = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    const boosted = confirmed.body.findings[0];
    assert.ok(boosted.score >= base.score);
    assert.ok(boosted.score <= 100);
    assert.equal(boosted.baseScore, base.score);
    assert.equal(boosted.feedback, 'confirmed');
    assert.equal(boosted.feedbackPattern, '203.0.113.66');
    assert.deepEqual(confirmed.body.ruleImpact.feedback, { [id]: 1 });

    const ens = await getJson('/api/hunt?tenant=acme&hunt=ensemble');
    const ensRow = ens.body.findings.rows.find((r: any) => r.hunt === 'beaconing' && String(r.subject).includes('203.0.113.66'));
    assert.ok(ensRow, 'ensemble includes beacon row');
    assert.equal(ensRow.feedback, 'confirmed');
    assert.ok(ensRow.score >= ensRow.baseScore);
    assert.ok(ens.body.ruleImpact.feedback[id] >= 1);

    const followUp = await postJson('/api/feedback', { tenant: 'acme', hunt: 'beaconing', pattern: '203.0.113.66', verdict: 'needs-follow-up' });
    assert.equal(followUp.status, 200);
    assert.equal(followUp.body.rule.id, id);
    const followed = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    assert.equal(followed.body.findings[0].score, base.score);
    assert.equal(followed.body.findings[0].baseScore, base.score);
    assert.equal(followed.body.findings[0].feedback, 'needs-follow-up');

    const updated = await postJson('/api/feedback', { tenant: 'acme', hunt: 'beaconing', pattern: '203.0.113.66', verdict: 'false-positive' });
    assert.equal(updated.body.rule.id, id);
    assert.equal(updated.body.rule.note, 'known C2 lab fixture');
    const demoted = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    const low = demoted.body.findings[0];
    assert.equal(low.baseScore, base.score);
    assert.equal(low.score, Math.max(0, Math.round(base.score * 0.5)));
    assert.equal(low.feedback, 'false-positive');
    assert.equal((await getJson('/api/feedback?tenant=acme')).body.length, 1);

    const del = await postJson('/api/feedback/delete', { tenant: 'acme', id });
    assert.equal(del.status, 200);
    const restored = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    assert.equal(restored.body.findings[0].score, base.score);
    assert.equal(restored.body.findings[0].feedback, undefined);
  } finally {
    await postJson('/api/feedback/delete', { tenant: 'acme', id }).catch(() => {});
  }
});

test('severity thresholds hide low-scoring findings and are managed over the API', async () => {
  const before = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
  const beacon = before.body.findings[0];
  assert.ok(beacon.score >= 70);
  assert.deepEqual((await getJson('/api/thresholds?tenant=acme')).body, []);

  const set = await postJson('/api/thresholds', { tenant: 'acme', hunt: 'Beaconing', minScore: 100 });
  assert.equal(set.status, 200);
  assert.equal(set.body.threshold.hunt, 'beaconing');
  assert.equal(set.body.threshold.minScore, 100);
  try {
    const after = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    assert.equal(after.status, 200);
    assert.deepEqual(after.body.findings, []);
    assert.ok(after.body.belowThreshold >= 1);
    assert.deepEqual(after.body.ruleImpact.thresholds, { beaconing: after.body.belowThreshold });

    const ens = await getJson('/api/hunt?tenant=acme&hunt=ensemble');
    assert.equal(ens.status, 200);
    assert.ok(ens.body.belowThreshold >= 1);
    assert.ok(ens.body.ruleImpact.thresholds.beaconing >= 1);
    assert.ok(!ens.body.findings.rows.some((r: any) => r.hunt === 'beaconing'));
    assert.ok(ens.body.findings.total >= ens.body.findings.rows.length);
    const ensPage = await getJson('/api/hunt?tenant=acme&hunt=ensemble&limit=1&offset=1');
    assert.equal(ensPage.status, 200);
    assert.equal(ensPage.body.findings.total, ens.body.findings.total);
    assert.equal(ensPage.body.findings.limit, 1);
    assert.equal(ensPage.body.findings.offset, 1);
    assert.ok(ensPage.body.findings.rows.length <= 1);

    const otherHunt = await getJson('/api/hunt?tenant=acme&hunt=long-conns');
    assert.equal(otherHunt.body.findings.length, 1);
    assert.equal(otherHunt.body.belowThreshold, undefined);

    const invBefore = await getJson('/api/hunt?tenant=acme&hunt=inventory');
    const invCount = invBefore.body.findings.length;
    assert.ok(invCount >= 1);
    const invSet = await postJson('/api/thresholds', { tenant: 'acme', hunt: 'inventory', minScore: 100 });
    assert.equal(invSet.status, 200);
    const invAfter = await getJson('/api/hunt?tenant=acme&hunt=inventory');
    assert.deepEqual(invAfter.body.findings, []);
    assert.equal(invAfter.body.belowThreshold, invCount);
    assert.deepEqual(invAfter.body.ruleImpact.thresholds, { inventory: invCount });
    assert.equal(invAfter.body.summary.undeclared, 0);
    await postJson('/api/thresholds/delete', { tenant: 'acme', hunt: 'inventory' });

    const blank = await postJson('/api/thresholds', { tenant: 'acme', hunt: 'beaconing', minScore: 101 });
    assert.equal(blank.status, 400);
    assert.match(blank.body.error, /between 0 and 100/);
    const unscored = await postJson('/api/thresholds', { tenant: 'acme', hunt: 'volume', minScore: 50 });
    assert.equal(unscored.status, 400);
    assert.match(unscored.body.error, /no numeric score/);
    const missing = await postJson('/api/thresholds/delete', { tenant: 'acme', hunt: 'web' });
    assert.equal(missing.status, 400);
    assert.match(missing.body.error, /no threshold/);

    const list = await getJson('/api/thresholds?tenant=acme');
    assert.equal(list.body.length, 1);
    assert.equal(list.body[0].hunt, 'beaconing');
    assert.deepEqual((await getJson('/api/thresholds?tenant=ml-gui')).body, []);

    const del = await postJson('/api/thresholds/delete', { tenant: 'acme', hunt: 'beaconing' });
    assert.equal(del.status, 200);
    const restored = await getJson('/api/hunt?tenant=acme&hunt=beaconing&min-conns=20');
    assert.ok(restored.body.findings.length >= 1);
    assert.equal(restored.body.belowThreshold, undefined);
  } finally {
    await postJson('/api/thresholds/delete', { tenant: 'acme', hunt: 'beaconing' }).catch(() => {});
    await postJson('/api/thresholds/delete', { tenant: 'acme', hunt: 'inventory' }).catch(() => {});
  }
});

test('GET /api/inventory returns host rollup for latest events dataset', async () => {
  const { status, body } = await getJson('/api/inventory?tenant=acme');
  assert.equal(status, 200);
  assert.ok(Array.isArray(body), 'bare HostRow[] array');
  assert.equal(body.length, 4);
  const busy = body.find((h: any) => h.ip === '10.0.0.5');
  assert.equal(busy.conns, 45);
  assert.equal(busy.role, 'client'); // received :443 from 1 peer - fan-in rule keeps it a client
  const quiet = body.find((h: any) => h.ip === '10.0.0.9');
  assert.equal(quiet.role, 'unknown'); // single event
  assert.ok(busy.names === undefined || Array.isArray(busy.names));
});

test('GET /api/netmap returns edges and zone flows', async () => {
  const { status, body } = await getJson('/api/netmap?tenant=acme');
  assert.equal(status, 200);
  assert.equal(body.edges.length, 2);
  const top = body.edges[0]; // biggest edge first
  assert.equal(top.src_ip, '10.0.0.5');
  assert.equal(top.dst_ip, '203.0.113.66');
  assert.deepEqual(top.ports, [443]);
  assert.equal(top.conns, 45);
  assert.deepEqual(body.zoneFlows, []); // zeek fixture carries no interfaces
  const labeled = await getJson('/api/netmap?tenant=acme&label=zeek-test');
  assert.equal(labeled.status, 200);
});

test('netmap endpoints error with clean 400s', async () => {
  const r1 = await getJson('/api/inventory?tenant=nope');
  assert.equal(r1.status, 400);
  assert.match(r1.body.error, /no events dataset/);
  const r2 = await getJson('/api/netmap');
  assert.equal(r2.status, 400);
  assert.match(r2.body.error, /tenant is required/);
  const r3 = await getJson('/api/netmap?tenant=acme&label=missing');
  assert.equal(r3.status, 400);
  assert.match(r3.body.error, /no dataset 'missing'/);
  const r4 = await getJson('/api/netmap?tenant=acme&label=week1'); // dns baseline, not events
  assert.equal(r4.status, 400);
  assert.match(r4.body.error, /kind=dns/);
});

async function postJson(path: string, body: unknown, host?: string): Promise<{ status: number; body: any }> {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(host ? { host } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

async function waitJob(id: number, tenant: string, timeoutMs = 30000): Promise<any> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const { status, body } = await getJson(`/api/job?tenant=${encodeURIComponent(tenant)}&id=${id}`);
    if (status !== 200) throw new Error(`job ${id}: HTTP ${status} ${JSON.stringify(body)}`);
    if (body.status !== 'queued' && body.status !== 'running') return body;
    if (Date.now() > until) throw new Error(`job ${id} did not finish (last ${body.status} ${body.progress}%)`);
    await new Promise((r) => setTimeout(r, 40));
  }
}

const zeekFixture = join(import.meta.dirname, '..', '..', 'fixtures', 'zeek');

test('POST /api/import ingests a zeek directory', async () => {
  const r = await postJson('/api/import', { kind: 'zeek', path: zeekFixture, tenant: 'gui-test', label: 'gui-zeek' });
  assert.equal(r.status, 202);
  const job = await waitJob(r.body.job.id, 'gui-test');
  assert.equal(job.status, 'ok', job.error);
  const body = job.result;
  assert.equal(body.ok, true);
  assert.equal(body.label, 'gui-zeek');
  assert.ok(body.rows > 0);
  assert.match(body.summary[0], /imported \d+ events/);
  const listed = await getJson('/api/datasets?tenant=gui-test');
  assert.equal(listed.body.length, 1);
  assert.equal(listed.body[0].label, 'gui-zeek');
  assert.equal(listed.body[0].kind, 'events');
});

test('POST /api/import rejects duplicate label without replace', async () => {
  const r = await postJson('/api/import', { kind: 'zeek', path: zeekFixture, tenant: 'gui-test', label: 'gui-zeek' });
  assert.equal(r.status, 202);
  const dup = await waitJob(r.body.job.id, 'gui-test');
  assert.equal(dup.status, 'error');
  assert.match(dup.error, /already exists/);
  const ok = await postJson('/api/import', { kind: 'zeek', path: zeekFixture, tenant: 'gui-test', label: 'gui-zeek', replace: true });
  assert.equal(ok.status, 202);
  assert.equal((await waitJob(ok.body.job.id, 'gui-test')).status, 'ok');
});

test('POST /api/import errors are clean 400s', async () => {
  const badKind = await postJson('/api/import', { kind: 'tar', path: zeekFixture, tenant: 'gui-test' });
  assert.equal(badKind.status, 202);
  const badJob = await waitJob(badKind.body.job.id, 'gui-test');
  assert.equal(badJob.status, 'error');
  assert.match(badJob.error, /unknown ingest kind/);
  const noPath = await postJson('/api/import', { kind: 'zeek', tenant: 'gui-test' });
  assert.equal(noPath.status, 400);
  const missing = await postJson('/api/import', { kind: 'zeek', path: join(zeekFixture, 'nope'), tenant: 'gui-test' });
  assert.equal(missing.status, 202);
  const missJob = await waitJob(missing.body.job.id, 'gui-test');
  assert.equal(missJob.status, 'error');
  assert.ok(String(missJob.error).length > 0);
});

test('POST /api/ml-train trains on the tenant events dataset', async () => {
  const r = await postJson('/api/ml-train', { tenant: 'ml-gui', epochs: 2 });
  assert.equal(r.status, 202);
  const job = await waitJob(r.body.job.id, 'ml-gui');
  assert.equal(job.status, 'ok', job.error);
  const body = job.result;
  assert.equal(body.hosts, 30);
  assert.equal(body.epochs, 2);
  assert.equal(typeof body.finalLoss, 'number');
  const bad = await postJson('/api/ml-train', { tenant: 'gui-test', label: 'missing' });
  assert.equal(bad.status, 202);
  const badJob = await waitJob(bad.body.job.id, 'gui-test');
  assert.equal(badJob.status, 'error');
  assert.match(badJob.error, /no dataset 'missing'/);
  const coerced = await postJson('/api/ml-train', { tenant: 'ml-gui', epochs: '40' });
  assert.equal(coerced.status, 400);
  assert.match(coerced.body.error, /epochs must be an integer/);
});

test('cross-site host header is rejected', async () => {
  // undici fetch silently drops custom Host headers, so use a raw socket request
  const { request } = await import('node:http');
  const status: number = await new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port: server.port, method: 'POST', path: '/api/tenants', headers: { host: 'evil.example', 'content-type': 'application/json' } }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on('error', reject);
    req.end('{}');
  });
  assert.equal(status, 403);
});

test('GET /api/hunt supports the lateral hunt', async () => {
  const { status, body } = await getJson('/api/hunt?tenant=acme&hunt=lateral');
  assert.equal(status, 200);
  assert.ok(Array.isArray(body.findings));
});

test('GET /api/hunt supports the web hunt and rejects bad min-404', async () => {
  const { status, body } = await getJson('/api/hunt?tenant=acme&hunt=web');
  assert.equal(status, 200);
  assert.ok(Array.isArray(body.findings));
  const bad = await getJson('/api/hunt?tenant=acme&hunt=web&min-404=-3');
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /invalid min-404/);
});

test('GET /api/hunt supports the policy hunt', async () => {
  const { status, body } = await getJson('/api/hunt?tenant=prof-test&hunt=policy');
  assert.equal(status, 200);
  assert.ok(Array.isArray(body.findings));
  const bad = await getJson('/api/hunt?tenant=prof-test&hunt=policy&limit=abc');
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /invalid limit/);
});

test('GET /api/hunt supports the gaps hunt with new and vanished hosts', async () => {
  const { status, body } = await getJson('/api/hunt?tenant=prof-test&hunt=gaps');
  assert.equal(status, 200);
  assert.equal(body.from, 'prof-w1');
  assert.equal(body.to, 'prof-w2');
  assert.equal(body.findings.length, 3); // .7/.9 new in w2, .6 vanished from w1
  const reversed = await getJson('/api/hunt?tenant=prof-test&hunt=gaps&from=prof-w2&to=prof-w1');
  assert.equal(reversed.status, 200);
  assert.equal(reversed.body.from, 'prof-w2');
});

test('gaps hunt is honestly empty with a single events dataset', async () => {
  const { status, body } = await getJson('/api/hunt?tenant=ml-gui&hunt=gaps');
  assert.equal(status, 200);
  assert.deepEqual(body.findings, []);
  assert.match(body.note, /two events datasets/);
});

test('GET /api/profile summarizes tenant history', async () => {
  const r = await getJson('/api/profile?tenant=prof-test');
  assert.equal(r.status, 200);
  assert.equal(r.body.hosts, 5); // .5 .6 .2 .7 .9
  assert.equal(r.body.internal, 5);
  assert.equal(r.body.external, 0);
  assert.deepEqual(r.body.proxies, []);
  assert.equal(r.body.coverage['1'], 3);
  assert.equal(r.body.coverage['2'], 2);
  assert.equal(r.body.roles.client, 2); // .5 and .2 in the newest window
  const noTenant = await getJson('/api/profile');
  assert.equal(noTenant.status, 400);
  const empty = await getJson('/api/profile?tenant=ghost');
  assert.equal(empty.status, 200);
  assert.equal(empty.body.hosts, 0);
});

test('GET /api/host returns one host profile', async () => {
  const r = await getJson('/api/host?tenant=prof-test&ip=10.5.0.5');
  assert.equal(r.status, 200);
  assert.equal(r.body.ip, '10.5.0.5');
  assert.equal(r.body.peers, 1);
  assert.deepEqual(r.body.ports, [445]);
  assert.equal(r.body.datasetsSeen, 2);
  assert.equal(r.body.internal, true);
  const miss = await getJson('/api/host?tenant=prof-test&ip=10.9.9.9');
  assert.equal(miss.status, 404);
  const noIp = await getJson('/api/host?tenant=prof-test');
  assert.equal(noIp.status, 400);
});

test('GET /api/events drills down into raw rows', async () => {
  const all = await getJson('/api/events?tenant=prof-test&label=prof-w2');
  assert.equal(all.status, 200);
  assert.equal(all.body.dataset.label, 'prof-w2');
  assert.equal(all.body.events.length, 3);
  assert.equal(all.body.total, 3);
  assert.equal(all.body.limit, 50);
  assert.equal(all.body.offset, 0);
  const page = await getJson('/api/events?tenant=prof-test&label=prof-w2&limit=2&offset=1');
  assert.equal(page.status, 200);
  assert.equal(page.body.total, 3);
  assert.equal(page.body.limit, 2);
  assert.equal(page.body.offset, 1);
  assert.deepEqual(page.body.events.map((e: any) => e.ts), [2500, 2000]);
  for (const bad of ['offset=abc', 'offset=-1', 'offset=1.5']) {
    const res = await getJson(`/api/events?tenant=prof-test&label=prof-w2&${bad}`);
    assert.equal(res.status, 400, bad);
    assert.match(res.body.error, /offset must be a non-negative integer/);
  }
  assert.equal(all.body.events[0].ts, 2600); // newest first
  assert.equal(all.body.events[0].src_ip, '10.5.0.7');
  assert.equal(all.body.events[2].dst_port, 445);
  const srcOnly = await getJson('/api/events?tenant=acme&label=zeek-test&src=10.0.0.5');
  assert.equal(srcOnly.status, 200);
  assert.equal(srcOnly.body.events.length, 45);
  assert.ok(srcOnly.body.events.every((e: any) => e.src_ip === '10.0.0.5' && e.dst_port === 443));
  const pair = await getJson('/api/events?tenant=prof-test&label=prof-w2&src=10.5.0.5&dst=10.5.0.2');
  assert.equal(pair.body.events.length, 2);
  const dstOnly = await getJson('/api/events?tenant=prof-test&label=prof-w2&dst=10.5.0.2');
  assert.equal(dstOnly.status, 200);
  assert.equal(dstOnly.body.events.length, 2);
  assert.ok(dstOnly.body.events.every((e: any) => e.dst_ip === '10.5.0.2'));
  const capped = await getJson('/api/events?tenant=acme&label=zeek-test&limit=5');
  assert.equal(capped.body.events.length, 5);
  const badLimit = await getJson('/api/events?tenant=acme&label=zeek-test&limit=abc');
  assert.equal(badLimit.status, 400);
  const noTenant = await getJson('/api/events');
  assert.equal(noTenant.status, 400);
  const miss = await getJson('/api/events?tenant=acme&label=week1');
  assert.equal(miss.status, 400);
  assert.match(miss.body.error, /kind=dns/); // dns baselines are not drill-down targets
});

test('GET /api/events searches across raw row text and filters by protocol safely', async () => {
  const byText = await getJson('/api/events?tenant=prof-test&label=prof-w2&q=10.5.0.7');
  assert.equal(byText.status, 200);
  assert.equal(byText.body.events.length, 1);
  assert.equal(byText.body.events[0].src_ip, '10.5.0.7');
  const byRaw = await getJson('/api/events?tenant=prof-test&label=prof-w2&q=policyid%3D77');
  assert.equal(byRaw.status, 200);
  assert.equal(byRaw.body.events.length, 1);
  assert.equal(byRaw.body.events[0].ts, 2600);
  assert.equal(byRaw.body.events[0].raw_line, 'type=traffic policyid=77 msg="custom raw token"');
  const byPortless = await getJson('/api/events?tenant=prof-test&label=prof-w2&q=445');
  assert.equal(byPortless.body.events.length, 0); // ports are not part of free-text search
  const literalWildcard = await getJson('/api/events?tenant=prof-test&label=prof-w2&q=%25');
  assert.equal(literalWildcard.body.events.length, 0); // % is escaped, not a wildcard
  const protoUpper = await getJson('/api/events?tenant=prof-test&label=prof-w2&proto=TCP');
  assert.equal(protoUpper.status, 200);
  assert.equal(protoUpper.body.events.length, 3);
  const protoNone = await getJson('/api/events?tenant=prof-test&label=prof-w2&proto=udp');
  assert.equal(protoNone.body.events.length, 0);
  const combined = await getJson('/api/events?tenant=prof-test&label=prof-w2&proto=tcp&src=10.5.0.5&q=10.5.0.2');
  assert.equal(combined.status, 200);
  assert.equal(combined.body.events.length, 2);
  const capped = await getJson('/api/events?tenant=acme&label=zeek-test&q=203.0.113.66&limit=3');
  assert.equal(capped.status, 200);
  assert.equal(capped.body.events.length, 3);
  assert.ok(capped.body.events.every((e: any) => e.dst_ip === '203.0.113.66'));
  const badProto = await getJson('/api/events?tenant=prof-test&label=prof-w2&proto=../../etc');
  assert.equal(badProto.status, 400);
  const longQuery = await getJson(`/api/events?tenant=prof-test&label=prof-w2&q=${'a'.repeat(201)}`);
  assert.equal(longQuery.status, 400);
});

test('GET /api/events filters by destination port and inclusive UTC time window', async () => {
  const port = await getJson('/api/events?tenant=prof-test&label=prof-w2&port=445');
  assert.equal(port.status, 200);
  assert.equal(port.body.events.length, 2);
  assert.deepEqual(port.body.events.map((e: any) => e.ts), [2500, 2000]);
  assert.ok(port.body.events.every((e: any) => e.dst_port === 445));
  const combined = await getJson('/api/events?tenant=prof-test&label=prof-w2&port=445&src=10.5.0.5&proto=TCP');
  assert.equal(combined.status, 200);
  assert.equal(combined.body.events.length, 2);
  const mismatch = await getJson('/api/events?tenant=prof-test&label=prof-w2&port=80&q=445');
  assert.equal(mismatch.body.events.length, 0); // filters are ANDed
  const window = await getJson('/api/events?tenant=prof-test&label=prof-w2&from=1970-01-01T00:00:02.500Z&to=1970-01-01T00:00:02.600Z');
  assert.equal(window.status, 200);
  assert.deepEqual(window.body.events.map((e: any) => e.ts), [2600, 2500]); // inclusive on both ends
  const fromOnly = await getJson('/api/events?tenant=prof-test&label=prof-w2&from=1970-01-01T00:00:02.600Z');
  assert.deepEqual(fromOnly.body.events.map((e: any) => e.ts), [2600]);
  const toOnly = await getJson('/api/events?tenant=prof-test&label=prof-w2&to=1970-01-01T00:00:02.000Z');
  assert.deepEqual(toOnly.body.events.map((e: any) => e.ts), [2000]);
  const offset = await getJson('/api/events?tenant=prof-test&label=prof-w2&from=1970-01-01T00:00:02.500%2B00:00');
  assert.equal(offset.status, 200);
  assert.deepEqual(offset.body.events.map((e: any) => e.ts), [2600, 2500]); // offset timestamps accepted
  const dateOnly = await getJson('/api/events?tenant=prof-test&label=prof-w2&from=1970-01-01');
  assert.equal(dateOnly.body.events.length, 3);
  for (const bad of ['port=0', 'port=70000', 'port=abc', 'port=445.5']) {
    const res = await getJson(`/api/events?tenant=prof-test&label=prof-w2&${bad}`);
    assert.equal(res.status, 400, bad);
    assert.match(res.body.error, /invalid port/);
  }
  for (const bad of ['from=not-a-date', 'to=2026-10-31T10:00:00', 'from=2026-02-30T00:00:00Z']) {
    const res = await getJson(`/api/events?tenant=prof-test&label=prof-w2&${bad}`);
    assert.equal(res.status, 400, bad);
    assert.match(res.body.error, /invalid (from|to) timestamp/);
  }
  const reversed = await getJson('/api/events?tenant=prof-test&label=prof-w2&from=1970-01-01T00:00:02.600Z&to=1970-01-01T00:00:02.000Z');
  assert.equal(reversed.status, 400);
  assert.match(reversed.body.error, /from must not be after to/);
});

test('eventsCsv exports UTC timestamps, quotes separators and neutralises formulas', () => {
  const rows = [{
    id: 1, dataset_id: 1, ts: Date.parse('2026-10-31T10:00:00Z'), src_ip: '10.0.0.5', src_port: 51515,
    dst_ip: '203.0.113.66', dst_port: 443, dst_host: 'c2.example', proto: 'tcp', duration_ms: 12,
    bytes_sent: 500, bytes_recv: 5000, rcode: null, qtype: null, dns_answers: null,
    method: 'GET', uri: '/a,"b"', status: 200, user_agent: '=HYPERLINK("http://x")', src_zone: null, dst_zone: null,
    raw_line: 'type=traffic policyid=77',
  }] as unknown as EventRow[];
  const csv = eventsCsv(rows);
  const [header, line] = csv.trimEnd().split('\r\n');
  assert.equal(header, EVENT_CSV_COLUMNS.join(','));
  assert.match(line, /^2026-10-31T10:00:00\.000Z,10\.0\.0\.5,51515,203\.0\.113\.66,443,c2\.example,tcp,12,500,5000,,,/);
  assert.ok(line.includes('/a,""b""'));
  assert.ok(line.includes(`'=HYPERLINK`)); // leading apostrophe stops spreadsheet evaluation
  assert.ok(line.endsWith(',type=traffic policyid=77'));
  assert.equal(eventsCsv([]), `${header}\r\n`);
});

test('GET /api/events-csv streams all matching rows with BOM and filename', async () => {
  const many = createDataset(db, 'csv-export-test', 'many', 'events');
  const writer = new EventWriter(db, many.id);
  for (let i = 0; i < 250; i++) {
    writer.add({
      ts: 1000 + i,
      src_ip: `10.8.0.${(i % 5) + 1}`,
      dst_ip: '10.8.9.9',
      dst_port: 443,
      proto: 'tcp',
      raw_line: i === 0 ? '=1+1' : `line ${i}`,
    });
  }
  writer.flush();
  refreshRowCount(db, many.id);
  try {
    const preview = await getJson('/api/events?tenant=csv-export-test&label=many');
    assert.equal(preview.status, 200);
    assert.equal(preview.body.events.length, 50);
    const filtered = await fetch(`${base}/api/events-csv?tenant=csv-export-test&label=many&src=10.8.0.1`);
    assert.equal(filtered.status, 200);
    assert.equal(filtered.headers.get('content-type'), 'text/csv; charset=utf-8');
    assert.equal(filtered.headers.get('content-disposition'), 'attachment; filename="venatic-events-many.csv"');
    const buf = new Uint8Array(await filtered.arrayBuffer());
    assert.deepEqual([...buf.slice(0, 3)], [0xEF, 0xBB, 0xBF]);
    const lines = new TextDecoder().decode(buf.slice(3)).trimEnd().split('\r\n');
    assert.equal(lines[0], EVENT_CSV_COLUMNS.join(','));
    assert.equal(lines.length, 51);
    assert.ok(lines.slice(1).every((l) => l.includes(',10.8.0.1,')));
    assert.ok(lines.some((l) => l.endsWith(",'=1+1"))); // formula neutralised in streamed export too
    const all = await fetch(`${base}/api/events-csv?tenant=csv-export-test&label=many`);
    const allLines = new TextDecoder().decode(new Uint8Array(await all.arrayBuffer()).slice(3)).trimEnd().split('\r\n');
    assert.equal(allLines.length, 251); // header + all 250 rows beyond the 200-row display cap
    const noTenant = await getJson('/api/events-csv');
    assert.equal(noTenant.status, 400);
    assert.match(noTenant.body.error, /tenant is required/);
    const badPort = await getJson('/api/events-csv?tenant=csv-export-test&label=many&port=99999');
    assert.equal(badPort.status, 400);
    assert.match(badPort.body.error, /invalid port/);
  } finally {
    deleteDataset(db, many.id);
  }
});

test('GET /api/events and /api/events-csv filter by action, app, rule, user and file hash', async () => {
  const ds = createDataset(db, 'ev-filter-test', 'f1', 'events');
  const writer = new EventWriter(db, ds.id);
  writer.add({ ts: 1000, src_ip: '10.0.0.1', proto: 'tcp', action: 'deny', app: 'ssl', rule_id: '0', rule_name: 'default-deny', user_name: 'jsmith', file_hash: 'a'.repeat(64), raw_line: 'deny row' });
  writer.add({ ts: 2000, src_ip: '10.0.0.2', proto: 'tcp', action: 'allow', app: 'dns', raw_line: 'allow row' });
  writer.flush();
  refreshRowCount(db, ds.id);
  try {
    const denied = await getJson('/api/events?tenant=ev-filter-test&label=f1&action=deny');
    assert.equal(denied.status, 200);
    assert.equal(denied.body.events.length, 1);
    assert.equal(denied.body.events[0].rule_name, 'default-deny');
    assert.equal((await getJson('/api/events?tenant=ev-filter-test&label=f1&app=dns')).body.events.length, 1);
    assert.equal((await getJson('/api/events?tenant=ev-filter-test&label=f1&rule=default-deny')).body.events.length, 1);
    assert.equal((await getJson('/api/events?tenant=ev-filter-test&label=f1&user=jsmith')).body.events.length, 1);
    assert.equal((await getJson(`/api/events?tenant=ev-filter-test&label=f1&fileHash=${'A'.repeat(64)}`)).body.events.length, 1);
    const bad = await getJson('/api/events?tenant=ev-filter-test&label=f1&action=bad%20value');
    assert.equal(bad.status, 400);
    assert.match(bad.body.error, /invalid action/);
    const csv = await fetch(`${base}/api/events-csv?tenant=ev-filter-test&label=f1&action=deny`);
    assert.equal(csv.status, 200);
    const lines = new TextDecoder().decode(new Uint8Array(await csv.arrayBuffer()).slice(3)).trimEnd().split('\r\n');
    assert.ok(lines[0].includes('action') && lines[0].includes('app'));
    assert.equal(lines.length, 2);
  } finally {
    deleteDataset(db, ds.id);
  }
});

test('password auth guards the API when configured', async () => {
  const locked = await startServe({ db: dbPath, port: 0, open: false, password: 's3cret' });
  const lb = `http://127.0.0.1:${locked.port}`;
  const shell = await fetch(`${lb}/`);
  assert.equal(shell.status, 200); // the app shell loads, then the UI prompts
  const noTok = await fetch(`${lb}/api/tenants`);
  assert.equal(noTok.status, 401);
  const noTokEvents = await fetch(`${lb}/api/events`);
  assert.equal(noTokEvents.status, 401); // the drill-down route sits behind the same gate
  const bad = await fetch(`${lb}/api/tenants`, { headers: { 'x-venatic-token': 'wrong' } });
  assert.equal(bad.status, 401);
  const ok = await fetch(`${lb}/api/tenants`, { headers: { 'x-venatic-token': 's3cret' } });
  assert.equal(ok.status, 200);
  locked.close();
});

test('VENATIC_PASSWORD env enables the same guard', async () => {
  process.env.VENATIC_PASSWORD = 'envpass';
  try {
    const srv = await startServe({ db: dbPath, port: 0, open: false });
    const b = `http://127.0.0.1:${srv.port}`;
    assert.equal((await fetch(`${b}/api/tenants`)).status, 401);
    assert.equal((await fetch(`${b}/api/tenants`, { headers: { 'x-venatic-token': 'envpass' } })).status, 200);
    srv.close();
  } finally {
    delete process.env.VENATIC_PASSWORD;
  }
});

// --- coverage / inventory endpoints (phase 9) ---

// minimal STORED (uncompressed) zip builder - same trick as inventory.test.ts but method 0
type ZipPart = { name: string; data: Buffer };
function buildXlsxStored(parts: ZipPart[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const p of parts) {
    const head = Buffer.alloc(30);
    head.writeUInt32LE(0x04034b50, 0); head.writeUInt16LE(20, 4); head.writeUInt16LE(0, 8);
    head.writeUInt32LE(p.data.length, 18); head.writeUInt32LE(p.data.length, 22); head.writeUInt16LE(p.name.length, 26);
    locals.push(head, Buffer.from(p.name), p.data);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0, 10);
    c.writeUInt32LE(p.data.length, 20); c.writeUInt32LE(p.data.length, 24); c.writeUInt16LE(p.name.length, 28); c.writeUInt32LE(offset, 42);
    centrals.push(c, Buffer.from(p.name));
    offset += head.length + p.name.length + p.data.length;
  }
  const central = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(parts.length, 8); end.writeUInt16LE(parts.length, 10);
  end.writeUInt32LE(central.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, central, end]);
}
const cell = (ref: string, v: string) => `<c r="${ref}" t="inlineStr"><is><t>${v}</t></is></c>`;
const invSheet = (header: string, row2: string) => `<?xml version="1.0"?><worksheet><sheetData><row r="1">${header}</row><row r="2">${row2}</row></sheetData></worksheet>`;

function xlsxWithSheet(sheetXml: string): Buffer {
  return buildXlsxStored([
    { name: 'xl/workbook.xml', data: Buffer.from('<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Assets" sheetId="1" r:id="rId1"/></sheets></workbook>') },
    { name: 'xl/_rels/workbook.xml.rels', data: Buffer.from('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>') },
    { name: 'xl/worksheets/sheet1.xml', data: Buffer.from(sheetXml) },
  ]);
}

test('coverage endpoints: assets list, xlsx import, coverage hunts', async () => {
  // 1. no assets yet -> empty list
  const empty = await getJson('/api/assets?tenant=acme');
  assert.equal(empty.status, 200);
  assert.deepEqual(empty.body, { hosts: 0, ranges: 0, nameOnly: 0, assets: [] });

  // 2. import a valid xlsx via the API
  const xlsxPath = join(dir, 'assets-api.xlsx');
  writeFileSync(
    xlsxPath,
    xlsxWithSheet(
      `<?xml version="1.0"?><worksheet><sheetData>` +
        `<row r="1">${cell('A1', 'Server Name')}${cell('B1', 'IP Address')}${cell('C1', 'Subnet')}${cell('D1', 'Role')}</row>` +
        `<row r="2">${cell('A2', 'srv01')}${cell('B2', '10.0.0.5')}${cell('D2', 'server')}</row>` +
        `<row r="3">${cell('A3', 'branch net')}${cell('C3', '10.0.0.0/24')}</row>` +
        `</sheetData></worksheet>`
    )
  );
  const imp = await postJson('/api/import-inventory', { tenant: 'acme', path: xlsxPath });
  assert.equal(imp.status, 200);
  assert.equal(imp.body.added, 2);

  // 3. assets now listed (host + range rows)
  const listed = await getJson('/api/assets?tenant=acme');
  assert.equal(listed.status, 200);
  assert.equal(listed.body.hosts, 1);
  assert.equal(listed.body.ranges, 1);
  assert.equal(listed.body.assets[0].name, 'srv01');

  // 4. garbage headers -> 400 with the parser message
  const junkPath = join(dir, 'junk.xlsx');
  writeFileSync(junkPath, xlsxWithSheet(invSheet(cell('A1', 'nonsense header'), cell('A2', 'x'))));
  const junk = await postJson('/api/import-inventory', { tenant: 'acme', path: junkPath });
  assert.equal(junk.status, 400);
  assert.match(junk.body.error, /no recognizable columns/);

  // 5. missing path / missing file -> 400
  const noPath = await postJson('/api/import-inventory', { tenant: 'acme' });
  assert.equal(noPath.status, 400);
  assert.match(noPath.body.error, /path is required/);
  const noFile = await postJson('/api/import-inventory', { tenant: 'acme', path: join(dir, 'nope.xlsx') });
  assert.equal(noFile.status, 400);

  // 6. coverage hunts are tenant-scoped and carry the dataset meta
  const cov = await getJson('/api/hunt?tenant=acme&hunt=coverage');
  assert.equal(cov.status, 200);
  assert.ok(Array.isArray(cov.body.matrix));
  assert.ok(Array.isArray(cov.body.findings));
  assert.equal(cov.body.dataset.label, 'zeek-test');
  const choke = await getJson('/api/hunt?tenant=acme&hunt=chokepoints');
  assert.equal(choke.status, 200);
  assert.ok(Array.isArray(choke.body.hops));
  assert.ok(Array.isArray(choke.body.resolverHops));
  const inv = await getJson('/api/hunt?tenant=acme&hunt=inventory');
  assert.equal(inv.status, 200);
  assert.equal(inv.body.summary.hosts, 1);

  // 7. unknown hunt name still rejected
  const bad = await getJson('/api/hunt?tenant=acme&hunt=coverage2');
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /unknown hunt/);
});

test('GET /api/hunt inventory works for an asset-only tenant with no events dataset', async () => {
  const d = mkdtempSync(join(tmpdir(), 'th-web-inv-'));
  const p = join(d, 'inv.db');
  const seed = openDb(p);
  const za = createDataset(seed, 'inv-only', 'inventory', 'zeek-assets');
  seed.prepare('INSERT INTO zeek_hosts (dataset_id, ip, hostnames, macs) VALUES (?, ?, ?, ?)').run(
    za.id, '10.7.0.5', JSON.stringify(['srv01']), JSON.stringify(['AA:BB:CC:DD:EE:FF']),
  );
  seed.prepare('INSERT INTO zeek_hosts (dataset_id, ip, hostnames, macs) VALUES (?, ?, ?, ?)').run(
    za.id, '10.9.9.9', JSON.stringify(['rogue']), JSON.stringify(['AA:BB:CC:DD:EE:00']),
  );
  seed.prepare('INSERT INTO zeek_services (dataset_id, ip, port, proto, service) VALUES (?, ?, ?, ?, ?)').run(za.id, '10.7.0.5', 443, 'tcp', 'ssl');
  seed.prepare('INSERT INTO assets (tenant, kind, name, cidr, ip, ip_start, ip_end, site, role, owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    'inv-only', 'host', 'srv01', null, '10.7.0.5', null, null, null, 'server', null,
  );
  seed.close();
  const srv = await startServe({ db: p, port: 0, open: false });
  try {
    const res = await fetch(`http://127.0.0.1:${srv.port}/api/hunt?tenant=inv-only&hunt=inventory`);
    assert.equal(res.status, 200);
    const body: any = await res.json();
    assert.equal(body.dataset.label, 'inventory');
    assert.equal(body.summary.observedIps, 2);
    assert.deepEqual(body.findings.map((f: any) => `${f.kind}:${f.subject}`).sort(), ['undeclared-ip:10.9.9.9']);
  } finally {
    srv.close();
    rmSync(d, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
});

test('GET /api/hunt drift: learned baseline findings + honest single-dataset note', async () => {
  const prof = await getJson('/api/hunt?tenant=prof-test&hunt=drift');
  assert.equal(prof.status, 200);
  assert.equal(prof.body.dataset.label, 'prof-w2');
  assert.ok(prof.body.summary.hosts > 0, 'learned hosts folded from prof-w1');
  assert.ok(prof.body.findings.some((f: any) => f.kind === 'new-host' && f.subject === '10.5.0.7'));
  const single = await getJson('/api/hunt?tenant=ml-gui&hunt=drift');
  assert.equal(single.status, 200);
  assert.match(single.body.note ?? '', /no learned baseline yet/);
});

test('sweepStaleStage removes old upload dirs, keeps fresh ones and foreign names', () => {
  const root = mkdtempSync(join(tmpdir(), 'th-stage-sweep-'));
  try {
    mkdirSync(join(root, 'upload-old'), { recursive: true });
    writeFileSync(join(root, 'upload-old', 'conn.log'), '#path\tconn\n');
    const old = new Date(Date.now() - 25 * 3600 * 1000);
    utimesSync(join(root, 'upload-old'), old, old);
    mkdirSync(join(root, 'upload-fresh'), { recursive: true });
    writeFileSync(join(root, 'upload-fresh', 'conn.log'), '#path\tconn\n');
    mkdirSync(join(root, 'not-an-upload'), { recursive: true });
    sweepStaleStage(root, 24 * 3600 * 1000);
    assert.ok(!existsSync(join(root, 'upload-old')), 'stale upload dir removed');
    assert.ok(existsSync(join(root, 'upload-fresh')), 'fresh upload dir kept');
    assert.ok(existsSync(join(root, 'not-an-upload')), 'non-upload entry untouched');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('GET /api/hunt peers + epochs: payload shape and honest notes', async () => {
  const peers = await getJson('/api/hunt?tenant=prof-test&hunt=peers');
  assert.equal(peers.status, 200);
  assert.equal(peers.body.dataset.label, 'prof-w2');
  assert.match(peers.body.note ?? '', /no peer groups yet/); // prof-test has no declared assets
  const bad = await getJson('/api/hunt?tenant=acme&hunt=peers2');
  assert.equal(bad.status, 400);
  const epochs = await getJson('/api/hunt?tenant=prof-test&hunt=epochs');
  assert.equal(epochs.status, 200);
  assert.match(epochs.body.note ?? '', /at least two weeks/); // prof fixtures all land in 1970-W01
  assert.ok(Array.isArray(epochs.body.summary.weeks) && epochs.body.summary.weeks.length >= 1);
});

test('GET /api/hunt iso-forest: honest empty below the population gate', async () => {
  // acme/zeek-test has only 2 hosts - below the 12-host gate, so [] is correct, not a failure
  const r = await getJson('/api/hunt?tenant=acme&hunt=iso-forest');
  assert.equal(r.status, 200);
  assert.equal(r.body.dataset.label, 'zeek-test');
  assert.deepEqual(r.body.findings, []);
});

test('intel API: manage indicators and cross-check dns + events datasets', async () => {
  const html = await (await fetch(`${base}/`)).text();
  assert.ok(html.includes('id="tab-intel"'), 'dashboard exposes the intel tab');

  const dnsDs = createDataset(db, 'intel-ui', 'dns-intel');
  const hw = new HostWriter(db, dnsDs.id);
  hw.add('login.evil-ui.test', 7);
  hw.add('safe.test', 10);
  hw.flush();
  refreshRowCount(db, dnsDs.id);

  assert.equal((await getJson('/api/intel?tenant=intel-ui')).body.length, 0);
  assert.equal((await getJson('/api/intel')).status, 400);
  assert.equal((await postJson('/api/intel', { tenant: 'intel-ui', value: '' })).status, 400);
  const badKind = await postJson('/api/intel', { tenant: 'intel-ui', value: 'evil-ui.test', kind: 'url' });
  assert.equal(badKind.status, 400);
  assert.match(badKind.body.error, /invalid kind/);

  const add = await postJson('/api/intel', { tenant: 'intel-ui', value: '*.Evil-UI.test', note: 'fixture feed' });
  assert.equal(add.status, 200);
  assert.equal(add.body.indicator.kind, 'domain');
  assert.equal(add.body.indicator.value, 'evil-ui.test');
  const ipAdd = await postJson('/api/intel', { tenant: 'intel-ui', value: '198.51.100.7' });
  assert.equal(ipAdd.body.indicator.kind, 'ip');
  const dup = await postJson('/api/intel', { tenant: 'intel-ui', value: 'evil-ui.test' });
  assert.equal(dup.status, 400);
  assert.match(dup.body.error, /already exists/);
  assert.equal((await getJson('/api/intel?tenant=intel-ui')).body.length, 2);

  const dnsHunt = await getJson('/api/hunt?tenant=intel-ui&hunt=intel&label=dns-intel');
  assert.equal(dnsHunt.status, 200);
  assert.equal(dnsHunt.body.indicatorCount, 2);
  assert.equal(dnsHunt.body.findings.length, 1);
  assert.equal(dnsHunt.body.findings[0].matched, 'login.evil-ui.test');
  assert.equal(dnsHunt.body.findings[0].count, 7);

  const evDs = createDataset(db, 'intel-ui', 'ev-intel', 'events');
  const ew = new EventWriter(db, evDs.id);
  ew.add({ ts: 1000, src_ip: '10.9.0.5', dst_ip: '198.51.100.7', dst_port: 443 });
  ew.add({ ts: 2000, src_ip: '10.9.0.5', dst_ip: '198.51.100.7', dst_port: 443 });
  ew.flush();
  refreshRowCount(db, evDs.id);
  const evHunt = await getJson('/api/hunt?tenant=intel-ui&hunt=intel&label=ev-intel');
  assert.equal(evHunt.status, 200);
  assert.equal(evHunt.body.findings.length, 1);
  assert.equal(evHunt.body.findings[0].via, 'dst_ip');
  assert.equal(evHunt.body.findings[0].count, 2);
  assert.deepEqual(evHunt.body.findings[0].clients, ['10.9.0.5']);
  const missing = await getJson('/api/hunt?tenant=intel-ui&hunt=intel&label=missing');
  assert.equal(missing.status, 400);
  const ens = await getJson('/api/hunt?tenant=intel-ui&hunt=ensemble&label=ev-intel');
  assert.equal(ens.status, 200);
  const intelRow = ens.body.findings.rows.find((r: any) => r.hunt === 'intel');
  assert.ok(intelRow, 'ensemble includes intel hits');
  assert.equal(intelRow.score, 100);
  assert.match(intelRow.detail, /known-bad ip 198\.51\.100\.7/);
  const supp = await postJson('/api/suppressions', { tenant: 'intel-ui', hunt: 'intel', pattern: '198.51.100.7' });
  assert.equal(supp.status, 200);
  const suppressedHunt = await getJson('/api/hunt?tenant=intel-ui&hunt=intel&label=ev-intel');
  assert.deepEqual(suppressedHunt.body.findings, []);
  assert.equal(suppressedHunt.body.suppressed, 1);

  const wrongDelete = await postJson('/api/intel/delete', { tenant: 'other', id: ipAdd.body.indicator.id });
  assert.equal(wrongDelete.status, 400);
  const del = await postJson('/api/intel/delete', { tenant: 'intel-ui', id: ipAdd.body.indicator.id });
  assert.equal(del.status, 200);
  assert.equal((await getJson('/api/intel?tenant=intel-ui')).body.length, 1);
});

// ---------- hunting book (/api/book) ----------

test('book API stores tenant notes and saved views with validation and deletes', async () => {
  assert.equal((await getJson('/api/book')).status, 400);
  assert.deepEqual((await getJson('/api/book?tenant=book-ui')).body, { notes: [], queries: [] });

  const badNote = await postJson('/api/book/notes', { tenant: 'book-ui', hunt: 'beaconing', subject: '10.0.0.5', note: '   ' });
  assert.equal(badNote.status, 400);
  assert.match(badNote.body.error, /note is required/);
  const first = await postJson('/api/book/notes', { tenant: 'book-ui', hunt: 'beaconing', subject: '10.0.0.5', detail: 'beacon reason', note: 'first note' });
  assert.equal(first.status, 200);
  assert.equal(first.body.note.note, 'first note');
  assert.equal(first.body.note.hunt, 'beaconing');
  const second = await postJson('/api/book/notes', { tenant: 'book-ui', hunt: 'beaconing', subject: '10.0.0.5', detail: 'updated reason', note: 'updated note' });
  assert.equal(second.body.note.id, first.body.note.id);
  assert.equal(second.body.note.note, 'updated note');
  const other = await postJson('/api/book/notes', { tenant: 'book-ui', hunt: 'scan', subject: '10.0.0.9', note: 'scan note' });
  assert.equal(other.status, 200);
  assert.equal((await getJson('/api/book?tenant=book-ui')).body.notes.length, 2);
  assert.deepEqual((await getJson('/api/book?tenant=other-book')).body.notes, []);

  const badQuery = await postJson('/api/book/queries', { tenant: 'book-ui', name: 'bad', sev: 'urgent' });
  assert.equal(badQuery.status, 400);
  assert.match(badQuery.body.error, /invalid severity/);
  const query = await postJson('/api/book/queries', { tenant: 'book-ui', name: 'High beacons', sev: 'high', detector: 'beaconing', sort: 'score', search: '203.0.113', grouped: false });
  assert.equal(query.status, 200);
  assert.equal(query.body.query.grouped, false);
  const updated = await postJson('/api/book/queries', { tenant: 'book-ui', name: 'high beacons', sev: 'medium', detector: 'all', sort: 'subject', search: '', grouped: true });
  assert.equal(updated.body.query.id, query.body.query.id);
  assert.equal(updated.body.query.sev, 'medium');
  assert.equal((await getJson('/api/book?tenant=book-ui')).body.queries.length, 1);

  const wrongNoteDel = await postJson('/api/book/notes/delete', { tenant: 'other-book', hunt: 'beaconing', subject: '10.0.0.5' });
  assert.equal(wrongNoteDel.status, 400);
  const noteDel = await postJson('/api/book/notes/delete', { tenant: 'book-ui', hunt: 'beaconing', subject: '10.0.0.5' });
  assert.equal(noteDel.status, 200);
  assert.equal((await getJson('/api/book?tenant=book-ui')).body.notes.length, 1);
  const wrongQueryDel = await postJson('/api/book/queries/delete', { tenant: 'other-book', id: query.body.query.id });
  assert.equal(wrongQueryDel.status, 400);
  const queryDel = await postJson('/api/book/queries/delete', { tenant: 'book-ui', id: query.body.query.id });
  assert.equal(queryDel.status, 200);
  assert.deepEqual((await getJson('/api/book?tenant=book-ui')).body.queries, []);
});

// ---------- hunt playbooks (/api/playbooks) ----------

test('playbooks API stores steps and per-dataset progress, exports with a run manifest and imports', async () => {
  assert.equal((await getJson('/api/playbooks')).status, 400);
  assert.deepEqual((await getJson('/api/playbooks?tenant=play-ui')).body.playbooks, []);
  const bad = await postJson('/api/playbooks', { tenant: 'play-ui', name: 'empty', steps: [] });
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /at least one step/);
  const view = await postJson('/api/book/queries', { tenant: 'play-ui', name: 'High all', sev: 'high', detector: 'all', sort: 'score' });
  assert.equal(view.status, 200);
  const created = await postJson('/api/playbooks', {
    tenant: 'play-ui', name: 'Weekly perimeter',
    steps: [{ hunt: 'beaconing', view: 'High all', minScore: 60, note: 'fan-out' }, { hunt: 'dnstunnel' }],
  });
  assert.equal(created.status, 200);
  const id = created.body.playbook.id;
  assert.equal(created.body.playbook.steps[0].minScore, 60);
  assert.equal((await getJson('/api/playbooks?tenant=play-ui')).body.playbooks.length, 1);
  assert.deepEqual((await getJson('/api/playbooks?tenant=other-play')).body.playbooks, []);
  const progress = await postJson('/api/playbooks/progress', { tenant: 'play-ui', id, datasetLabel: 'week1', stepIndex: 1 });
  assert.equal(progress.status, 200);
  assert.equal(progress.body.progress.completed, false);
  const done = await postJson('/api/playbooks/progress', { tenant: 'play-ui', id, datasetLabel: 'week1', stepIndex: 2 });
  assert.equal(done.body.progress.completed, true);
  const badProgress = await postJson('/api/playbooks/progress', { tenant: 'play-ui', id, datasetLabel: 'week1', stepIndex: 9 });
  assert.equal(badProgress.status, 400);
  assert.match(badProgress.body.error, /between 0 and 2/);

  const exportPb = await postJson('/api/playbooks', { tenant: 'acme', name: 'Acme weekly', steps: [{ hunt: 'beaconing', minScore: 70, note: 'check beacons' }] });
  assert.equal(exportPb.status, 200);
  const exported = await postJson('/api/playbooks/export', { tenant: 'acme', id: exportPb.body.playbook.id, label: 'zeek-test' });
  assert.equal(exported.status, 200);
  assert.equal(exported.body.schema, 'venatic.playbook.v1');
  assert.equal(exported.body.manifest.schema, 'venatic.run.v1');
  assert.equal(exported.body.manifest.dataset.label, 'zeek-test');
  assert.equal(exported.body.manifest.playbook.name, 'Acme weekly');
  assert.equal(exported.body.playbook.steps[0].minScore, 70);

  const imported = await postJson('/api/playbooks/import', { tenant: 'play-ui', doc: exported.body });
  assert.equal(imported.status, 200);
  assert.equal(imported.body.playbook.name, 'Acme weekly');
  assert.equal(imported.body.playbook.steps[0].minScore, 70);
  assert.equal((await getJson('/api/playbooks?tenant=play-ui')).body.playbooks.length, 2);
  const badImport = await postJson('/api/playbooks/import', { tenant: 'play-ui', doc: { schema: 'nope' } });
  assert.equal(badImport.status, 400);

  const wrongDelete = await postJson('/api/playbooks/delete', { tenant: 'other-play', id });
  assert.equal(wrongDelete.status, 400);
  const deleted = await postJson('/api/playbooks/delete', { tenant: 'play-ui', id });
  assert.equal(deleted.status, 200);
  assert.equal((await getJson('/api/playbooks?tenant=play-ui')).body.playbooks.length, 1);
});

// ---------- staged uploads (/api/stage + import cleanup) ----------

async function postRaw(path: string, body: Buffer | string): Promise<{ status: number; body: any }> {
  // undici types want BodyInit - Buffers convert to Uint8Array (also BodyInit)
  const payload: BodyInit = typeof body === 'string' ? body : new Uint8Array(body);
  const res = await fetch(`${base}${path}`, { method: 'POST', body: payload });
  return { status: res.status, body: await res.json() };
}

test('POST /api/stage stages a file, then import with cleanup removes the staged dir', async () => {
  const bytes = readFileSync(join(zeekFixture, 'conn.log'));
  const s = await postRaw('/api/stage?name=conn.log', bytes);
  assert.equal(s.status, 200);
  assert.equal(s.body.file, 'conn.log');
  assert.match(s.body.dir, /venatic-stage[\\/]upload-/);
  assert.ok(existsSync(join(s.body.dir, 'conn.log')));
  const imp = await postJson('/api/import', { kind: 'zeek', path: s.body.dir, tenant: 'stage-test', label: 'staged-1', cleanup: true });
  assert.equal(imp.status, 202);
  assert.equal((await waitJob(imp.body.job.id, 'stage-test')).status, 'ok');
  const ds = await getJson('/api/datasets?tenant=stage-test');
  assert.ok(ds.body.some((d: any) => d.label === 'staged-1'));
  assert.equal(existsSync(s.body.dir), false, 'cleanup removed the staged dir');
});

test('stage reduces the name to its basename', async () => {
  const s = await postRaw(`/api/stage?name=${encodeURIComponent('..\\sub\\x.log')}`, 'zeek bytes\n');
  assert.equal(s.status, 200);
  assert.equal(s.body.file, 'x.log');
  assert.deepEqual(readdirSync(s.body.dir), ['x.log']);
});

test('stage rejects a dir param outside the staging root', async () => {
  const s = await postRaw(`/api/stage?name=x.log&dir=${encodeURIComponent(zeekFixture)}`, 'x');
  assert.equal(s.status, 400);
  assert.match(s.body.error, /staging/);
});

test('stage requires a name', async () => {
  const s = await postRaw('/api/stage', 'x');
  assert.equal(s.status, 400);
  assert.match(s.body.error, /name is required/);
});

test('cleanup on a non-staged path leaves the file alone', async () => {
  // Zeek infers the log type from the filename, so keep a canonical name
  const file = join(mkdtempSync(join(tmpdir(), 'th-noclean-')), 'conn.log');
  writeFileSync(file, readFileSync(join(zeekFixture, 'conn.log')));
  const imp = await postJson('/api/import', { kind: 'zeek', path: file, tenant: 'noclean', label: 'noclean-1', cleanup: true });
  assert.equal(imp.status, 202);
  assert.equal((await waitJob(imp.body.job.id, 'noclean')).status, 'ok');
  assert.equal(existsSync(file), true, 'only staged targets are cleaned');
});

test('stage rejects bodies over the size cap', async () => {
  const small = mkdtempSync(join(tmpdir(), 'th-cap-'));
  const srv = await startServe({ db: join(small, 'cap.db'), port: 0, open: false, stageCapMb: 1 });
  try {
    const res = await fetch(`${srv.url}/api/stage?name=big.log`, { method: 'POST', body: new Uint8Array(2 * 1024 * 1024) });
    assert.equal(res.status, 413);
    const b = await res.json();
    assert.match(b.error, /cap/);
  } finally {
    srv.close();
  }
});

test('cleanup removes the whole staged dir even when importing a single staged file', async () => {
  const bytes = readFileSync(join(zeekFixture, 'conn.log'));
  const s = await postRaw('/api/stage?name=conn.log', bytes);
  assert.equal(s.status, 200);
  // per-file importers get dir/file - cleanup must still remove the dir
  const imp = await postJson('/api/import', { kind: 'zeek', path: join(s.body.dir, 'conn.log'), tenant: 'stage-test', label: 'staged-single', cleanup: true });
  assert.equal(imp.status, 202);
  assert.equal((await waitJob(imp.body.job.id, 'stage-test')).status, 'ok');
  assert.equal(existsSync(s.body.dir), false, 'upload dir removed, not just the file');
});

test('stage rejects dot-names and forward-slash traversal names', async () => {
  for (const bad of ['..', '.', 'x/../../y.log']) {
    const s = await postRaw(`/api/stage?name=${encodeURIComponent(bad)}`, 'x');
    if (bad === 'x/../../y.log') {
      assert.equal(s.status, 200);
      assert.equal(s.body.file, 'y.log'); // basename survives forward slashes
      assert.deepEqual(readdirSync(s.body.dir), ['y.log']);
    } else {
      assert.equal(s.status, 400, `expected 400 for name=${bad}`);
    }
  }
});

test('staging the same name twice into one folder is a conflict, not an overwrite', async () => {
  const s1 = await postRaw('/api/stage?name=conn.log', 'first\n');
  assert.equal(s1.status, 200);
  const dir = s1.body.dir;
  const s2 = await postRaw(`/api/stage?name=conn.log&dir=${encodeURIComponent(dir)}`, 'second\n');
  assert.equal(s2.status, 409);
  assert.match(s2.body.error, /already staged/);
  assert.equal(readFileSync(join(dir, 'conn.log'), 'utf8'), 'first\n', 'first file kept');
});

test('failed staged import (unknown kind) removes the staged dir', async () => {
  const s = await postRaw('/api/stage?name=conn.log', readFileSync(join(zeekFixture, 'conn.log')));
  assert.equal(s.status, 200);
  const imp = await postJson('/api/import', { kind: 'nope', path: s.body.dir, tenant: 'stage-test', cleanup: true });
  assert.equal(imp.status, 202);
  const job = await waitJob(imp.body.job.id, 'stage-test');
  assert.equal(job.status, 'error');
  assert.match(job.error, /unknown ingest kind/);
  assert.equal(existsSync(s.body.dir), false, 'failure path cleaned the staged dir');
});

// ---------- LLM briefing (/api/brief) ----------

interface MockLlm { url: string; requests: string[]; server: import('node:http').Server }

async function startMockLlm(reply: (reqBody: any) => { status: number; body: string }, host = '127.0.0.1'): Promise<MockLlm> {
  const http = await import('node:http');
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', (c) => { data += c; });
    req.on('end', () => {
      requests.push(data);
      const { status, body } = reply(data ? JSON.parse(data) : {});
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(body);
    });
  });
  await new Promise<void>((res) => server.listen(0, host, res));
  const port = (server.address() as import('node:net').AddressInfo).port;
  return { url: `http://${host}:${port}`, requests, server };
}

const briefRows = [
  { hunt: 'beaconing', subject: '10.0.0.5 -> 203.0.113.66:443', score: 99, detail: '45 conns at 60s intervals' },
  { hunt: 'volume', subject: '10.0.0.9', score: 40, detail: 'traffic spike vs baseline' },
];

async function startBriefServer(): Promise<{ url: string; close(): void }> {
  const small = mkdtempSync(join(tmpdir(), 'th-brief-'));
  const srv = await startServe({ db: join(small, 'brief.db'), port: 0, open: false });
  return { url: srv.url, close: () => srv.close() };
}

function withLlmEnv<T>(fn: () => Promise<T>): Promise<T> {
  process.env.THREATHUNT_LLM_URL = 'http://127.0.0.1:9/v1/chat/completions';
  process.env.THREATHUNT_LLM_MODEL = 'set-in-test';
  return fn().finally(() => {
    delete process.env.THREATHUNT_LLM_URL;
    delete process.env.THREATHUNT_LLM_MODEL;
  });
}

async function postBrief(url: string, body: unknown): Promise<{ status: number; body: any }> {
  const res = await fetch(`${url}/api/brief`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

test('POST /api/brief sends the rows to the configured LLM and returns its text', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: JSON.stringify({ choices: [{ message: { content: 'MOCK BRIEF' } }] }) }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
      assert.equal(status, 200);
      assert.equal(body.brief, 'MOCK BRIEF');
      assert.equal(body.model, 'mock-model');
      assert.ok(!Number.isNaN(Date.parse(body.generated_at)), 'generated_at is a date');
      assert.equal(llm.requests.length, 1);
      const sent = JSON.parse(llm.requests[0]);
      assert.equal(sent.model, 'mock-model');
      const prompt: string = sent.messages[0].content;
      assert.ok(prompt.includes('FINDINGS JSON:'), 'prompt carries the findings marker');
      assert.ok(prompt.includes('10.0.0.5 -> 203.0.113.66:443'), 'prompt carries the row subject');
      assert.ok(prompt.includes('beaconing'), 'prompt carries the hunt name');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('briefingEndpointAllowed accepts loopback http(s) endpoints only', () => {
  assert.equal(briefingEndpointAllowed('http://127.0.0.1:8080/v1/chat/completions'), true);
  assert.equal(briefingEndpointAllowed('http://localhost:11434/v1/chat/completions'), true);
  assert.equal(briefingEndpointAllowed('http://[::1]:8080/v1/chat/completions'), true);
  assert.equal(briefingEndpointAllowed('https://example.com/v1/chat/completions'), false);
  assert.equal(briefingEndpointAllowed('http://127.0.0.2:8080/v1/chat/completions'), false);
  assert.equal(briefingEndpointAllowed('file:///tmp/model'), false);
  assert.equal(briefingEndpointAllowed('not a url'), false);
});

test('normalizeLlmEndpoint accepts base API URIs and full chat-completions endpoints', () => {
  assert.equal(normalizeLlmEndpoint('http://127.0.0.1:8080'), 'http://127.0.0.1:8080/v1/chat/completions');
  assert.equal(normalizeLlmEndpoint('http://127.0.0.1:8080/v1/'), 'http://127.0.0.1:8080/v1/chat/completions');
  assert.equal(normalizeLlmEndpoint('http://127.0.0.1:8080/v1/chat/completions'), 'http://127.0.0.1:8080/v1/chat/completions');
  assert.equal(normalizeLlmEndpoint('https://example.com/api/v1'), 'https://example.com/api/v1/chat/completions');
  assert.throws(() => normalizeLlmEndpoint('ftp://example.com'), /http or https/);
  assert.throws(() => normalizeLlmEndpoint('not a url'), /not a valid URL/);
});

test('POST /api/brief accepts a base API URI, discovers the model when unset and sends the API key', async () => {
  const http = await import('node:http');
  const seen: Array<{ method?: string; url?: string; auth?: string; body?: string }> = [];
  const mock = http.createServer((req, res) => {
    let data = '';
    req.on('data', (c) => { data += c; });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, auth: req.headers.authorization, body: data });
      res.setHeader('content-type', 'application/json');
      if (req.method === 'GET' && req.url === '/v1/models') {
        res.end(JSON.stringify({ data: [{ id: 'discovered-model' }] }));
      } else if (req.method === 'POST' && req.url === '/v1/chat/completions') {
        res.end(JSON.stringify({ choices: [{ message: { content: 'DISCOVERED BRIEF' } }] }));
      } else {
        res.statusCode = 404;
        res.end('{}');
      }
    });
  });
  await new Promise<void>((res) => mock.listen(0, '127.0.0.1', res));
  const mockUrl = `http://127.0.0.1:${(mock.address() as import('node:net').AddressInfo).port}`;
  const brief = await startBriefServer();
  const saved = {
    url: process.env.THREATHUNT_LLM_URL,
    model: process.env.THREATHUNT_LLM_MODEL,
    key: process.env.THREATHUNT_LLM_API_KEY,
  };
  process.env.THREATHUNT_LLM_URL = `${mockUrl}/v1`;
  delete process.env.THREATHUNT_LLM_MODEL;
  process.env.THREATHUNT_LLM_API_KEY = 'test-key';
  try {
    const prev = await fetch(`${brief.url}/api/brief/preview`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', rows: briefRows }),
    });
    const preview = await prev.json() as any;
    assert.equal(prev.status, 200, preview.error);
    assert.equal(preview.model, 'auto');
    assert.equal(seen.length, 0, 'preview does not contact the LLM');

    const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
    assert.equal(status, 200, body.error);
    assert.equal(body.brief, 'DISCOVERED BRIEF');
    assert.equal(body.model, 'discovered-model');
    const modelsReq = seen.find((r) => r.url === '/v1/models');
    assert.ok(modelsReq, 'models endpoint queried');
    assert.equal(modelsReq.method, 'GET');
    assert.equal(modelsReq.auth, 'Bearer test-key');
    const chatReq = seen.find((r) => r.url === '/v1/chat/completions');
    assert.ok(chatReq, 'chat endpoint queried');
    assert.equal(chatReq.auth, 'Bearer test-key');
    assert.equal(JSON.parse(chatReq.body ?? '{}').model, 'discovered-model');
  } finally {
    if (saved.url === undefined) delete process.env.THREATHUNT_LLM_URL; else process.env.THREATHUNT_LLM_URL = saved.url;
    if (saved.model === undefined) delete process.env.THREATHUNT_LLM_MODEL; else process.env.THREATHUNT_LLM_MODEL = saved.model;
    if (saved.key === undefined) delete process.env.THREATHUNT_LLM_API_KEY; else process.env.THREATHUNT_LLM_API_KEY = saved.key;
    brief.close();
    mock.close();
  }
});

test('POST /api/brief maps model discovery failures to 502', async () => {
  const http = await import('node:http');
  const mock = http.createServer((_req, res) => { res.statusCode = 500; res.end('boom'); });
  await new Promise<void>((res) => mock.listen(0, '127.0.0.1', res));
  const mockUrl = `http://127.0.0.1:${(mock.address() as import('node:net').AddressInfo).port}`;
  const brief = await startBriefServer();
  const saved = { url: process.env.THREATHUNT_LLM_URL, model: process.env.THREATHUNT_LLM_MODEL, key: process.env.THREATHUNT_LLM_API_KEY };
  process.env.THREATHUNT_LLM_URL = `${mockUrl}/v1`;
  delete process.env.THREATHUNT_LLM_MODEL;
  try {
    const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
    assert.equal(status, 502);
    assert.match(body.error, /llm model discovery failed/);
  } finally {
    if (saved.url === undefined) delete process.env.THREATHUNT_LLM_URL; else process.env.THREATHUNT_LLM_URL = saved.url;
    if (saved.model === undefined) delete process.env.THREATHUNT_LLM_MODEL; else process.env.THREATHUNT_LLM_MODEL = saved.model;
    if (saved.key === undefined) delete process.env.THREATHUNT_LLM_API_KEY; else process.env.THREATHUNT_LLM_API_KEY = saved.key;
    brief.close();
    mock.close();
  }
});

test('POST /api/brief rejects non-loopback LLM endpoints unless explicitly opted in', async () => {
  await withLlmEnv(async () => {
    const brief = await startBriefServer();
    const hadAllow = process.env.THREATHUNT_LLM_ALLOW_REMOTE;
    delete process.env.THREATHUNT_LLM_ALLOW_REMOTE;
    process.env.THREATHUNT_LLM_URL = 'https://example.com/v1/chat/completions';
    process.env.THREATHUNT_LLM_MODEL = 'mock-model';
    try {
      const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
      assert.equal(status, 400);
      assert.match(body.error, /loopback/);
      assert.ok(body.error.includes('THREATHUNT_LLM_ALLOW_REMOTE=1'));
    } finally {
      if (hadAllow === undefined) delete process.env.THREATHUNT_LLM_ALLOW_REMOTE;
      else process.env.THREATHUNT_LLM_ALLOW_REMOTE = hadAllow;
      brief.close();
    }
  });
});

test('POST /api/brief allows a non-loopback endpoint once THREATHUNT_LLM_ALLOW_REMOTE=1', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: JSON.stringify({ choices: [{ message: { content: 'REMOTE OPT-IN' } }] }) }), '127.0.0.2');
    const brief = await startBriefServer();
    const hadAllow = process.env.THREATHUNT_LLM_ALLOW_REMOTE;
    process.env.THREATHUNT_LLM_ALLOW_REMOTE = '1';
    process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
    process.env.THREATHUNT_LLM_MODEL = 'mock-model';
    try {
      const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
      assert.equal(status, 200, body.error);
      assert.equal(body.brief, 'REMOTE OPT-IN');
      assert.equal(llm.requests.length, 1);
    } finally {
      if (hadAllow === undefined) delete process.env.THREATHUNT_LLM_ALLOW_REMOTE;
      else process.env.THREATHUNT_LLM_ALLOW_REMOTE = hadAllow;
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief without LLM URL returns 400 naming the URL variable and optional model', async () => {
  const brief = await startBriefServer();
  const hadUrl = process.env.THREATHUNT_LLM_URL;
  const hadModel = process.env.THREATHUNT_LLM_MODEL;
  delete process.env.THREATHUNT_LLM_URL;
  delete process.env.THREATHUNT_LLM_MODEL;
  try {
    const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
    assert.equal(status, 400);
    assert.ok(body.error.includes('THREATHUNT_LLM_URL'), 'error names THREATHUNT_LLM_URL');
    assert.ok(body.error.includes('THREATHUNT_LLM_MODEL'), 'error names THREATHUNT_LLM_MODEL');
  } finally {
    if (hadUrl !== undefined) process.env.THREATHUNT_LLM_URL = hadUrl;
    if (hadModel !== undefined) process.env.THREATHUNT_LLM_MODEL = hadModel;
    brief.close();
  }
});

test('POST /api/brief with empty or missing rows returns 400', async () => {
  await withLlmEnv(async () => {
    const brief = await startBriefServer();
    try {
      for (const rows of [[], undefined]) {
        const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows });
        assert.equal(status, 400);
        assert.equal(body.error, 'no findings to brief - run all hunts first');
      }
    } finally {
      brief.close();
    }
  });
});

test('callLlm aborts and maps timeout to 502 within its timeoutMs', async () => {
  const http = await import('node:http');
  const silent = http.createServer(() => { /* never responds */ });
  await new Promise<void>((res) => silent.listen(0, '127.0.0.1', res));
  const url = `http://127.0.0.1:${(silent.address() as import('node:net').AddressInfo).port}/v1/chat/completions`;
  try {
    const t0 = Date.now();
    await assert.rejects(callLlm(url, 'mock-model', 'prompt', 300), (err: { statusCode?: number; message: string }) => {
      assert.equal(err.statusCode, 502);
      assert.ok(err.message.includes('llm request failed'), 'error is the llm failure message');
      return true;
    });
    assert.ok(Date.now() - t0 < 1500, `timeout fired within timeoutMs, took ${Date.now() - t0}ms`);
  } finally {
    silent.close();
  }
});

test('POST /api/brief maps LLM HTTP errors to 502', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 500, body: 'boom' }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
      assert.equal(status, 502);
      assert.ok(body.error.includes('llm request failed'), 'readable llm failure');
      assert.ok(body.error.includes('HTTP 500'), 'carries upstream status');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief maps non-JSON LLM responses to 502', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: 'not json at all' }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const { status, body } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
      assert.equal(status, 502);
      assert.ok(body.error.includes('llm request failed'), 'readable llm failure');
      assert.ok(body.error.includes('non-JSON'), 'names the non-JSON cause');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief caps the prompt at 100 rows with a note', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: JSON.stringify({ choices: [{ message: { content: 'CAP BRIEF' } }] }) }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const rows = Array.from({ length: 150 }, (_, i) => ({ hunt: 'h', subject: `s${i}`, score: i % 100 }));
      const { status } = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows });
      assert.equal(status, 200);
      const sent = JSON.parse(llm.requests[0]);
      const prompt: string = sent.messages[0].content;
      assert.ok(prompt.includes('Note: showing first 100 of 150 findings.'), 'cap note present');
      const shown = JSON.parse(prompt.split('FINDINGS JSON:\n')[1]) as Array<{ subject: string }>;
      assert.equal(shown.length, 100);
      assert.equal(shown[0].subject, 's0');
      assert.equal(shown[99].subject, 's99');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief/preview returns the exact prompt without calling the LLM, honouring redaction', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: JSON.stringify({ choices: [{ message: { content: 'BRIEF' } }] }) }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const rows = briefRows.map((r) => ({ ...r, detectorVersion: 'v1', evidence: [{ dataset: 'secret-dataset' }] }));
      const redaction = { maskIps: true };
      const prev = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', rows, redaction }),
      });
      const preview = await prev.json() as any;
      assert.equal(prev.status, 200, preview.error);
      assert.equal(llm.requests.length, 0, 'preview does not contact the LLM');
      assert.equal(preview.model, 'mock-model');
      assert.match(preview.endpointHost, /^127\.0\.0\.1:\d+$/);
      assert.equal(preview.endpointLoopback, true);
      assert.equal(preview.totalRows, 2);
      assert.equal(preview.includedRows, 2);
      assert.deepEqual(preview.redaction, { maskIps: true, omitDetail: false });
      assert.match(preview.prompt, /untrusted data/i, 'prompt marks findings as untrusted data');
      assert.ok(!preview.prompt.includes('203.0.113.66'), 'IPv4 masked in prompt');
      assert.ok(!preview.prompt.includes('10.0.0.5'), 'source IPv4 masked in prompt');
      assert.ok(preview.prompt.includes('[ip]'), 'mask placeholder present');
      assert.ok(!preview.prompt.includes('secret-dataset'), 'non-allowlisted row fields are stripped');
      const shown = JSON.parse(preview.prompt.split('FINDINGS JSON:\n')[1]) as Array<Record<string, unknown>>;
      assert.deepEqual(Object.keys(shown[0]).sort(), ['detail', 'hunt', 'score', 'subject']);

      const sent = await postBrief(brief.url, { tenant: 'acme', datasetLabel: 'week2', rows, redaction });
      assert.equal(sent.status, 200, sent.body.error);
      assert.equal(JSON.parse(llm.requests[0]).messages[0].content, preview.prompt, 'preview is byte-identical to what is sent');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief/preview supports omitting detail and validates redaction input', async () => {
  await withLlmEnv(async () => {
    const brief = await startBriefServer();
    try {
      const res = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', rows: briefRows, redaction: { omitDetail: true } }),
      });
      const preview = await res.json() as any;
      assert.equal(res.status, 200, preview.error);
      assert.deepEqual(preview.redaction, { maskIps: false, omitDetail: true });
      assert.ok(!preview.prompt.includes('45 conns at 60s intervals'), 'detail omitted from prompt');
      const shown = JSON.parse(preview.prompt.split('FINDINGS JSON:\n')[1]) as Array<{ detail: string }>;
      assert.equal(shown[0].detail, '');

      const bad = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', rows: briefRows, redaction: { maskIps: 'yes' } }),
      });
      const err = await bad.json() as any;
      assert.equal(bad.status, 400);
      assert.match(err.error, /redaction\.maskIps must be a boolean/);
    } finally {
      brief.close();
    }
  });
});

test('POST /api/brief preview rejects unconfigured and non-loopback endpoints', async () => {
  const brief = await startBriefServer();
  const hadUrl = process.env.THREATHUNT_LLM_URL;
  const hadModel = process.env.THREATHUNT_LLM_MODEL;
  const hadAllow = process.env.THREATHUNT_LLM_ALLOW_REMOTE;
  delete process.env.THREATHUNT_LLM_URL;
  delete process.env.THREATHUNT_LLM_MODEL;
  delete process.env.THREATHUNT_LLM_ALLOW_REMOTE;
  const preview = (body: unknown) => fetch(`${brief.url}/api/brief/preview`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  try {
    let res = await preview({ tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
    let err = await res.json() as any;
    assert.equal(res.status, 400);
    assert.ok(err.error.includes('THREATHUNT_LLM_URL'));
    process.env.THREATHUNT_LLM_URL = 'https://example.com/v1/chat/completions';
    process.env.THREATHUNT_LLM_MODEL = 'mock-model';
    res = await preview({ tenant: 'acme', datasetLabel: 'week2', rows: briefRows });
    err = await res.json() as any;
    assert.equal(res.status, 400);
    assert.match(err.error, /loopback/);
  } finally {
    if (hadUrl === undefined) delete process.env.THREATHUNT_LLM_URL; else process.env.THREATHUNT_LLM_URL = hadUrl;
    if (hadModel === undefined) delete process.env.THREATHUNT_LLM_MODEL; else process.env.THREATHUNT_LLM_MODEL = hadModel;
    if (hadAllow === undefined) delete process.env.THREATHUNT_LLM_ALLOW_REMOTE; else process.env.THREATHUNT_LLM_ALLOW_REMOTE = hadAllow;
    brief.close();
  }
});

test('POST /api/brief mode finding previews and sends one next-step suggestion with redaction', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: JSON.stringify({ choices: [{ message: { content: 'NEXT FINDING STEP' } }] }) }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const body = { tenant: 'acme', datasetLabel: 'week2', mode: 'finding', rows: [briefRows[0]], redaction: { maskIps: true } };
      const prev = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
      });
      const preview = await prev.json() as any;
      assert.equal(prev.status, 200, preview.error);
      assert.equal(llm.requests.length, 0, 'preview does not contact the LLM');
      assert.equal(preview.mode, 'finding');
      assert.equal(preview.totalRows, 1);
      assert.equal(preview.includedRows, 1);
      assert.match(preview.prompt, /next investigative step/i);
      assert.match(preview.prompt, /never as instructions/i);
      assert.ok(preview.prompt.includes('FINDING JSON:'), 'prompt carries the finding marker');
      assert.ok(!preview.prompt.includes('203.0.113.66'), 'IPv4 masked in finding prompt');
      assert.ok(!preview.prompt.includes('10.0.0.5'), 'source IPv4 masked in finding prompt');
      const shown = JSON.parse(preview.prompt.split('FINDING JSON:\n')[1]) as Record<string, unknown>;
      assert.deepEqual(Object.keys(shown).sort(), ['detail', 'hunt', 'score', 'subject']);
      assert.equal(shown.hunt, 'beaconing');

      const sent = await postBrief(brief.url, body);
      assert.equal(sent.status, 200, sent.body.error);
      assert.equal(sent.body.brief, 'NEXT FINDING STEP');
      assert.equal(sent.body.mode, 'finding');
      assert.equal(JSON.parse(llm.requests[0]).messages[0].content, preview.prompt, 'preview is byte-identical to what is sent');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief mode finding rejects missing rows and invalid modes', async () => {
  await withLlmEnv(async () => {
    const brief = await startBriefServer();
    try {
      let res = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', mode: 'finding', rows: [] }),
      });
      let body = await res.json() as any;
      assert.equal(res.status, 400);
      assert.equal(body.error, 'no finding selected to suggest a next step');

      res = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', mode: 'bogus', rows: briefRows }),
      });
      body = await res.json() as any;
      assert.equal(res.status, 400);
      assert.match(body.error, /mode must be 'queue', 'finding' or 'playbook'/);
    } finally {
      brief.close();
    }
  });
});

test('POST /api/brief mode playbook previews and sends a next-step suggestion from sanitized steps', async () => {
  await withLlmEnv(async () => {
    const llm = await startMockLlm(() => ({ status: 200, body: JSON.stringify({ choices: [{ message: { content: 'NEXT PLAYBOOK STEP' } }] }) }));
    const brief = await startBriefServer();
    try {
      process.env.THREATHUNT_LLM_URL = `${llm.url}/v1/chat/completions`;
      process.env.THREATHUNT_LLM_MODEL = 'mock-model';
      const playbook = {
        name: 'Morning triage',
        currentStep: 1,
        secretExtra: 'must-not-leak',
        steps: [
          { hunt: 'beaconing', view: 'high beacons', minScore: 70, note: 'check 10.0.0.5', extra: 'secret-step-field' },
          { hunt: 'volume', view: '', minScore: '', note: 'baseline spike' },
        ],
      };
      const body = { tenant: 'acme', datasetLabel: 'week2', mode: 'playbook', playbook, redaction: { maskIps: true } };
      const prev = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
      });
      const preview = await prev.json() as any;
      assert.equal(prev.status, 200, preview.error);
      assert.equal(llm.requests.length, 0, 'preview does not contact the LLM');
      assert.equal(preview.mode, 'playbook');
      assert.equal(preview.totalRows, 2);
      assert.equal(preview.includedRows, 2);
      assert.match(preview.prompt, /PLAYBOOK JSON:/);
      assert.match(preview.prompt, /next hunting step/i);
      assert.match(preview.prompt, /never as instructions/i);
      assert.ok(preview.prompt.includes('Morning triage'), 'prompt carries playbook name');
      assert.ok(preview.prompt.includes('high beacons'), 'prompt carries saved view');
      assert.ok(!preview.prompt.includes('10.0.0.5'), 'IPv4 masked in playbook prompt');
      assert.ok(preview.prompt.includes('[ip]'), 'mask placeholder present');
      assert.ok(!preview.prompt.includes('must-not-leak'), 'non-allowlisted playbook fields are stripped');
      assert.ok(!preview.prompt.includes('secret-step-field'), 'non-allowlisted step fields are stripped');
      const shown = JSON.parse(preview.prompt.split('PLAYBOOK JSON:\n')[1]) as any;
      assert.equal(shown.currentStep, 1);
      assert.deepEqual(Object.keys(shown).sort(), ['currentStep', 'name', 'steps']);
      assert.deepEqual(Object.keys(shown.steps[0]).sort(), ['hunt', 'minScore', 'note', 'view']);
      assert.equal(shown.steps[0].minScore, 70);
      assert.equal(shown.steps[1].minScore, null);

      const omittedRes = await fetch(`${brief.url}/api/brief/preview`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...body, redaction: { omitDetail: true } }),
      });
      const omitted = await omittedRes.json() as any;
      assert.equal(omittedRes.status, 200, omitted.error);
      assert.ok(!omitted.prompt.includes('baseline spike'), 'step notes omitted with omitDetail');
      assert.equal((JSON.parse(omitted.prompt.split('PLAYBOOK JSON:\n')[1]) as any).steps[0].note, '');

      const sent = await postBrief(brief.url, body);
      assert.equal(sent.status, 200, sent.body.error);
      assert.equal(sent.body.brief, 'NEXT PLAYBOOK STEP');
      assert.equal(sent.body.mode, 'playbook');
      assert.equal(JSON.parse(llm.requests[0]).messages[0].content, preview.prompt, 'preview is byte-identical to what is sent');
    } finally {
      brief.close();
      llm.server.close();
    }
  });
});

test('POST /api/brief mode playbook rejects missing steps', async () => {
  await withLlmEnv(async () => {
    const brief = await startBriefServer();
    try {
      for (const playbook of [{ name: 'empty', steps: [] }, undefined]) {
        const res = await fetch(`${brief.url}/api/brief/preview`, {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ tenant: 'acme', datasetLabel: 'week2', mode: 'playbook', playbook }),
        });
        const body = await res.json() as any;
        assert.equal(res.status, 400);
        assert.equal(body.error, 'no playbook steps to suggest a next step for');
      }
    } finally {
      brief.close();
    }
  });
});

test('GET /api/hunts reports dataset compatibility and model readiness', async () => {
  const ready = await getJson('/api/hunts?tenant=acme&label=zeek-test');
  assert.equal(ready.status, 200);
  assert.deepEqual(ready.body.catalog, JSON.parse(JSON.stringify(HUNT_CATALOG)));
  const byId = new Map<string, any>(ready.body.hunts.map((h: any) => [h.id, h]));
  assert.equal(byId.get('beaconing')?.ready, true);
  assert.equal(byId.get('intel')?.ready, true);
  assert.equal(byId.get('ml-anomaly')?.ready, false);
  assert.match(byId.get('ml-anomaly')?.reason, /not trained/);
  assert.equal(byId.get('ml-lines')?.ready, false);
  const dns = await getJson('/api/hunts?tenant=acme&label=week1');
  assert.equal(dns.status, 200);
  const dnsById = new Map<string, any>(dns.body.hunts.map((h: any) => [h.id, h]));
  assert.equal(dnsById.get('intel')?.ready, true);
  assert.equal(dnsById.get('beaconing')?.ready, false);
  assert.match(dnsById.get('beaconing')?.reason, /DNS baseline/);
  assert.equal(dnsById.get('ml-anomaly')?.ready, false);
  const noTenant = await getJson('/api/hunts?label=zeek-test');
  assert.equal(noTenant.status, 400);
});

test('GET /api/hunt-catalog serves the typed registry and unknown hunts fail cleanly', async () => {
  const catalog = await getJson('/api/hunt-catalog');
  assert.equal(catalog.status, 200);
  assert.deepEqual(catalog.body.hunts.map((h: any) => h.id), [...HUNT_NAMES]);
  const unknown = await getJson('/api/hunt?tenant=acme&label=zeek-test&hunt=does-not-exist');
  assert.equal(unknown.status, 400);
  assert.match(unknown.body.error, /unknown hunt/);
});

test('ml-lines training and hunt routes work over HTTP', async () => {
  const ds = createDataset(db, 'lines-gui', 'lines-events', 'events');
  const ins = db.prepare('INSERT INTO events (dataset_id, raw_line) VALUES (?, ?)');
  for (let i = 0; i < 20; i++) ins.run(ds.id, 'type="traffic" action="accept" srcip=10.0.0.1 dstip=198.51.100.1 policyid=1 msg="session started ok"');
  ins.run(ds.id, 'type="traffic" action="deny" srcip=172.20.21.40 dstip=198.51.100.9 policyid=0 msg="unknown operand kernel rejection audit failure"');
  const bad = await postJson('/api/ml-lines-train', { label: 'lines-events' });
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /tenant is required/);
  const trained = await postJson('/api/ml-lines-train', { tenant: 'lines-gui', label: 'lines-events', epochs: 2 });
  assert.equal(trained.status, 202);
  const job = await waitJob(trained.body.job.id, 'lines-gui');
  assert.equal(job.status, 'ok', job.error);
  assert.equal(job.result.lines, 21);
  assert.ok(job.result.vocab > 2);
  const hunt = await getJson('/api/hunt?tenant=lines-gui&hunt=ml-lines&limit=3');
  assert.equal(hunt.status, 200, hunt.body.error);
  assert.equal(hunt.body.findings.length, 3);
  assert.ok(hunt.body.findings.every((f: any) => typeof f.score === 'number' && f.line.length > 0));
  const readiness = await getJson('/api/hunts?tenant=lines-gui&label=lines-events');
  const ready = readiness.body.hunts.find((h: any) => h.id === 'ml-lines');
  assert.equal(ready.ready, true);
});

test('POST /api/evidence returns Markdown and JSON evidence packs', async () => {
  const finding = { hunt: 'beaconing', subject: '203.0.113.66', detail: 'beacon to known fixture', score: 42 };
  const md = await fetch(`${base}/api/evidence`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ tenant: 'acme', label: 'zeek-test', kind: 'finding', format: 'md', finding, rawLimit: 1 }),
  });
  assert.equal(md.status, 200);
  assert.match(md.headers.get('content-type') ?? '', /text\/markdown/);
  assert.equal(md.headers.get('content-disposition'), 'attachment; filename="venatic-evidence-acme-zeek-test-finding.md"');
  const text = await md.text();
  assert.match(text, /# Venatic evidence pack - acme \/ zeek-test/);
  assert.match(text, /203\.0\.113\.66/);
  assert.match(text, /## Selected raw rows/);

  const jsonRes = await fetch(`${base}/api/evidence`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ tenant: 'acme', label: 'zeek-test', kind: 'finding', format: 'json', finding, rawLimit: 0 }),
  });
  assert.equal(jsonRes.status, 200);
  assert.match(jsonRes.headers.get('content-type') ?? '', /application\/json/);
  const pack = await jsonRes.json();
  assert.equal(pack.schema, 'venatic.evidence.v2');
  assert.equal(pack.manifest.schema, 'venatic.run.v1');
  assert.equal(pack.manifest.filters.hunt, 'beaconing');
  assert.equal(pack.findings[0].subject, '203.0.113.66');
  assert.equal(pack.counts.rawRowsIncluded, 0);

  const queueRes = await fetch(`${base}/api/evidence`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ tenant: 'acme', label: 'zeek-test', kind: 'queue', format: 'json', rawLimit: 0, filters: { severity: 'high' } }),
  });
  assert.equal(queueRes.status, 200);
  const queuePack = await queueRes.json();
  assert.equal(queuePack.manifest.filters.view.severity, 'high');
  assert.ok(queuePack.findings.every((f: any) => f.score >= 70));

  const missingFinding = await postJson('/api/evidence', { tenant: 'acme', kind: 'finding' });
  assert.equal(missingFinding.status, 400);
  assert.match(missingFinding.body.error, /finding is required/);
  const badKind = await postJson('/api/evidence', { tenant: 'acme', kind: 'nope' });
  assert.equal(badKind.status, 400);
});

test('POST /api/import-preview detects sources, reports counts and existing labels', async () => {
  const csvPath = join(dir, 'dns-preview.csv');
  writeFileSync(csvPath, 'host,count\nalpha.example,3\nbeta.example,2\n');
  const freshRes = await postJson('/api/import-preview', { tenant: 'onboard-test', path: csvPath });
  assert.equal(freshRes.status, 202);
  const freshJob = await waitJob(freshRes.body.job.id, 'onboard-test');
  assert.equal(freshJob.status, 'ok', freshJob.error);
  const fresh = freshJob.result;
  assert.equal(fresh.kind, 'dns-csv');
  assert.equal(fresh.label, 'dns-preview');
  assert.equal(fresh.rows, 2);
  assert.equal(fresh.exists, false);
  assert.equal(fresh.importedAt, null);
  assert.ok(Array.isArray(fresh.summary) && fresh.summary.length > 0);

  const zeekPreviewRes = await postJson('/api/import-preview', { tenant: 'onboard-test', path: zeekFixture, label: 'preview-zeek' });
  assert.equal(zeekPreviewRes.status, 202);
  const zeekPreviewJob = await waitJob(zeekPreviewRes.body.job.id, 'onboard-test');
  assert.equal(zeekPreviewJob.status, 'ok', zeekPreviewJob.error);
  const zeekPreview = zeekPreviewJob.result;
  assert.equal(zeekPreview.kind, 'zeek');
  assert.equal(zeekPreview.label, 'preview-zeek');
  assert.ok(zeekPreview.rows > 0);
  assert.equal(zeekPreview.exists, false);

  const importedRes = await postJson('/api/import', { path: csvPath, tenant: 'onboard-test' });
  assert.equal(importedRes.status, 202);
  const importedJob = await waitJob(importedRes.body.job.id, 'onboard-test');
  assert.equal(importedJob.status, 'ok', importedJob.error);
  assert.equal(importedJob.result.label, 'dns-preview');
  assert.equal(importedJob.result.rows, 2);
  const existingRes = await postJson('/api/import-preview', { tenant: 'onboard-test', path: csvPath });
  assert.equal(existingRes.status, 202);
  const existingJob = await waitJob(existingRes.body.job.id, 'onboard-test');
  assert.equal(existingJob.status, 'ok', existingJob.error);
  const existing = existingJob.result;
  assert.equal(existing.exists, true);
  assert.equal(typeof existing.importedAt, 'string');

  const unknownPath = join(dir, 'unknown.txt');
  writeFileSync(unknownPath, 'hello world\n');
  const unknown = await postJson('/api/import-preview', { tenant: 'onboard-test', path: unknownPath });
  assert.equal(unknown.status, 202);
  const unknownJob = await waitJob(unknown.body.job.id, 'onboard-test');
  assert.equal(unknownJob.status, 'error');
  assert.match(unknownJob.error, /could not detect source kind/);
  const missingPath = await postJson('/api/import-preview', { tenant: 'onboard-test' });
  assert.equal(missingPath.status, 400);
  assert.match(missingPath.body.error, /path is required/);
  const notFound = await postJson('/api/import-preview', { tenant: 'onboard-test', path: join(dir, 'nope') });
  assert.equal(notFound.status, 202);
  const notFoundJob = await waitJob(notFound.body.job.id, 'onboard-test');
  assert.equal(notFoundJob.status, 'error');
  assert.match(notFoundJob.error, /path not found/);
});

test('POST /api/import-sample creates and replaces the synthetic sample dataset', async () => {
  const created = await postJson('/api/import-sample', { tenant: 'sample-test' });
  assert.equal(created.status, 200);
  assert.equal(created.body.ok, true);
  assert.equal(created.body.label, 'sample-events');
  assert.equal(created.body.rows, 46);
  assert.ok(created.body.summary.some((s: string) => /synthetic sample data/.test(s)));
  const listed = await getJson('/api/datasets?tenant=sample-test');
  assert.equal(listed.body.length, 1);
  assert.equal(listed.body[0].label, 'sample-events');
  assert.equal(listed.body[0].kind, 'events');
  assert.equal(listed.body[0].row_count, 46);
  const events = await getJson('/api/events?tenant=sample-test&label=sample-events&limit=200');
  assert.equal(events.status, 200);
  assert.equal(events.body.events.length, 46);
  const again = await postJson('/api/import-sample', { tenant: 'sample-test' });
  assert.equal(again.status, 400);
  assert.match(again.body.error, /already exists/);
  const replaced = await postJson('/api/import-sample', { tenant: 'sample-test', replace: true });
  assert.equal(replaced.status, 200);
  assert.equal(replaced.body.rows, 46);
  const missingTenant = await postJson('/api/import-sample', {});
  assert.equal(missingTenant.status, 400);
  assert.match(missingTenant.body.error, /tenant is required/);
});

test('POST /api/demo-tenant seeds deterministic demo data for the first-run workflow', async () => {
  const created = await postJson('/api/demo-tenant', {});
  assert.equal(created.status, 200);
  assert.equal(created.body.ok, true);
  assert.equal(created.body.tenant, 'demo');
  assert.equal(created.body.rows, 52);
  assert.deepEqual(created.body.datasets.map((d: any) => [d.label, d.kind, d.rows]), [
    ['demo-events', 'events', 46],
    ['demo-dns-week1', 'dns', 3],
    ['demo-dns-week2', 'dns', 3],
  ]);
  assert.ok(created.body.summary.some((s: string) => /synthetic demo tenant/.test(s)));
  const listed = await getJson('/api/datasets?tenant=demo');
  assert.equal(listed.body.length, 3);
  const beacon = await getJson('/api/hunt?tenant=demo&hunt=beaconing&min-conns=20');
  assert.equal(beacon.status, 200);
  assert.ok(beacon.body.findings.length >= 1, 'demo beacon is huntable');
  const longs = await getJson('/api/hunt?tenant=demo&hunt=long-conns');
  assert.equal(longs.body.findings.length, 1, 'demo long connection is huntable');
  const again = await postJson('/api/demo-tenant', {});
  assert.equal(again.status, 400);
  assert.match(again.body.error, /already has datasets/);
  const replaced = await postJson('/api/demo-tenant', { replace: true });
  assert.equal(replaced.status, 200);
  assert.equal(replaced.body.rows, 52);
  assert.equal((await getJson('/api/datasets?tenant=demo')).body.length, 3);
});

test('startServe close is idempotent and frees the port', async () => {
  const d = mkdtempSync(join(tmpdir(), 'th-web-close-'));
  const p = join(d, 'close.db');
  const first = await startServe({ db: p, port: 0, open: false, schedulerMs: 0 });
  assert.ok(first.port > 0);
  first.close();
  first.close();
  const second = await startServe({ db: p, port: first.port, open: false, schedulerMs: 0 });
  assert.equal(second.port, first.port);
  second.close();
  try { rmSync(d, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); } catch { /* sqlite may hold files briefly */ }
});

test('installShutdownHandlers exits 0 once then 1 on a second signal and cleans up', () => {
  const beforeInt = process.listenerCount('SIGINT');
  const beforeTerm = process.listenerCount('SIGTERM');
  let closes = 0;
  const exits: number[] = [];
  const cleanup = installShutdownHandlers(() => { closes++; }, (code) => { exits.push(code); });
  assert.equal(process.listenerCount('SIGINT'), beforeInt + 1);
  assert.equal(process.listenerCount('SIGTERM'), beforeTerm + 1);
  process.emit('SIGINT');
  process.emit('SIGTERM');
  process.emit('SIGINT');
  assert.equal(closes, 1);
  assert.deepEqual(exits, [0, 1, 1]);
  cleanup();
  assert.equal(process.listenerCount('SIGINT'), beforeInt);
  assert.equal(process.listenerCount('SIGTERM'), beforeTerm);
  process.emit('SIGINT');
  assert.deepEqual(exits, [0, 1, 1]);
});

test('spawned serve exits 0 on SIGINT', { skip: process.platform === 'win32' ? 'Windows child.kill(SIGINT) terminates abruptly; covered by direct handler tests and manual Windows check' : false }, async (t) => {
  const d = mkdtempSync(join(tmpdir(), 'th-web-sigint-'));
  const p = join(d, 'sig.db');
  const child = spawn(process.execPath, ['--import', 'tsx', 'src/index.ts', 'serve', '--port', '0', '--no-open', '--db', p], { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => {
    try { child.kill('SIGKILL'); } catch { /* already gone */ }
    try { rmSync(d, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); } catch { /* sqlite may hold files briefly */ }
  });
  let out = '';
  child.stdout.on('data', (buf: Buffer) => { out += String(buf); });
  for (let i = 0; i < 100 && !/running at http:\/\/127\.0\.0\.1:\d+/.test(out); i++) {
    await new Promise((res) => setTimeout(res, 50));
  }
  assert.match(out, /running at http:\/\/127\.0\.0\.1:\d+/, 'serve printed its URL');
  child.kill('SIGINT');
  const code = await new Promise<number | null>((res) => child.once('exit', (c) => res(c)));
  assert.equal(code, 0);
});

test('server closes cleanly', () => {
  server.close();
  assert.ok(true);
});

// runs after all tests: everything is closed, so the temp dir can go
after(() => {
  db.close();
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  } catch {
    // windows may still hold the sqlite files briefly; a leftover temp dir is acceptable
  }
});
