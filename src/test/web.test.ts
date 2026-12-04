import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, HostWriter, EventWriter, refreshRowCount } from '../store.js';
import { startServe } from '../web/server.js';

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
p2.add({ ts: 2600, src_ip: '10.5.0.7', dst_ip: '10.5.0.9', dst_port: 80, proto: 'tcp' });
p2.flush();

const server = await startServe({ db: dbPath, port: 0, open: false });
const base = `http://127.0.0.1:${server.port}`;

async function getJson(path: string): Promise<{ status: number; body: any }> {
  const res = await fetch(base + path);
  return { status: res.status, body: await res.json() };
}

test('server serves the dashboard html and chart.js asset', async () => {
  const html = await (await fetch(base + '/')).text();
  assert.ok(html.includes('venatic'), 'app html served');
  const js = await fetch(base + '/chart.umd.js');
  assert.equal(js.status, 200);
  assert.match(js.headers.get('content-type') ?? '', /javascript/);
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
});

test('GET /api/diff errors are clean 400s', async () => {
  const r1 = await getJson('/api/diff?tenant=acme&from=missing&to=week2');
  assert.equal(r1.status, 400);
  assert.match(r1.body.error, /no dataset 'missing'/);
  const r2 = await getJson('/api/diff');
  assert.equal(r2.status, 400);
  assert.match(r2.body.error, /tenant is required/);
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

const zeekFixture = join(import.meta.dirname, '..', '..', 'fixtures', 'zeek');

test('POST /api/import ingests a zeek directory', async () => {
  const { status, body } = await postJson('/api/import', { kind: 'zeek', path: zeekFixture, tenant: 'gui-test', label: 'gui-zeek' });
  assert.equal(status, 200);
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
  const { status, body } = await postJson('/api/import', { kind: 'zeek', path: zeekFixture, tenant: 'gui-test', label: 'gui-zeek' });
  assert.equal(status, 400);
  assert.match(body.error, /already exists/);
  const ok = await postJson('/api/import', { kind: 'zeek', path: zeekFixture, tenant: 'gui-test', label: 'gui-zeek', replace: true });
  assert.equal(ok.status, 200);
});

test('POST /api/import errors are clean 400s', async () => {
  const badKind = await postJson('/api/import', { kind: 'tar', path: zeekFixture, tenant: 'gui-test' });
  assert.equal(badKind.status, 400);
  assert.match(badKind.body.error, /unknown ingest kind/);
  const noPath = await postJson('/api/import', { kind: 'zeek', tenant: 'gui-test' });
  assert.equal(noPath.status, 400);
  const missing = await postJson('/api/import', { kind: 'zeek', path: join(zeekFixture, 'nope'), tenant: 'gui-test' });
  assert.equal(missing.status, 400);
  assert.ok(String(missing.body.error).length > 0);
});

test('POST /api/ml-train trains on the tenant events dataset', async () => {
  const { status, body } = await postJson('/api/ml-train', { tenant: 'ml-gui', epochs: 2 });
  assert.equal(status, 200);
  assert.equal(body.hosts, 30);
  assert.equal(body.epochs, 2);
  assert.equal(typeof body.finalLoss, 'number');
  const bad = await postJson('/api/ml-train', { tenant: 'gui-test', label: 'missing' });
  assert.equal(bad.status, 400);
  assert.match(bad.body.error, /no dataset 'missing'/);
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

test('password auth guards the API when configured', async () => {
  const locked = await startServe({ db: dbPath, port: 0, open: false, password: 's3cret' });
  const lb = `http://127.0.0.1:${locked.port}`;
  const shell = await fetch(lb + '/');
  assert.equal(shell.status, 200); // the app shell loads, then the UI prompts
  const noTok = await fetch(lb + '/api/tenants');
  assert.equal(noTok.status, 401);
  const noTokEvents = await fetch(lb + '/api/events');
  assert.equal(noTokEvents.status, 401); // the drill-down route sits behind the same gate
  const bad = await fetch(lb + '/api/tenants', { headers: { 'x-venatic-token': 'wrong' } });
  assert.equal(bad.status, 401);
  const ok = await fetch(lb + '/api/tenants', { headers: { 'x-venatic-token': 's3cret' } });
  assert.equal(ok.status, 200);
  locked.close();
});

test('VENATIC_PASSWORD env enables the same guard', async () => {
  process.env.VENATIC_PASSWORD = 'envpass';
  try {
    const srv = await startServe({ db: dbPath, port: 0, open: false });
    const b = `http://127.0.0.1:${srv.port}`;
    assert.equal((await fetch(b + '/api/tenants')).status, 401);
    assert.equal((await fetch(b + '/api/tenants', { headers: { 'x-venatic-token': 'envpass' } })).status, 200);
    srv.close();
  } finally {
    delete process.env.VENATIC_PASSWORD;
  }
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
