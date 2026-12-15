import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readdirSync, readFileSync, existsSync, mkdirSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, HostWriter, EventWriter, refreshRowCount } from '../store.js';
import { startServe, sweepStaleStage, callLlm } from '../web/server.js';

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
  assert.equal(imp.status, 200);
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
  assert.equal(imp.status, 200);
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
  const imp = await postJson('/api/import', { kind: 'zeek', path: `${s.body.dir}\\conn.log`, tenant: 'stage-test', label: 'staged-single', cleanup: true });
  assert.equal(imp.status, 200);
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
  assert.equal(imp.status, 400);
  assert.match(imp.body.error, /unknown ingest kind/);
  assert.equal(existsSync(s.body.dir), false, 'failure path cleaned the staged dir');
});

// ---------- LLM briefing (/api/brief) ----------

interface MockLlm { url: string; requests: string[]; server: import('node:http').Server }

async function startMockLlm(reply: (reqBody: any) => { status: number; body: string }): Promise<MockLlm> {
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
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', res));
  const port = (server.address() as import('node:net').AddressInfo).port;
  return { url: `http://127.0.0.1:${port}`, requests, server };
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
  process.env.THREATHUNT_LLM_URL = 'set-in-test';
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

test('POST /api/brief without LLM env vars returns 400 naming both vars', async () => {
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
