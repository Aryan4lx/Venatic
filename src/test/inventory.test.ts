import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync, crc32 } from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import { readXlsx } from '../xlsx.js';
import { parseInventorySheet, importInventory, tenantInventory } from '../inventory.js';
import { ip2long } from '../ranges.js';
import { openDb, createDataset } from '../store.js';

// --- minimal stored/deflated zip builder (enough for our reader, real EOCD/central dir) ---
type ZipEntry = { name: string; data: Buffer; method: 0 | 8 };

function buildXlsx(entries: Record<string, string>, method: 0 | 8 = 0): Buffer {
  const parts: ZipEntry[] = Object.entries(entries).map(([name, s]) => ({
    name,
    data: method === 8 ? deflateRawSync(Buffer.from(s, 'utf8')) : Buffer.from(s, 'utf8'),
    method,
  }));
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const p of parts) {
    const crc = crc32(p.data) >>> 0;
    const nameBuf = Buffer.from(p.name, 'utf8');
    const storedLen = Buffer.byteLength(p.name, 'utf8') === nameBuf.length ? p.data.length : p.data.length;
    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(p.method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(storedLen, 18);
    local.writeUInt32LE(p.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);
    locals.push(local, p.data);
    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(p.method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(storedLen, 20);
    central.writeUInt32LE(p.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    centrals.push(central);
    offset += local.length + p.data.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(parts.length, 8);
  eocd.writeUInt16LE(parts.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, cd, eocd]);
}

const WORKBOOK_HIDDEN_FIRST = {
  'xl/workbook.xml':
    '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ' +
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' +
    '<sheet name="Cover" sheetId="1" state="hidden" r:id="rId1"/>' +
    '<sheet name="Audit" sheetId="2" r:id="rId2"/></sheets></workbook>',
  'xl/_rels/workbook.xml.rels':
    '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/cover.xml"/>' +
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/audit.xml"/>' +
    '</Relationships>',
  'xl/worksheets/cover.xml':
    '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>prose cover sheet</t></is></c></row></sheetData></worksheet>',
  'xl/worksheets/audit.xml':
    '<worksheet><sheetData>' +
    '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>' +
    '<row r="2"><c r="A2"><v>42</v></c><c r="B2" t="inlineStr"><is><t>hello world</t></is></c></row>' +
    '</sheetData></worksheet>',
  'xl/sharedStrings.xml':
     '<?xml version="1.0"?><sst><si><t>Server Name</t></si><si><t>IP Address</t></si></sst>',
};

test('readXlsx decodes XML entities in shared and inline text', () => {
  const entries = {
    ...WORKBOOK_HIDDEN_FIRST,
    'xl/sharedStrings.xml':
      '<?xml version="1.0"?><sst><si><t>AT&amp;T &#80;roxy</t></si><si><t>&lt;Server&gt; Name</t></si></sst>',
    'xl/worksheets/audit.xml':
      '<worksheet><sheetData>' +
      '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>R&amp;D &lt;lab&gt;</t></is></c></row>' +
      '</sheetData></worksheet>',
  };
  const grid = readXlsx(buildXlsx(entries));
  assert.equal(grid[0][0], 'AT&T Proxy'); // shared string: named + numeric entity
  assert.equal(grid[0][1], 'R&D <lab>'); // inline string: named entities
});

test('readXlsx picks the first VISIBLE sheet via workbook.xml, not sheet1.xml', () => {
  const entries = {
    ...WORKBOOK_HIDDEN_FIRST,
    'xl/worksheets/cover.xml':
      '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>',
  };
  const grid = readXlsx(buildXlsx(entries));
  assert.deepEqual(grid, [
    ['Server Name', 'IP Address'],
    ['42', 'hello world'],
  ]);
});

test('readXlsx inflates deflated parts (method 8, what real xlsx files use)', () => {
  const grid = readXlsx(buildXlsx(WORKBOOK_HIDDEN_FIRST, 8));
  assert.deepEqual(grid, [
    ['Server Name', 'IP Address'],
    ['42', 'hello world'],
  ]);
});

test('parseInventorySheet: synonym headers, cidr vs ip vs name-only rows, garbage error', () => {
  const res = parseInventorySheet([
    ['Server Name', 'IP Address', 'Subnet', 'Site', 'Role'],
    ['srv01', '10.7.0.5', '', 'HQ', 'server'],
    ['branch net', '', '10.7.0.0/24', 'Branch', ''],
    ['legacy mainframe', '', '', '', ''],
    ['', '', '', '', ''],
  ]);
  assert.ok(!('error' in res), 'expected a successful parse');
  assert.equal(res.skipped, 0);
  const range = res.assets.find((a) => a.kind === 'range');
  assert.ok(range);
  assert.equal(range.cidr, '10.7.0.0/24');
  assert.equal(range.ipStart, ip2long('10.7.0.0'));
  assert.equal(range.ipEnd, ip2long('10.7.0.255'));
  const host = res.assets.find((a) => a.kind === 'host' && a.ip !== null);
  assert.ok(host);
  assert.equal(host.ip, '10.7.0.5');
  assert.equal(host.name, 'srv01');
  assert.equal(host.site, 'HQ');
  assert.equal(host.role, 'server');
  const nameOnly = res.assets.find((a) => a.kind === 'host' && a.ip === null);
  assert.ok(nameOnly);
  assert.equal(nameOnly.name, 'legacy mainframe');

  // a row with BOTH an ip and a subnet is a host - the subnet column is context, not a range declaration
  const both = parseInventorySheet([
    ['Server Name', 'IP Address', 'Subnet'],
    ['srv02', '10.7.0.6', '10.7.0.0/24'],
  ]);
  assert.ok(!('error' in both));
  assert.equal(both.assets.length, 1);
  assert.equal(both.assets[0].kind, 'host');
  assert.equal(both.assets[0].ip, '10.7.0.6');
  assert.equal(both.assets[0].cidr, null);

  const garbage = parseInventorySheet([['quarterly notes'], ['please review the numbers']]);
  assert.ok('error' in garbage);
  assert.match(garbage.error, /no recognizable columns/);
});

function withDb(fn: (db: DatabaseSync, path: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-inv-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    fn(db, join(dir, 'test.db'));
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

const INVENTORY_ROWS: string[][] = [
  ['Server Name', 'IP Address', 'Subnet', 'Site', 'Role'],
  ['srv01', '10.7.0.5', '', 'HQ', 'server'],
  ['branch net', '', '10.7.0.0/24', 'Branch', ''],
  ['legacy mainframe', '', '', '', ''],
];

test('assets migration: fresh db creates the table, reopen is a no-op', () => {
  withDb((db, path) => {
    assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets'").get());
    const db2 = openDb(path); // second handle: migration path must be a no-op
    assert.ok(db2.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets'").get());
    db2.close();
  });
});

test('importInventory: upsert by key, replace clears the tenant first', () => {
  withDb((db) => {
    const first = importInventory(db, 'acme', INVENTORY_ROWS, {});
    assert.equal(first.added, 3);
    assert.equal(first.updated, 0);
    assert.equal(first.skipped, 0);

    const again = importInventory(db, 'acme', INVENTORY_ROWS, {});
    assert.equal(again.added, 0);
    assert.equal(again.updated, 3);

    const replaced = importInventory(db, 'acme', INVENTORY_ROWS, { replace: true });
    assert.equal(replaced.added, 3);
    const count = db.prepare('SELECT COUNT(*) AS n FROM assets WHERE tenant = ?').get('acme') as { n: number };
    assert.equal(count.n, 3);
    assert.match(replaced.note ?? '', /name-only/);
  });
});

// --- reconciliation (tenantInventory) ---

interface EvFix {
  ts?: number | null; src_ip?: string | null; src_port?: number | null; dst_ip?: string | null;
  dst_port?: number | null; dst_host?: string | null; proto?: string | null; duration_ms?: number | null;
  bytes_sent?: number | null; bytes_recv?: number | null; rcode?: number | null; qtype?: number | null; method?: string | null;
}

function insertEvent(db: DatabaseSync, ds: number, e: EvFix): void {
  db.prepare(
    'INSERT INTO events (dataset_id, ts, src_ip, src_port, dst_ip, dst_port, dst_host, proto, duration_ms, bytes_sent, bytes_recv, rcode, qtype, method) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(
    ds, e.ts ?? null, e.src_ip ?? null, e.src_port ?? null, e.dst_ip ?? null, e.dst_port ?? null,
    e.dst_host ?? null, e.proto ?? null, e.duration_ms ?? null, e.bytes_sent ?? null, e.bytes_recv ?? null,
    e.rcode ?? null, e.qtype ?? null, e.method ?? null
  );
}

function setupTenant(db: DatabaseSync): number {
  importInventory(db, 'acme', INVENTORY_ROWS, {});
  return createDataset(db, 'acme', 'w1', 'events').id;
}

test('tenantInventory: observed internal ip outside declared ranges -> undeclared-ip 80', () => {
  withDb((db) => {
    const ds = setupTenant(db);
    insertEvent(db, ds, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.9.9.9', dst_port: 443 });
    const r = tenantInventory(db, 'acme');
    const und = r.findings.filter((f) => f.kind === 'undeclared-ip');
    assert.equal(und.length, 1);
    assert.equal(und[0].subject, '10.9.9.9');
    assert.equal(und[0].score, 80);
    assert.equal(r.summary.observedIps, 2);
    assert.equal(r.summary.undeclared, 1);
  });
});

test('tenantInventory: declared host never observed -> declared-never-seen 40, clears once seen', () => {
  withDb((db) => {
    const ds = setupTenant(db);
    const never = () => tenantInventory(db, 'acme').findings.filter((f) => f.kind === 'declared-never-seen');
    assert.equal(never().length, 2); // srv01 (10.7.0.5) and legacy mainframe (name-only)
    assert.match(never()[0].detail, /10\.7\.0\.5|legacy mainframe/);
    insertEvent(db, ds, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.3.0.1', dst_port: 80 });
    const left = never();
    assert.equal(left.length, 1);
    assert.match(left[0].detail, /legacy mainframe/);
  });
});

test('tenantInventory: name-only asset matches by dst_host, case-insensitive', () => {
  withDb((db) => {
    const ds = setupTenant(db);
    insertEvent(db, ds, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.3.0.1', dst_host: 'LEGACY Mainframe' });
    const mainframe = tenantInventory(db, 'acme').findings.filter(
      (f) => f.kind === 'declared-never-seen' && /mainframe/i.test(f.detail)
    );
    assert.equal(mainframe.length, 0); // matched by hostname despite undeclared IP
  });
});

test('tenantInventory: declared server with no observed inbound service conns -> server-never-serving 35', () => {
  withDb((db) => {
    const ds = setupTenant(db);
    insertEvent(db, ds, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.3.0.1', dst_port: 80 });
    const serving = () => tenantInventory(db, 'acme').findings.filter((f) => f.kind === 'server-never-serving');
    assert.equal(serving().length, 1);
    assert.equal(serving()[0].subject, '10.7.0.5');
    assert.equal(serving()[0].score, 35);
    // non-service inbound ports must NOT clear it (finding detail says service-port)
    insertEvent(db, ds, { ts: 1500, src_ip: '10.3.0.9', dst_ip: '10.7.0.5', dst_port: 6881 });
    assert.equal(serving().length, 1);
    // inbound service conn clears it
    insertEvent(db, ds, { ts: 2000, src_ip: '10.3.0.1', dst_ip: '10.7.0.5', dst_port: 445 });
    assert.equal(serving().length, 0);
  });
});

function insertZeekHost(db: DatabaseSync, ds: number, ip: string, hostnames: string[], macs = ['AA:BB:CC:DD:EE:FF']): void {
  db.prepare('INSERT INTO zeek_hosts (dataset_id, ip, hostnames, macs) VALUES (?, ?, ?, ?)').run(ds, ip, JSON.stringify(hostnames), JSON.stringify(macs));
}

function insertZeekService(db: DatabaseSync, ds: number, ip: string, port: number, proto: string, service: string): void {
  db.prepare('INSERT INTO zeek_services (dataset_id, ip, port, proto, service) VALUES (?, ?, ?, ?, ?)').run(ds, ip, port, proto, service);
}

function insertZeekSoftware(db: DatabaseSync, ds: number, ip: string, name: string, version = '1.0', type = 'HTTP::BROWSER'): void {
  db.prepare('INSERT INTO zeek_software (dataset_id, ip, name, version, software_type) VALUES (?, ?, ?, ?, ?)').run(ds, ip, name, version, type);
}

test('tenantInventory: asset-only Zeek inventory counts as observed, matches names, and known services clear server-never-serving', () => {
  withDb((db) => {
    importInventory(db, 'acme', INVENTORY_ROWS, {});
    const ds = createDataset(db, 'acme', 'zeek-inv', 'zeek-assets').id;
    insertZeekHost(db, ds, '10.7.0.5', ['srv01']);
    insertZeekHost(db, ds, '10.7.0.50', ['LEGACY Mainframe']);
    insertZeekHost(db, ds, '10.9.9.9', ['rogue']);
    insertZeekHost(db, ds, '203.0.113.5', ['external.example']);
    insertZeekService(db, ds, '10.7.0.5', 443, 'tcp', 'ssl');
    const r = tenantInventory(db, 'acme');
    assert.equal(r.summary.observedIps, 3); // internal v4 only; external asset excluded
    assert.deepEqual(r.findings.map((f) => `${f.kind}:${f.subject}`).sort(), ['undeclared-ip:10.9.9.9']);
    // without known_services evidence the declared server is still flagged as not serving
    db.prepare('DELETE FROM zeek_services WHERE dataset_id = ?').run(ds);
    const r2 = tenantInventory(db, 'acme');
    assert.deepEqual(r2.findings.filter((f) => f.kind === 'server-never-serving').map((f) => f.subject), ['10.7.0.5']);
  });
});

test('tenantInventory: event and Zeek observed IPs union without double counting', () => {
  withDb((db) => {
    const ev = setupTenant(db);
    const za = createDataset(db, 'acme', 'zeek-inv', 'zeek-assets').id;
    insertEvent(db, ev, { ts: 1000, src_ip: '10.7.0.5', dst_ip: '10.9.9.10', dst_port: 443 });
    insertEvent(db, ev, { ts: 1500, src_ip: '203.0.113.1', dst_ip: '10.7.0.5', dst_port: 443 });
    insertZeekHost(db, za, '10.7.0.5', ['srv01']);
    insertZeekHost(db, za, '10.11.11.11', ['host11']);
    insertZeekService(db, za, '10.11.11.12', 443, 'tcp', 'ssl');
    insertZeekSoftware(db, za, '10.11.11.13', 'nginx', '1.24.0', 'HTTP::SERVER');
    const r = tenantInventory(db, 'acme');
    assert.equal(r.summary.observedIps, 5);
    assert.deepEqual(
      r.findings.filter((f) => f.kind === 'undeclared-ip').map((f) => f.subject).sort(),
      ['10.11.11.11', '10.11.11.12', '10.11.11.13', '10.9.9.10'],
    );
    assert.equal(r.findings.filter((f) => f.kind === 'server-never-serving').length, 0);
    assert.equal(r.findings.filter((f) => f.kind === 'declared-never-seen').length, 1); // legacy mainframe still unseen
  });
});

test('tenantInventory: IPv6 hosts reconcile exactly by string, never flagged undeclared', () => {
  withDb((db) => {
    importInventory(db, 'acme', [
      ['Server Name', 'IP Address'],
      ['gw6', 'fe80::5'],
    ], {});
    const ds = createDataset(db, 'acme', 'w1', 'events').id;
    insertEvent(db, ds, { ts: 1000, src_ip: 'fe80::5', dst_ip: 'fe80::6' });
    const r = tenantInventory(db, 'acme');
    assert.equal(r.findings.length, 0); // seen by exact string; v6 out of undeclared scope
    assert.equal(r.summary.observedIps, 0); // observedIps counts internal v4 only
  });
});
