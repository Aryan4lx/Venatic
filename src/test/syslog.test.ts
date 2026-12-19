import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { parseSyslogLine, parseFilterlog, parseCiscoAsa, readSyslog } from '../syslog.js';
import { ingestSyslogDataset } from '../ingest.js';
import { openDb } from '../store.js';
import { queryEvents } from '../events.js';
import type { EventRow } from '../store.js';

const PFSENSE =
  '<134>Oct 31 20:14:00 fw01 filterlog: 5,2,0,1667247240,igc0,match,block,in,4,0x0,,64,41044,0,DF,6,tcp,60,192.0.2.10,203.0.113.5,41044,443,0,S,123456789,0,65535,65535,,0,0';

const ASA_BUILD =
  '<166>Oct 31 20:15:00 asa01 %ASA-6-302013: Built inbound TCP connection 12345 for outside:198.51.100.7/51234 (198.51.100.7/51234) to inside:10.0.0.5/443 (10.0.0.5/443)';

const ASA_TEARDOWN =
  '<166>Oct 31 20:15:30 asa01 %ASA-6-302014: Teardown TCP connection 12345 for outside:198.51.100.7/51234 to inside:10.0.0.5/443 duration 0:00:05 bytes 1234';

const FORTI =
  '<188>date=2026-10-31 time=20:14:00 tz=+0330 type="traffic" srcip=192.0.2.10 srcport=42050 srcintf="wan1" dstip=203.0.113.5 dstport=123 dstintf="port5" proto=17 duration=0 sentbyte=0 rcvdbyte=0';

const IIS =
  'Oct 31 18:28:29 WSUS IISWebLog 2026-10-31 14:57:47 W3SVC1343212632 WSUS 192.0.2.20 POST /ApiRemoting30/WebService.asmx - 8530 WSUS\\jdoe 192.0.2.20 HTTP/1.1 Mozilla/4.0 - - wsus:8530 200 0 0 711 1371 7';

test('parseSyslogLine maps RFC3164 pfSense filterlog rows', () => {
  const p = parseSyslogLine(PFSENSE, 2026);
  assert.ok(p);
  assert.equal(p.kind, 'pfsense');
  assert.equal(p.event.ts, Date.UTC(2026, 9, 31, 20, 14, 0));
  assert.equal(p.event.src_ip, '192.0.2.10');
  assert.equal(p.event.src_port, 41044);
  assert.equal(p.event.dst_ip, '203.0.113.5');
  assert.equal(p.event.dst_port, 443);
  assert.equal(p.event.proto, 'tcp');
  assert.equal(p.event.bytes_sent, 60);
  assert.equal(p.event.raw_line, PFSENSE);
});

test('parseSyslogLine maps Cisco ASA build and teardown with zones, duration and bytes', () => {
  const build = parseSyslogLine(ASA_BUILD, 2026);
  assert.ok(build);
  assert.equal(build.kind, 'cisco');
  assert.equal(build.event.src_ip, '198.51.100.7');
  assert.equal(build.event.src_port, 51234);
  assert.equal(build.event.dst_ip, '10.0.0.5');
  assert.equal(build.event.dst_port, 443);
  assert.equal(build.event.proto, 'tcp');
  assert.equal(build.event.src_zone, 'outside');
  assert.equal(build.event.dst_zone, 'inside');
  assert.equal(build.event.ts, Date.UTC(2026, 9, 31, 20, 15, 0));

  const teardown = parseSyslogLine(ASA_TEARDOWN, 2026);
  assert.ok(teardown);
  assert.equal(teardown.event.duration_ms, 5000);
  assert.equal(teardown.event.bytes_sent, 1234);
  assert.equal(teardown.event.raw_line, ASA_TEARDOWN);
});

test('parseSyslogLine maps FortiOS KV and IIS lines inside syslog frames', () => {
  const forti = parseSyslogLine(FORTI, 2026);
  assert.ok(forti);
  assert.equal(forti.kind, 'fortinet');
  assert.equal(forti.event.src_ip, '192.0.2.10');
  assert.equal(forti.event.dst_port, 123);
  assert.equal(forti.event.proto, 'udp');
  assert.equal(forti.event.ts, Date.parse('2026-10-31T20:14:00+03:30'));
  assert.equal(forti.event.raw_line, FORTI);

  const iis = parseSyslogLine(IIS, 2026);
  assert.ok(iis);
  assert.equal(iis.kind, 'iis');
  assert.equal(iis.event.src_ip, '192.0.2.20');
  assert.equal(iis.event.method, 'POST');
  assert.equal(iis.event.uri, '/ApiRemoting30/WebService.asmx');
  assert.equal(iis.event.status, 200);
  assert.equal(iis.event.dst_host, 'wsus');
  assert.equal(iis.event.raw_line, IIS);
});

test('parseSyslogLine handles RFC5424 structured data and retains unknown lines raw-only', () => {
  const rfc5424 = '<34>1 2026-10-31T20:14:00.000Z fw01 app - ID47 [exampleSDID@32473 iut="3" eventSource="App"] audit denied for jdoe';
  const p = parseSyslogLine(rfc5424, 2026);
  assert.ok(p);
  assert.equal(p.kind, 'raw');
  assert.equal(p.event.raw_line, rfc5424);
  assert.equal(p.event.ts, Date.parse('2026-10-31T20:14:00Z'));
  assert.equal(p.event.src_ip, undefined);

  const generic = '<13>Oct 31 18:00:00 host app: something happened';
  const g = parseSyslogLine(generic, 2026);
  assert.ok(g);
  assert.equal(g.kind, 'raw');
  assert.equal(g.event.ts, Date.UTC(2026, 9, 31, 18, 0, 0));
  assert.equal(g.event.raw_line, generic);

  assert.equal(parseSyslogLine('   ', 2026), null);
});

test('parseFilterlog and parseCiscoAsa reject non-matching input', () => {
  assert.equal(parseFilterlog('filterlog: 1,2,3', null), null);
  assert.equal(parseCiscoAsa('%ASA-6-302013: Built inbound TCP connection 1 for malformed', null), null);
  assert.equal(parseCiscoAsa('%ASA-6-106100: access-list denied', null), null);
});

test('readSyslog counts kinds, skips empty lines, and supports gzip', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-syslog-'));
  try {
    const file = join(dir, 'fw.log.gz');
    writeFileSync(
      file,
      gzipSync(Buffer.from([PFSENSE, '', ASA_BUILD, FORTI, '<13>Oct 31 18:00:00 host app: unknown'] .join('\n'), 'utf8')),
    );
    const rows: EventRow[] = [];
    const res = await readSyslog(file, (e) => rows.push(e), 2026);
    assert.equal(res.rows, 4);
    assert.equal(res.pfsense, 1);
    assert.equal(res.cisco, 1);
    assert.equal(res.fortinet, 1);
    assert.equal(res.rawOnly, 1);
    assert.equal(res.skipped, 1);
    assert.equal(rows.length, 4);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestSyslogDataset imports rows with counts and keeps raw lines searchable', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-syslog-ingest-'));
  try {
    const file = join(dir, 'fw.log');
    writeFileSync(file, [PFSENSE, '', ASA_TEARDOWN, '<13>Oct 31 18:00:00 host app: generic note'].join('\n'), 'utf8');
    const db = openDb(join(dir, 'syslog.db'));
    try {
      const res = await ingestSyslogDataset(db, { tenant: 't', label: 'fw-sys', target: file });
      assert.equal(res.rows, 3);
      assert.equal(res.skipped, 1);
      assert.match(res.summary.join('\n'), /fortinet: 0, iis: 0, pfsense: 1, cisco: 1, raw-only retained: 1, skipped 1 empty lines/);
      const rows = db.prepare('SELECT src_ip, dst_ip, raw_line FROM events ORDER BY id').all() as { src_ip: string | null; dst_ip: string | null; raw_line: string }[];
      assert.equal(rows[0].src_ip, '192.0.2.10');
      assert.equal(rows[1].dst_ip, '10.0.0.5');
      assert.equal(rows[2].src_ip, null);
      const found = queryEvents(db, 't', { label: 'fw-sys', q: 'generic note' });
      assert.equal(found.events.length, 1);
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
