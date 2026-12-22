import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseFortiKv, parseIisRaw, readSiem } from '../siem.js';
import type { EventRow } from '../store.js';

// sanitized FortiOS lines in the exact shape of real exports
const FORTI_TRAFFIC =
  '<188>date=2026-10-31 time=20:14:00 devname="FGT-example-Active" devid="FG5H0E0000000000" eventtime=1793465034986126239 tz="+0330" logid="0000000007" type="traffic" subtype="forward" level="warning" vd="root" srcip=172.20.21.40 srcname="172.20.21.40" srcport=42050 srcintf="wan1" srcintfrole="undefined" dstip=198.51.100.9 dstname="pool.ntp.org" dstport=123 dstintf="port5" dstintfrole="wan" srccountry="Reserved" dstcountry="United States" sessionid=12345678 proto=17 action="deny" policyid=0 policytype="policy" service="NTP" trandisp="noop" duration=0 sentbyte=0 rcvdbyte=0 sentpkt=0 rcvdpkt=0 msg="Denied by forward policy check (policy 0)"';

const FORTI_DNS_BROKEN_QUOTE =
  '<190>date=2026-10-31 time=20:14:38 devname="FGT-example-Active" devid="FG5H0E0000000000" eventtime=1793465078221852380 tz="+0330" logid="1501054805" type="utm" subtype="dns" eventtype="dns-response" level="information" vd="root" policyid=0 sessionid=0 user=" dstuser=" srcport=0 srcintf="unknown-0" srcintfrole="undefined" dstip=192.168.1.1 dstport=53 dstcountry="Reserved" dstintf="unknown-0" dstintfrole="undefined" proto=17 xid=980 qname="3.91.20.10.in-addr.arpa" qtype="PTR" qtypeval=12 qclass="IN" action="pass"';

const FORTI_WEBFILTER =
  '<189>date=2026-10-31 time=20:15:00 devname="FGT-example-Active" devid="FG5H0E0000000000" tz="+0330" logid="0316013057" type="utm" subtype="webfilter" eventtype="ftgd_blk" level="warning" vd="root" policyid=7 sessionid=12345679 srcip=172.20.21.40 srcport=51234 srcintf="port1" srcintfrole="lan" dstip=203.0.113.50 dstport=443 dstintf="wan1" dstintfrole="wan" proto=6 hostname="Evil.Example.COM" url="/gate.php?id=1" httpmethod="POST" http_user_agent="Mozilla/5.0 test" action="blocked" msg="URL belongs to a denied category"';

const FORTI_WEBFILTER_BARE =
  '<188>date=2026-10-31 time=20:14:00 tz="+0330" type="utm" subtype="webfilter" action="blocked" msg="category matching"';

const IIS_LINE =
  ' <13>Oct 31 18:28:29 WSUS IISWebLog 2026-10-31 14:57:47 W3SVC1343212632 WSUS fe80::e19a:152f:d123:fd80%15 POST /ApiRemoting30/WebService.asmx - 8530 WSUS\\Administrator fe80::e19a:152f:d123:fd80%15 HTTP/1.1 Mozilla/4.0+(compatible;+MSIE+6.0;+MS+Web+Services+Client+Protocol+4.0.30319.42000) - - wsus:8530 200 0 0 711 1371 7';

test('parseFortiKv maps traffic logs: ips, ports, proto, duration, bytes, timestamp with tz', () => {
  const e = parseFortiKv(FORTI_TRAFFIC);
  assert.ok(e);
  assert.equal(e.src_ip, '172.20.21.40');
  assert.equal(e.src_port, 42050);
  assert.equal(e.dst_ip, '198.51.100.9');
  assert.equal(e.dst_port, 123);
  assert.equal(e.proto, 'udp');
  assert.equal(e.duration_ms, 0);
  assert.equal(e.bytes_sent, 0);
  assert.equal(e.bytes_recv, 0);
  // 2026-10-31 20:14:00 +03:30 == 16:44:00 UTC
  assert.equal(e.ts, Date.parse('2026-10-31T20:14:00+03:30'));
  assert.equal(e.raw_line, FORTI_TRAFFIC);
});

test('parseFortiKv maps utm/dns logs and survives a broken user= quote', () => {
  const e = parseFortiKv(FORTI_DNS_BROKEN_QUOTE);
  assert.ok(e);
  assert.equal(e.dst_host, '3.91.20.10.in-addr.arpa');
  assert.equal(e.qtype, 'PTR');
  assert.equal(e.proto, 'udp');
  assert.equal(e.dst_ip, '192.168.1.1');
  assert.equal(e.dst_port, 53);
  assert.equal(e.raw_line, FORTI_DNS_BROKEN_QUOTE);
});

test('parseFortiKv maps webfilter logs into web request fields', () => {
  const e = parseFortiKv(FORTI_WEBFILTER);
  assert.ok(e);
  assert.equal(e.dst_host, 'evil.example.com');
  assert.equal(e.uri, '/gate.php?id=1');
  assert.equal(e.method, 'POST');
  assert.equal(e.user_agent, 'Mozilla/5.0 test');
  assert.equal(e.src_ip, '172.20.21.40');
  assert.equal(e.src_port, 51234);
  assert.equal(e.dst_ip, '203.0.113.50');
  assert.equal(e.dst_port, 443);
  assert.equal(e.proto, 'tcp');
  assert.equal(e.src_zone, 'port1');
  assert.equal(e.dst_zone, 'wan1');
  assert.equal(e.ts, Date.parse('2026-10-31T20:15:00+03:30'));
  assert.equal(e.raw_line, FORTI_WEBFILTER);
  const legacy = parseFortiKv('type="webfilter" hostname="legacy.example" url="/x"');
  assert.ok(legacy);
  assert.equal(legacy.dst_host, 'legacy.example');
  assert.equal(legacy.uri, '/x');
});

test('parseFortiKv maps traffic action, policy, app, user and zone-role fields', () => {
  const deny = parseFortiKv(FORTI_TRAFFIC);
  assert.ok(deny);
  assert.equal(deny.action, 'deny');
  assert.equal(deny.rule_id, '0');
  assert.equal(deny.session_id, '12345678');
  assert.equal(deny.src_zone, 'wan1');
  assert.equal(deny.dst_zone, 'port5');
  assert.equal(deny.src_zone_role, 'undefined');
  assert.equal(deny.dst_zone_role, 'wan');
  assert.equal(deny.severity, 'warning');

  const accept = parseFortiKv(
    '<188>date=2026-10-31 time=20:16:00 devname="FGT-example-Active" tz="+0330" type="traffic" subtype="forward" level="notice" srcip=10.0.0.5 srcport=51000 srcintf="port1" srcintfrole="lan" dstip=203.0.113.20 dstport=443 dstintf="wan1" dstintfrole="wan" proto=6 action="accept" policyid=42 app="SSL" appcat="Network.Service" sessionid=987654 user="jsmith" duration=10 sentbyte=500000 rcvdbyte=100000',
  );
  assert.ok(accept);
  assert.equal(accept.action, 'allow');
  assert.equal(accept.rule_id, '42');
  assert.equal(accept.app, 'SSL');
  assert.equal(accept.app_category, 'Network.Service');
  assert.equal(accept.session_id, '987654');
  assert.equal(accept.user_name, 'jsmith');
  assert.equal(accept.src_zone, 'port1');
  assert.equal(accept.dst_zone, 'wan1');
  assert.equal(accept.src_zone_role, 'lan');
  assert.equal(accept.dst_zone_role, 'wan');
  assert.equal(accept.severity, 'notice');
});

test('parseFortiKv normalizes utm DNS rcode values', () => {
  const numeric = parseFortiKv('type="utm" subtype="dns" srcip=10.0.0.5 srcintf="port1" dstip=192.168.1.1 dstintf="lan" proto=17 qname="bad.example" rcode=3');
  assert.ok(numeric);
  assert.equal(numeric.rcode, 'NXDOMAIN');
  const symbolic = parseFortiKv('type="utm" subtype="dns" srcip=10.0.0.5 dstip=192.168.1.1 qname="ok.example" rcode="NOERROR"');
  assert.ok(symbolic);
  assert.equal(symbolic.rcode, 'NOERROR');
});

test('parseFortiKv maps utm virus, ips and app-ctrl rows', () => {
  const virus = parseFortiKv(
    '<189>date=2026-10-31 time=20:16:10 devname="FGT-example-Active" tz="+0330" type="utm" subtype="virus" eventtype="virus" level="warning" srcip=10.0.0.5 srcport=52000 srcintf="port1" dstip=203.0.113.50 dstport=80 dstintf="wan1" proto=6 action="blocked" virus="EICAR_Test_File" filename="eicar.com" severity="high" app="HTTP"',
  );
  assert.ok(virus);
  assert.equal(virus.action, 'deny');
  assert.equal(virus.src_ip, '10.0.0.5');
  assert.equal(virus.src_port, 52000);
  assert.equal(virus.dst_ip, '203.0.113.50');
  assert.equal(virus.dst_port, 80);
  assert.equal(virus.proto, 'tcp');
  assert.equal(virus.src_zone, 'port1');
  assert.equal(virus.dst_zone, 'wan1');
  assert.equal(virus.threat_name, 'EICAR_Test_File');
  assert.equal(virus.threat_type, 'virus');
  assert.equal(virus.severity, 'high');
  assert.equal(virus.file_name, 'eicar.com');

  const ips = parseFortiKv(
    '<188>date=2026-10-31 time=20:16:20 type="utm" subtype="ips" level="alert" srcip=10.0.0.6 srcintf="port1" dstip=203.0.113.60 dstintf="wan1" proto=6 action="blocked" attack="TCP.IMAP.DOS" severity="high"',
  );
  assert.ok(ips);
  assert.equal(ips.action, 'deny');
  assert.equal(ips.threat_name, 'TCP.IMAP.DOS');
  assert.equal(ips.threat_type, 'ips');
  assert.equal(ips.severity, 'high');

  const appCtrl = parseFortiKv(
    '<188>date=2026-10-31 time=20:16:30 type="utm" subtype="app-ctrl" level="information" srcip=10.0.0.7 srcintf="port1" dstip=203.0.113.70 dstintf="wan1" proto=6 action="pass" app="Facebook" appcat="Social.Media"',
  );
  assert.ok(appCtrl);
  assert.equal(appCtrl.action, 'allow');
  assert.equal(appCtrl.app, 'Facebook');
  assert.equal(appCtrl.threat_type, 'app-ctrl');
  assert.equal(appCtrl.src_ip, '10.0.0.7');
  assert.equal(appCtrl.dst_ip, '203.0.113.70');
});

test('parseFortiKv rejects unsupported types, empty webfilter rows, and traffic rows without ips', () => {
  assert.equal(parseFortiKv(FORTI_WEBFILTER_BARE), null); // webfilter needs a hostname or url
  assert.equal(parseFortiKv('type="event" subtype="system"'), null);
  assert.equal(parseFortiKv('type="traffic" srcip=1.2.3.4'), null); // no dstip
});

test('parseIisRaw maps standard W3C fields by position', () => {
  const e = parseIisRaw(IIS_LINE);
  assert.ok(e);
  assert.equal(e.method, 'POST');
  assert.equal(e.uri, '/ApiRemoting30/WebService.asmx');
  assert.equal(e.status, 200);
  assert.equal(e.dst_host, 'wsus'); // cs-host wsus:8530, port stripped
  assert.equal(e.src_ip, 'fe80::e19a:152f:d123:fd80%15');
  assert.equal(e.dst_port, 8530);
  assert.equal(e.user_agent, 'Mozilla/4.0+(compatible;+MSIE+6.0;+MS+Web+Services+Client+Protocol+4.0.30319.42000)');
  assert.equal(e.bytes_sent, 1371); // cs-bytes
  assert.equal(e.bytes_recv, 711); // sc-bytes
  assert.equal(e.duration_ms, 7000); // time-taken is seconds
  assert.ok(e.ts !== null);
  assert.equal(e.raw_line, IIS_LINE);
});

test('parseIisRaw rejects lines without the marker or with too few fields', () => {
  assert.equal(parseIisRaw('some random syslog line'), null);
  const short = IIS_LINE.slice(0, IIS_LINE.indexOf('HTTP/1.1'));
  assert.equal(parseIisRaw(short), null);
});

test('readSiem streams a wrapper csv, auto-detects fortinet vs iis, retains unparsed rows', async () => {
  const rows: EventRow[] = [];
  const wrapper = [
    '"Event Source","Event Type","Raw Event Log",',
    `" FortinetOS"," FortiOS Traffic","${FORTI_TRAFFIC.replace(/"/g, '""')}",`,
    `" IIS"," Web request successful","${IIS_LINE.replace(/"/g, '""').trim()}",`,
    '" X"," Unknown thing","<13>Oct 31 18:00:00 host weirdlog nothing=useful",',
    '" X"," Empty raw","",',
  ].join('\r\n');
  const dir = mkdtempSync(join(tmpdir(), 'th-siem-'));
  try {
    const file = join(dir, 'wrapper.csv');
    writeFileSync(file, wrapper, 'utf8');
    const res = await readSiem(file, (e) => rows.push(e));
    assert.equal(res.fortinet, 1);
    assert.equal(res.iis, 1);
    assert.equal(res.unparsed, 1); // unknown raw line retained as raw-only event
    assert.equal(res.skipped, 1); // empty raw log column skipped
    assert.equal(res.rows, 3);
    assert.equal(rows.length, 3);
    assert.equal(rows[0].raw_line, FORTI_TRAFFIC);
    assert.ok(rows[1].raw_line?.includes('IISWebLog'));
    assert.equal(rows[2].raw_line, '<13>Oct 31 18:00:00 host weirdlog nothing=useful');
    assert.equal(rows[2].src_ip, undefined);
    assert.equal(rows[2].ts, null);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readSiem maps webfilter rows without counting them as unparsed', async () => {
  const rows: EventRow[] = [];
  const wrapper = ['"Raw Event Log"', `"${FORTI_WEBFILTER.replace(/"/g, '""')}"`].join('\r\n');
  const dir = mkdtempSync(join(tmpdir(), 'th-siem-web-'));
  try {
    const file = join(dir, 'wrapper.csv');
    writeFileSync(file, wrapper, 'utf8');
    const res = await readSiem(file, (e) => rows.push(e));
    assert.equal(res.fortinet, 1);
    assert.equal(res.unparsed, 0);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].uri, '/gate.php?id=1');
    assert.equal(rows[0].dst_host, 'evil.example.com');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readSiem retains unsupported FortiOS log lines with their timestamp', async () => {
  const rows: EventRow[] = [];
  const wrapper = ['"Raw Event Log"', `"${FORTI_WEBFILTER_BARE.replace(/"/g, '""')}"`].join('\r\n');
  const dir = mkdtempSync(join(tmpdir(), 'th-siem-raw-'));
  try {
    const file = join(dir, 'wrapper.csv');
    writeFileSync(file, wrapper, 'utf8');
    const res = await readSiem(file, (e) => rows.push(e));
    assert.equal(res.unparsed, 1);
    assert.equal(res.rows, 1);
    assert.equal(rows[0].raw_line, FORTI_WEBFILTER_BARE);
    assert.equal(rows[0].ts, Date.parse('2026-10-31T20:14:00+03:30'));
    assert.equal(rows[0].dst_ip, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestSiemDataset keeps unparsed raw lines searchable and reports counts', async () => {
  const wrapper = [
    '"Raw Event Log"',
    `"${FORTI_TRAFFIC.replace(/"/g, '""')}"`,
    `"${FORTI_WEBFILTER_BARE.replace(/"/g, '""')}"`,
    '""',
  ].join('\r\n');
  const dir = mkdtempSync(join(tmpdir(), 'th-siem-ingest-'));
  try {
    const file = join(dir, 'wrapper.csv');
    writeFileSync(file, wrapper, 'utf8');
    const db = openDb(join(dir, 'siem.db'));
    try {
      const res = await ingestSiemDataset(db, { tenant: 't', label: 'fw', target: file });
      assert.equal(res.rows, 2);
      assert.match(res.summary.join('\n'), /fortinet: 1, iis: 0, unparsed retained: 1, skipped 1 empty rows/);
      const rows = db.prepare('SELECT ts, src_ip, raw_line FROM events ORDER BY id').all() as { ts: number | null; src_ip: string | null; raw_line: string }[];
      assert.equal(rows.length, 2);
      assert.equal(rows[0].src_ip, '172.20.21.40');
      assert.equal(rows[1].src_ip, null);
      assert.equal(rows[1].ts, Date.parse('2026-10-31T20:14:00+03:30'));
      assert.match(rows[1].raw_line, /webfilter/);
      const found = queryEvents(db, 't', { label: 'fw', q: 'category matching' });
      assert.equal(found.events.length, 1);
      assert.match(String(found.events[0].raw_line), /webfilter/);
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter } from '../store.js';
import { ingestSiemDataset } from '../ingest.js';
import { queryEvents } from '../events.js';

test('parseFortiKv traffic lines carry srcintf/dstintf as zones', () => {
  const row = parseFortiKv('type=traffic srcip=10.0.1.5 dstip=10.0.1.10 srcport=51000 dstport=445 proto=6 duration=12 sentbyte=100 rcvdbyte=200 date=2026-10-31 time=10:00:00 tz=+0330 srcintf="LAN" dstintf="DMZ"');
  assert.ok(row);
  assert.equal(row.src_zone, 'LAN');
  assert.equal(row.dst_zone, 'DMZ');
});

test('parseFortiKv lines without interfaces have null zones', () => {
  const row = parseFortiKv('type=traffic srcip=10.0.1.5 dstip=10.0.1.10 date=2026-10-31 time=10:00:00 tz=+0330');
  assert.ok(row);
  assert.equal(row.src_zone, null);
  assert.equal(row.dst_zone, null);
});

test('events persist and round-trip zone columns', () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zones-'));
  try {
    const db = openDb(join(dir, 't.db'));
    try {
      const ds = createDataset(db, 't', 'zones', 'siem');
      const w = new EventWriter(db, ds.id);
      w.add({ src_ip: '10.0.1.5', dst_ip: '10.0.1.10', src_zone: 'LAN', dst_zone: 'WAN', raw_line: 'type=traffic policyid=77' });
      w.flush();
      const got = db.prepare('SELECT src_zone, dst_zone, raw_line FROM events').get() as { src_zone: string | null; dst_zone: string | null; raw_line: string | null };
      assert.equal(got.src_zone, 'LAN');
      assert.equal(got.dst_zone, 'WAN');
      assert.equal(got.raw_line, 'type=traffic policyid=77');
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('openDb migrates pre-raw-line events tables', () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-rawline-'));
  try {
    const path = join(dir, 'old.db');
    const old = new DatabaseSync(path);
    old.exec('CREATE TABLE events (id INTEGER PRIMARY KEY, dataset_id INTEGER NOT NULL, ts INTEGER, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, dst_host TEXT, proto TEXT, duration_ms INTEGER, bytes_sent INTEGER, bytes_recv INTEGER, rcode TEXT, qtype TEXT, method TEXT, uri TEXT, status INTEGER, user_agent TEXT)');
    old.close();
    const db = openDb(path);
    try {
      const cols = db.prepare('PRAGMA table_info(events)').all() as { name: string }[];
      assert.ok(cols.some((col) => col.name === 'raw_line'));
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
