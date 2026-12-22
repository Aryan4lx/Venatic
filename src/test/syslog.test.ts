import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { parseSyslogLine, parseFilterlog, parseCiscoAsa, parsePaloAlto, parseJuniperSrx, parseCheckpoint, readSyslog } from '../syslog.js';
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

const PAN =
  '<134>Oct 31 20:14:00 fw01 1,2026/10/31 20:14:00,0123456789,TRAFFIC,end,2026/10/31 20:14:00,192.0.2.10,203.0.113.5,0.0.0.0,0.0.0.0,allow-out,jdoe,,web-browsing,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-forwarding,12345,1,54321,443,tcp,allow,2048,1024,512,20,2026/10/31 20:14:00,0,0,0.0.0.0,1,0,0';

const SRX =
  '<14>1 2026-10-31T20:14:00.000Z srx01 RT_FLOW - ID47 [junos@2636.1.1.1.2.34 source-address="192.0.2.10" source-port="1234" destination-address="203.0.113.5" destination-port="443" protocol-id="6" policy-name="allow-out" source-zone-name="trust" destination-zone-name="untrust" application="junos-https"]';

const CHECKPOINT =
  '<134>Oct 31 20:14:00 fw01 CheckPoint: CEF:0|Check Point|VPN-1 & FireWall-1|1.0|Log|Accept|5|src=192.0.2.10 dst=203.0.113.5 spt=45123 dpt=443 proto=tcp';

const CHECKPOINT_SD =
  '<134>1 2026-10-31T20:14:00Z fw01 CheckPoint - Log - [action:"Accept"; src:"192.0.2.10"; dst:"203.0.113.5"; proto:"tcp"; src_port:"1234"; service:"https"]';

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
  assert.equal(p.event.action, 'deny');
  assert.equal(p.event.rule_id, '1667247240');
  assert.equal(p.event.src_zone, 'igc0');
  assert.equal(p.event.bytes_sent, null);
  assert.equal(p.event.bytes_recv, null);
  assert.equal(p.event.raw_line, PFSENSE);
});

test('parseFilterlog maps pass IPv4, block IPv6 and reject verdicts without packet-length bytes', () => {
  const pf = (o: Record<number, string>) => {
    const parts = PFSENSE.replace(/^.*filterlog:\s*/, '').split(',');
    for (const [k, v] of Object.entries(o)) parts[Number(k)] = v;
    return 'filterlog: ' + parts.join(',');
  };
  const pass = parseFilterlog(pf({ 6: 'pass' }), 1000);
  assert.ok(pass);
  assert.equal(pass.action, 'allow');
  assert.equal(pass.rule_id, '1667247240');
  assert.equal(pass.src_zone, 'igc0');
  assert.equal(pass.bytes_sent, null);
  assert.equal(pass.bytes_recv, null);

  const block6 = parseFilterlog(pf({ 6: 'block', 8: '6', 17: '128', 18: '2001:db8::10', 19: '2001:db8::5' }), 1000);
  assert.ok(block6);
  assert.equal(block6.action, 'deny');
  assert.equal(block6.src_ip, '2001:db8::10');
  assert.equal(block6.dst_ip, '2001:db8::5');
  assert.equal(block6.bytes_sent, null);
  assert.equal(block6.bytes_recv, null);

  const reject = parseFilterlog(pf({ 6: 'reject', 3: '', 4: '' }), 1000);
  assert.ok(reject);
  assert.equal(reject.action, 'reject');
  assert.equal(reject.rule_id, undefined);
  assert.equal(reject.src_zone, undefined);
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

  assert.equal(build.event.action, null);

  const teardown = parseSyslogLine(ASA_TEARDOWN, 2026);
  assert.ok(teardown);
  assert.equal(teardown.event.action, null);
  assert.equal(teardown.event.duration_ms, 5000);
  assert.equal(teardown.event.bytes_sent, 1234);
  assert.equal(teardown.event.raw_line, ASA_TEARDOWN);
});

test('parseSyslogLine maps Cisco ASA 106001/106006/106007/106023/106100 ACL lines', () => {
  const acl106001 = parseSyslogLine(
    '<166>Oct 31 20:16:00 asa01 %ASA-2-106001: Inbound TCP connection denied from 198.51.100.7/51234 to 10.0.0.5/443 flags SYN on interface outside',
    2026,
  );
  assert.ok(acl106001);
  assert.equal(acl106001.kind, 'cisco');
  assert.equal(acl106001.event.action, 'deny');
  assert.equal(acl106001.event.proto, 'tcp');
  assert.equal(acl106001.event.src_ip, '198.51.100.7');
  assert.equal(acl106001.event.src_port, 51234);
  assert.equal(acl106001.event.dst_ip, '10.0.0.5');
  assert.equal(acl106001.event.dst_port, 443);
  assert.equal(acl106001.event.src_zone, 'outside');

  const acl106006 = parseSyslogLine(
    '<166>Oct 31 20:16:01 asa01 %ASA-2-106006: Deny inbound UDP from 198.51.100.7/5353 to 10.0.0.5/53 on interface outside',
    2026,
  );
  assert.ok(acl106006);
  assert.equal(acl106006.event.action, 'deny');
  assert.equal(acl106006.event.proto, 'udp');
  assert.equal(acl106006.event.src_port, 5353);
  assert.equal(acl106006.event.dst_port, 53);
  assert.equal(acl106006.event.src_zone, 'outside');

  const acl106007 = parseSyslogLine(
    '<166>Oct 31 20:16:02 asa01 %ASA-2-106007: Deny inbound UDP from 198.51.100.7/5353 to 10.0.0.5/53 due to DNS Response',
    2026,
  );
  assert.ok(acl106007);
  assert.equal(acl106007.event.action, 'deny');
  assert.equal(acl106007.event.proto, 'udp');
  assert.equal(acl106007.event.src_ip, '198.51.100.7');
  assert.equal(acl106007.event.dst_ip, '10.0.0.5');

  const acl106023 = parseSyslogLine(
    '<166>Oct 31 20:16:03 asa01 %ASA-4-106023: Deny tcp src outside:198.51.100.7/51234 dst inside:10.0.0.5/443 by access-group "outside_access_in" [0x0, 0x0]',
    2026,
  );
  assert.ok(acl106023);
  assert.equal(acl106023.event.action, 'deny');
  assert.equal(acl106023.event.rule_id, 'outside_access_in');
  assert.equal(acl106023.event.proto, 'tcp');
  assert.equal(acl106023.event.src_zone, 'outside');
  assert.equal(acl106023.event.dst_zone, 'inside');
  assert.equal(acl106023.event.src_ip, '198.51.100.7');
  assert.equal(acl106023.event.src_port, 51234);
  assert.equal(acl106023.event.dst_ip, '10.0.0.5');
  assert.equal(acl106023.event.dst_port, 443);

  const acl106100 = parseSyslogLine(
    "<166>Oct 31 20:16:04 asa01 %ASA-6-106100: access-list inside_access_in permitted tcp inside/10.0.0.5(51234) -> outside/203.0.113.5(443) for user 'jsmith' hit-cnt 1 first hit [0x0, 0x0]",
    2026,
  );
  assert.ok(acl106100);
  assert.equal(acl106100.event.action, 'allow');
  assert.equal(acl106100.event.rule_id, 'inside_access_in');
  assert.equal(acl106100.event.user_name, 'jsmith');
  assert.equal(acl106100.event.proto, 'tcp');
  assert.equal(acl106100.event.src_zone, 'inside');
  assert.equal(acl106100.event.dst_zone, 'outside');
  assert.equal(acl106100.event.src_ip, '10.0.0.5');
  assert.equal(acl106100.event.src_port, 51234);
  assert.equal(acl106100.event.dst_ip, '203.0.113.5');
  assert.equal(acl106100.event.dst_port, 443);
});

test('parseCiscoAsa reads both teardown byte counts for sent and received directions', () => {
  const row = parseCiscoAsa(
    '%ASA-6-302016: Teardown UDP connection 12345 for outside:198.51.100.7/51234 to inside:10.0.0.5/53 duration 0:00:05 bytes 111 222',
    null,
  );
  assert.ok(row);
  assert.equal(row.action, null);
  assert.equal(row.bytes_sent, 111);
  assert.equal(row.bytes_recv, 222);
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

test('parseSyslogLine maps Palo Alto PAN-OS traffic CSV, Juniper SRX RT_FLOW and Check Point', () => {
  const pan = parseSyslogLine(PAN, 2026);
  assert.ok(pan);
  assert.equal(pan.kind, 'paloalto');
  assert.equal(pan.event.ts, Date.UTC(2026, 9, 31, 20, 14, 0));
  assert.equal(pan.event.src_ip, '192.0.2.10');
  assert.equal(pan.event.src_port, 54321);
  assert.equal(pan.event.dst_ip, '203.0.113.5');
  assert.equal(pan.event.dst_port, 443);
  assert.equal(pan.event.proto, 'tcp');
  assert.equal(pan.event.bytes_sent, 1024);
  assert.equal(pan.event.bytes_recv, 512);
  assert.equal(pan.event.action, 'allow');
  assert.equal(pan.event.rule_name, 'allow-out');
  assert.equal(pan.event.app, 'web-browsing');
  assert.equal(pan.event.user_name, 'jdoe');
  assert.equal(pan.event.src_zone, 'trust');
  assert.equal(pan.event.dst_zone, 'untrust');
  assert.equal(pan.event.session_id, '12345');
  assert.equal(pan.event.nat_src_ip, undefined);
  assert.equal(pan.event.nat_dst_ip, undefined);
  assert.equal(pan.event.src_zone, 'trust');
  assert.equal(pan.event.dst_zone, 'untrust');
  assert.equal(pan.event.raw_line, PAN);

  const srx = parseSyslogLine(SRX, 2026);
  assert.ok(srx);
  assert.equal(srx.kind, 'juniper');
  assert.equal(srx.event.ts, Date.parse('2026-10-31T20:14:00Z'));
  assert.equal(srx.event.src_ip, '192.0.2.10');
  assert.equal(srx.event.src_port, 1234);
  assert.equal(srx.event.dst_ip, '203.0.113.5');
  assert.equal(srx.event.dst_port, 443);
  assert.equal(srx.event.proto, 'tcp');
  assert.equal(srx.event.src_zone, 'trust');
  assert.equal(srx.event.dst_zone, 'untrust');
  assert.equal(srx.event.raw_line, SRX);

  const cp = parseSyslogLine(CHECKPOINT, 2026);
  assert.ok(cp);
  assert.equal(cp.kind, 'checkpoint');
  assert.equal(cp.event.src_ip, '192.0.2.10');
  assert.equal(cp.event.src_port, 45123);
  assert.equal(cp.event.dst_ip, '203.0.113.5');
  assert.equal(cp.event.dst_port, 443);
  assert.equal(cp.event.proto, 'tcp');
  assert.equal(cp.event.raw_line, CHECKPOINT);

  const cpSd = parseSyslogLine(CHECKPOINT_SD, 2026);
  assert.ok(cpSd);
  assert.equal(cpSd.kind, 'checkpoint');
  assert.equal(cpSd.event.src_ip, '192.0.2.10');
  assert.equal(cpSd.event.src_port, 1234);
  assert.equal(cpSd.event.dst_port, 443);
  assert.equal(cpSd.event.proto, 'tcp');
  assert.equal(cpSd.event.raw_line, CHECKPOINT_SD);
});

test('parseCheckpoint maps CEF and KV verdict, rule, user, zone, app and threat fields', () => {
  const cef = parseCheckpoint(
    'CEF:0|Check Point|VPN-1 & FireWall-1|1.0|Log|Accept|5|src=192.0.2.10 dst=203.0.113.5 spt=45123 dpt=443 proto=tcp action=Accept rule=12 rule_name="Allow Web" suser=jsmith inzone=Internal outzone=External application=HTTPS app_category="Web Browsing" threat_name="Malware C2" severity=High session_id=abc-123',
    2026,
  );
  assert.ok(cef);
  assert.equal(cef.action, 'allow');
  assert.equal(cef.rule_id, '12');
  assert.equal(cef.rule_name, 'Allow Web');
  assert.equal(cef.user_name, 'jsmith');
  assert.equal(cef.src_zone, 'Internal');
  assert.equal(cef.dst_zone, 'External');
  assert.equal(cef.app, 'HTTPS');
  assert.equal(cef.app_category, 'Web Browsing');
  assert.equal(cef.threat_name, 'Malware C2');
  assert.equal(cef.severity, 'High');
  assert.equal(cef.session_id, 'abc-123');
  assert.equal(cef.src_ip, '192.0.2.10');
  assert.equal(cef.src_port, 45123);
  assert.equal(cef.dst_ip, '203.0.113.5');
  assert.equal(cef.dst_port, 443);
  assert.equal(cef.proto, 'tcp');

  const kv = parseCheckpoint(
    'CheckPoint: action="Drop" src=192.0.2.11 dst=203.0.113.6 s_port=51000 service="https" proto=tcp rule="Allow Web" rule_id=0 user=jsmith inzone=Internal outzone=External product=Firewall app_category=Network attack="Port Scan" severity=Medium conn_id=conn-77',
    2026,
  );
  assert.ok(kv);
  assert.equal(kv.action, 'drop');
  assert.equal(kv.rule_id, '0');
  assert.equal(kv.rule_name, 'Allow Web');
  assert.equal(kv.user_name, 'jsmith');
  assert.equal(kv.src_zone, 'Internal');
  assert.equal(kv.dst_zone, 'External');
  assert.equal(kv.app, 'Firewall');
  assert.equal(kv.app_category, 'Network');
  assert.equal(kv.threat_name, 'Port Scan');
  assert.equal(kv.severity, 'Medium');
  assert.equal(kv.session_id, 'conn-77');
  assert.equal(kv.src_port, 51000);
  assert.equal(kv.dst_port, 443);
});

test('parseJuniperSrx maps create/close allow, deny, policy, user, app, session and NAT fields', () => {
  const create = parseJuniperSrx(
    '[junos@2636.1.1.1.2.34 source-address="192.0.2.10" source-port="1234" destination-address="203.0.113.5" destination-port="443" protocol-id="6" policy-name="allow-out" source-zone-name="trust" destination-zone-name="untrust" application="junos-https" username="jdoe" session-id="S-123" source-nat-address="198.51.100.5" source-nat-port="40000" destination-nat-address="203.0.113.9" destination-nat-port="8443" bytes-from-client="120" bytes-from-server="340"] RT_FLOW_SESSION_CREATE',
    2026,
  );
  assert.ok(create);
  assert.equal(create.action, 'allow');
  assert.equal(create.rule_name, 'allow-out');
  assert.equal(create.app, 'junos-https');
  assert.equal(create.user_name, 'jdoe');
  assert.equal(create.session_id, 'S-123');
  assert.equal(create.src_zone, 'trust');
  assert.equal(create.dst_zone, 'untrust');
  assert.equal(create.nat_src_ip, '198.51.100.5');
  assert.equal(create.nat_src_port, 40000);
  assert.equal(create.nat_dst_ip, '203.0.113.9');
  assert.equal(create.nat_dst_port, 8443);
  assert.equal(create.bytes_sent, 120);
  assert.equal(create.bytes_recv, 340);
  assert.equal(create.src_port, 1234);
  assert.equal(create.dst_port, 443);
  assert.equal(create.proto, 'tcp');

  const close = parseJuniperSrx(
    '[junos@2636.1.1.1.2.34 source-address="192.0.2.11" source-port="2222" destination-address="203.0.113.6" destination-port="80" protocol-id="6" policy-name="web-out" source-zone-name="trust" destination-zone-name="untrust" source-nat-address="0.0.0.0" source-nat-port="0" destination-nat-address="0.0.0.0" destination-nat-port="0"] RT_FLOW_SESSION_CLOSE',
    2026,
  );
  assert.ok(close);
  assert.equal(close.action, 'allow');
  assert.equal(close.nat_src_ip, undefined);
  assert.equal(close.nat_src_port, undefined);
  assert.equal(close.nat_dst_ip, undefined);
  assert.equal(close.nat_dst_port, undefined);

  const textCreate = parseJuniperSrx('RT_FLOW_SESSION_CREATE: session created 192.0.2.13/1234->203.0.113.14/443 0x0 junos-https', 2026);
  assert.ok(textCreate);
  assert.equal(textCreate.action, 'allow');
  assert.equal(textCreate.src_ip, '192.0.2.13');
  assert.equal(textCreate.src_port, 1234);
  assert.equal(textCreate.dst_ip, '203.0.113.14');
  assert.equal(textCreate.dst_port, 443);

  const deny = parseJuniperSrx('RT_FLOW_SESSION_DENY: session denied 192.0.2.12/5353->203.0.113.53/53 0x0 junos-dns-udp policy-name="deny-all"', 2026);
  assert.ok(deny);
  assert.equal(deny.action, 'deny');
  assert.equal(deny.rule_name, 'deny-all');
  assert.equal(deny.src_port, 5353);
  assert.equal(deny.dst_port, 53);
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

test('parsePaloAlto maps traffic action, rule, app, category, user, NAT and threat fields', () => {
  const allow = parsePaloAlto(
    '1,2026/10/31 20:14:00,0123456789,TRAFFIC,end,2026/10/31 20:14:00,192.0.2.10,203.0.113.5,198.51.100.10,10.0.0.5,allow-out,jdoe,,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-forwarding,12345,1,54321,443,tcp,allow,2048,1024,512,20,2026/10/31 20:14:00,10,web,0.0.0.0,1,0,0',
    2026,
  );
  assert.ok(allow);
  assert.equal(allow.action, 'allow');
  assert.equal(allow.rule_name, 'allow-out');
  assert.equal(allow.app, 'ssl');
  assert.equal(allow.app_category, 'web');
  assert.equal(allow.user_name, 'jdoe');
  assert.equal(allow.src_zone, 'trust');
  assert.equal(allow.dst_zone, 'untrust');
  assert.equal(allow.session_id, '12345');
  assert.equal(allow.nat_src_ip, '198.51.100.10');
  assert.equal(allow.nat_dst_ip, '10.0.0.5');
  assert.equal(allow.threat_type, undefined);
  assert.equal(allow.threat_name, undefined);

  const deny = parsePaloAlto(
    '1,2026/10/31 20:14:01,0123456789,TRAFFIC,end,2026/10/31 20:14:01,192.0.2.10,203.0.113.5,0.0.0.0,10.0.0.5,deny-all,,bob,unknown-tcp,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-forwarding,12346,1,54322,23,tcp,deny,260,60,200,4,2026/10/31 20:14:01,5,malicious,0.0.0.0,1,0,0',
    2026,
  );
  assert.ok(deny);
  assert.equal(deny.action, 'deny');
  assert.equal(deny.rule_name, 'deny-all');
  assert.equal(deny.user_name, 'bob');
  assert.equal(deny.app, 'unknown-tcp');
  assert.equal(deny.app_category, 'malicious');
  assert.equal(deny.src_port, 54322);
  assert.equal(deny.dst_port, 23);
  assert.equal(deny.nat_src_ip, undefined);
  assert.equal(deny.nat_dst_ip, '10.0.0.5');

  const threat = parsePaloAlto(
    '1,2026/10/31 20:14:02,0123456789,THREAT,virus,2026/10/31 20:14:02,192.0.2.10,203.0.113.5,0.0.0.0,0.0.0.0,block-malware,jdoe,,web-browsing,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-forwarding,12347,1,54323,80,tcp,alert,EICAR.txt,Virus/Win32.EICAR,malware,high,client-to-server,12345,0,0,0,0,0',
    2026,
  );
  assert.ok(threat);
  assert.equal(threat.src_ip, '192.0.2.10');
  assert.equal(threat.src_port, 54323);
  assert.equal(threat.dst_ip, '203.0.113.5');
  assert.equal(threat.dst_port, 80);
  assert.equal(threat.proto, 'tcp');
  assert.equal(threat.src_zone, 'trust');
  assert.equal(threat.dst_zone, 'untrust');
  assert.equal(threat.rule_name, 'block-malware');
  assert.equal(threat.user_name, 'jdoe');
  assert.equal(threat.session_id, '12347');
  assert.equal(threat.threat_name, '12345');
  assert.equal(threat.threat_type, 'pan-threat');
  assert.equal(threat.severity, 'high');
});

test('parseFilterlog and parseCiscoAsa reject non-matching input', () => {
  assert.equal(parseFilterlog('filterlog: 1,2,3', null), null);
  assert.equal(parseCiscoAsa('%ASA-6-302013: Built inbound TCP connection 1 for malformed', null), null);
  assert.equal(parseCiscoAsa('%ASA-6-106100: access-list denied', null), null);
  assert.equal(parsePaloAlto('1,2026/10/31 20:14:00,serial,TRAFFIC,end', null), null);
  assert.equal(parseJuniperSrx('RT_FLOW_SESSION_CREATE: session created malformed', null), null);
  assert.equal(parseCheckpoint('CheckPoint: src=not-an-ip dst=203.0.113.5', null), null);
});

test('readSyslog counts kinds, skips empty lines, and supports gzip', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-syslog-'));
  try {
    const file = join(dir, 'fw.log.gz');
    writeFileSync(
      file,
      gzipSync(Buffer.from([PFSENSE, '', ASA_BUILD, FORTI, PAN, SRX, CHECKPOINT, '<13>Oct 31 18:00:00 host app: unknown'] .join('\n'), 'utf8')),
    );
    const rows: EventRow[] = [];
    const res = await readSyslog(file, (e) => rows.push(e), 2026);
    assert.equal(res.rows, 7);
    assert.equal(res.pfsense, 1);
    assert.equal(res.cisco, 1);
    assert.equal(res.fortinet, 1);
    assert.equal(res.paloalto, 1);
    assert.equal(res.juniper, 1);
    assert.equal(res.checkpoint, 1);
    assert.equal(res.rawOnly, 1);
    assert.equal(res.skipped, 1);
    assert.equal(rows.length, 7);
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
      assert.match(res.summary.join('\n'), /fortinet: 0, iis: 0, pfsense: 1, cisco: 1, paloalto: 0, juniper: 0, checkpoint: 0, raw-only retained: 1, skipped 1 empty lines/);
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
