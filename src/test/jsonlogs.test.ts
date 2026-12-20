import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { readJsonEvents, mapJsonRecord } from '../jsonlogs.js';
import { ingestJsonDataset } from '../ingest.js';
import { detectSourceKind } from '../jobops.js';
import { openDb } from '../store.js';
import { queryEvents } from '../events.js';
import type { EventRow } from '../store.js';

const NORMALIZED = {
  ts: '2026-10-31T10:00:00Z',
  src_ip: '192.0.2.10',
  src_port: 51234,
  dst_ip: '203.0.113.7',
  dst_port: 443,
  proto: 'tcp',
  dst_host: 'Evil.Example.COM',
  uri: '/gate.php?id=1',
  method: 'post',
  status: 200,
  user_agent: 'curl/8.0',
  bytes_sent: 100,
  bytes_recv: 200,
  duration_ms: 1500,
  rcode: 'NOERROR',
  qtype: 'A',
  dns_answers: ['203.0.113.9'],
  src_zone: 'LAN',
  dst_zone: 'WAN',
};

const SYSMON_NETWORK = {
  Event: {
    System: {
      Provider: { Name: 'Microsoft-Windows-Sysmon' },
      EventID: 3,
      TimeCreated: { SystemTime: '2026-10-31T10:01:00.500Z' },
    },
    EventData: {
      UtcTime: '2026-10-31 10:01:00.500',
      SourceIp: '192.0.2.10',
      SourcePort: '52000',
      DestinationIp: '203.0.113.8',
      DestinationPort: '443',
      Protocol: 'tcp',
    },
  },
};

const SYSMON_DNS = {
  Event: {
    System: { EventID: 22, TimeCreated: { SystemTime: '2026-10-31T10:02:00Z' } },
    EventData: {
      UtcTime: '2026-10-31 10:02:00',
      QueryName: 'beacon.example.net',
      QueryResults: 'type: 5 cdn.example.net;::ffff:203.0.113.9;',
    },
  },
};

const SYSMON_PROCESS = {
  Event: {
    System: { EventID: 1, TimeCreated: { SystemTime: '2026-10-31T10:04:00Z' } },
    EventData: { Image: 'C:\\Windows\\System32\\cmd.exe', CommandLine: 'cmd /c whoami' },
  },
};

const CLOUDTRAIL = {
  eventVersion: '1.08',
  eventTime: '2026-10-31T10:00:00Z',
  sourceIPAddress: '198.51.100.4',
  userAgent: 'aws-cli/2.0',
  eventName: 'GetObject',
};

const M365 = {
  CreationTime: '2026-10-31T10:03:00Z',
  Operation: 'UserLoggedIn',
  ClientIP: '203.0.113.10',
  UserId: 'jdoe@example.com',
};

test('mapJsonRecord maps normalized fields, aliases, and keeps compact raw JSON', () => {
  const r = mapJsonRecord(NORMALIZED);
  assert.equal(r.ts, Date.parse('2026-10-31T10:00:00Z'));
  assert.equal(r.src_ip, '192.0.2.10');
  assert.equal(r.src_port, 51234);
  assert.equal(r.dst_ip, '203.0.113.7');
  assert.equal(r.dst_port, 443);
  assert.equal(r.proto, 'tcp');
  assert.equal(r.dst_host, 'evil.example.com');
  assert.equal(r.uri, '/gate.php?id=1');
  assert.equal(r.method, 'POST');
  assert.equal(r.status, 200);
  assert.equal(r.user_agent, 'curl/8.0');
  assert.equal(r.bytes_sent, 100);
  assert.equal(r.bytes_recv, 200);
  assert.equal(r.duration_ms, 1500);
  assert.equal(r.rcode, 'NOERROR');
  assert.equal(r.qtype, 'A');
  assert.deepEqual(r.dns_answers, ['203.0.113.9']);
  assert.equal(r.src_zone, 'LAN');
  assert.equal(r.dst_zone, 'WAN');
  assert.equal(r.raw_line, JSON.stringify(NORMALIZED));
});

test('mapJsonRecord maps TLS fields from normalized and vendor records', () => {
  const tls = mapJsonRecord({
    ts: '2026-10-31T10:00:00Z',
    src_ip: '192.0.2.10',
    dst_ip: '203.0.113.77',
    dst_port: 443,
    proto: 'tls',
    server_name: 'Legacy.Example.',
    tls_version: 'TLSv10',
    cipher: 'TLS_RSA_WITH_AES_128_CBC_SHA',
    ja3: 'abc123def',
    tls_subject: 'CN=legacy.example',
    tls_issuer: 'CN=legacy.example',
  } as unknown as Record<string, never>);
  assert.equal(tls.dst_host, 'legacy.example');
  assert.equal(tls.tls_version, 'TLSv10');
  assert.equal(tls.tls_cipher, 'TLS_RSA_WITH_AES_128_CBC_SHA');
  assert.equal(tls.tls_ja3, 'abc123def');
  assert.equal(tls.tls_cert_subject, 'CN=legacy.example');
  assert.equal(tls.tls_cert_issuer, 'CN=legacy.example');
});

test('mapJsonRecord reads nested Sysmon network and DNS events', () => {
  const net = mapJsonRecord(SYSMON_NETWORK as unknown as Record<string, never>);
  assert.equal(net.ts, Date.parse('2026-10-31T10:01:00.500Z'));
  assert.equal(net.src_ip, '192.0.2.10');
  assert.equal(net.src_port, 52000);
  assert.equal(net.dst_ip, '203.0.113.8');
  assert.equal(net.dst_port, 443);
  assert.equal(net.proto, 'tcp');

  const dns = mapJsonRecord(SYSMON_DNS as unknown as Record<string, never>);
  assert.equal(dns.ts, Date.parse('2026-10-31T10:02:00Z'));
  assert.equal(dns.dst_host, 'beacon.example.net');
  assert.deepEqual(dns.dns_answers, ['203.0.113.9']);
});

test('readJsonEvents streams NDJSON, unwraps envelopes, keeps raw-only records, and counts skips', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-json-'));
  try {
    const ndjson = join(dir, 'events.ndjson');
    writeFileSync(
      ndjson,
      [
        JSON.stringify(CLOUDTRAIL),
        JSON.stringify(SYSMON_NETWORK),
        JSON.stringify(M365),
        JSON.stringify(SYSMON_PROCESS),
        '{}',
        '{not json}',
        '',
      ].join('\n'),
      'utf8',
    );
    const rows: EventRow[] = [];
    const res = await readJsonEvents(ndjson, (e) => rows.push(e));
    assert.equal(res.rows, 4);
    assert.equal(res.mapped, 3);
    assert.equal(res.rawOnly, 1);
    assert.equal(res.skipped, 2); // empty object + malformed object
    assert.equal(rows[0].src_ip, '198.51.100.4');
    assert.equal(rows[0].user_agent, 'aws-cli/2.0');
    assert.equal(rows[0].ts, Date.parse('2026-10-31T10:00:00Z'));
    assert.equal(rows[2].src_ip, '203.0.113.10');
    assert.equal(rows[3].ts, Date.parse('2026-10-31T10:04:00Z'));
    assert.match(String(rows[3].raw_line), /cmd \/c whoami/);

    const envelope = join(dir, 'cloudtrail.json');
    writeFileSync(envelope, JSON.stringify({ Records: [CLOUDTRAIL, { ...CLOUDTRAIL, eventTime: '2026-10-31T11:00:00Z' }] }), 'utf8');
    const envRows: EventRow[] = [];
    const envRes = await readJsonEvents(envelope, (e) => envRows.push(e));
    assert.equal(envRes.mapped, 2);
    assert.equal(envRows.length, 2);
    assert.equal(envRows[1].ts, Date.parse('2026-10-31T11:00:00Z'));

    const arr = join(dir, 'array.json.gz');
    writeFileSync(arr, gzipSync(Buffer.from(JSON.stringify([NORMALIZED, SYSMON_DNS]), 'utf8')));
    const arrRows: EventRow[] = [];
    const arrRes = await readJsonEvents(arr, (e) => arrRows.push(e));
    assert.equal(arrRes.rows, 2);
    assert.equal(arrRows[0].uri, '/gate.php?id=1');
    assert.equal(arrRows[1].dst_host, 'beacon.example.net');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('maps GCP, Entra, O365 UAL and Cloudflare cloud export shapes', async () => {
  const GCP = {
    timestamp: '2026-10-31T10:05:00.250Z',
    logName: 'projects/demo/logs/cloudaudit.googleapis.com%2Factivity',
    protoPayload: {
      '@type': 'type.googleapis.com/google.cloud.audit.AuditLog',
      authenticationInfo: { principalEmail: 'jdoe@example.com' },
      requestMetadata: { callerIp: '198.51.100.20' },
      methodName: 'storage.objects.create',
    },
  };
  const ENTRA = {
    createdDateTime: '2026-10-31T10:06:00Z',
    userPrincipalName: 'jdoe@example.com',
    ipAddress: '203.0.113.44',
    userAgent: 'Mozilla/5.0',
    status: { errorCode: 0 },
  };
  const UAL = {
    CreationDate: '2026-10-31T10:07:00',
    RecordType: 15,
    Operation: 'UserLoggedIn',
    UserId: 'jdoe@example.com',
    ClientIP: '198.51.100.55',
    Workload: 'AzureActiveDirectory',
  };
  const CLOUDFLARE = {
    EdgeStartTimestamp: '2026-10-31T10:08:00Z',
    ClientIP: '203.0.113.77',
    ClientRequestHost: 'Api.Example.com',
    ClientRequestMethod: 'get',
    ClientRequestURI: '/v1/items?x=1',
    ClientRequestUserAgent: 'curl/8.1',
    EdgeResponseStatus: 403,
    ClientBytes: 120,
    EdgeResponseBytes: 512,
  };

  const gcp = mapJsonRecord(GCP as unknown as Record<string, never>);
  assert.equal(gcp.ts, Date.parse('2026-10-31T10:05:00.250Z'));
  assert.equal(gcp.src_ip, '198.51.100.20');

  const entra = mapJsonRecord(ENTRA as unknown as Record<string, never>);
  assert.equal(entra.ts, Date.parse('2026-10-31T10:06:00Z'));
  assert.equal(entra.src_ip, '203.0.113.44');
  assert.equal(entra.user_agent, 'Mozilla/5.0');

  const ual = mapJsonRecord(UAL as unknown as Record<string, never>);
  assert.equal(ual.ts, Date.parse('2026-10-31T10:07:00Z'));
  assert.equal(ual.src_ip, '198.51.100.55');
  assert.match(String(ual.raw_line), /UserLoggedIn/);

  const cf = mapJsonRecord(CLOUDFLARE as unknown as Record<string, never>);
  assert.equal(cf.ts, Date.parse('2026-10-31T10:08:00Z'));
  assert.equal(cf.src_ip, '203.0.113.77');
  assert.equal(cf.dst_host, 'api.example.com');
  assert.equal(cf.method, 'GET');
  assert.equal(cf.uri, '/v1/items?x=1');
  assert.equal(cf.user_agent, 'curl/8.1');
  assert.equal(cf.status, 403);
  assert.equal(cf.bytes_sent, 120);
  assert.equal(cf.bytes_recv, 512);

  const dir = mkdtempSync(join(tmpdir(), 'th-cloud-'));
  try {
    const ndjson = join(dir, 'cloud.ndjson');
    writeFileSync(ndjson, [JSON.stringify(GCP), JSON.stringify(CLOUDFLARE)].join('\n'), 'utf8');
    const rows: EventRow[] = [];
    const res = await readJsonEvents(ndjson, (e) => rows.push(e));
    assert.equal(res.rows, 2);
    assert.equal(res.mapped, 2);
    assert.equal(res.rawOnly, 0);
    assert.equal(rows[1].dst_host, 'api.example.com');

    const entraFile = join(dir, 'entra.json');
    writeFileSync(entraFile, JSON.stringify([ENTRA]), 'utf8');
    const entraRows: EventRow[] = [];
    const entraRes = await readJsonEvents(entraFile, (e) => entraRows.push(e));
    assert.equal(entraRes.mapped, 1);
    assert.equal(entraRows[0].src_ip, '203.0.113.44');

    const ualFile = join(dir, 'ual.json');
    writeFileSync(ualFile, JSON.stringify({ Records: [UAL] }), 'utf8');
    const ualRows: EventRow[] = [];
    const ualRes = await readJsonEvents(ualFile, (e) => ualRows.push(e));
    assert.equal(ualRes.mapped, 1);
    assert.equal(ualRows[0].ts, Date.parse('2026-10-31T10:07:00Z'));

    const entriesFile = join(dir, 'gcp-entries.json');
    writeFileSync(entriesFile, JSON.stringify({ entries: [GCP] }), 'utf8');
    const entryRows: EventRow[] = [];
    const entryRes = await readJsonEvents(entriesFile, (e) => entryRows.push(e));
    assert.equal(entryRes.rows, 1);
    assert.equal(entryRows[0].src_ip, '198.51.100.20');

    const findingsFile = join(dir, 'securityhub.json');
    writeFileSync(findingsFile, JSON.stringify({ Findings: [{ AwsAccountId: '123456789012', Types: ['UnusualBehavior'] }] }), 'utf8');
    const findingRows: EventRow[] = [];
    const findingRes = await readJsonEvents(findingsFile, (e) => findingRows.push(e));
    assert.equal(findingRes.rows, 1);
    assert.equal(findingRes.rawOnly, 1);
    assert.match(String(findingRows[0].raw_line), /UnusualBehavior/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('detectSourceKind recognizes JSON/NDJSON and syslog files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-json-detect-'));
  try {
    const json = join(dir, 'a.json');
    writeFileSync(json, JSON.stringify([NORMALIZED]), 'utf8');
    assert.equal(detectSourceKind(json), 'json');
    const ndjson = join(dir, 'a.ndjson');
    writeFileSync(ndjson, JSON.stringify(CLOUDTRAIL) + '\n', 'utf8');
    assert.equal(detectSourceKind(ndjson), 'json');
    const gz = join(dir, 'a.json.gz');
    writeFileSync(gz, gzipSync(Buffer.from(JSON.stringify([NORMALIZED]))));
    assert.equal(detectSourceKind(gz), 'json');
    const syslog = join(dir, 'a.log');
    writeFileSync(syslog, '<134>Oct 31 20:14:00 fw01 filterlog: 5,2,0,1667247240,igc0,match,block,in,4,0x0,,64,41044,0,DF,6,tcp,60,192.0.2.10,203.0.113.5,41044,443,0,S,1,0,0,0,,0,0\n', 'utf8');
    assert.equal(detectSourceKind(syslog), 'syslog');
    const fortisys = join(dir, 'b.log');
    writeFileSync(fortisys, '<188>date=2026-10-31 time=20:14:00 tz=+0330 type="traffic" srcip=192.0.2.10 dstip=203.0.113.5\n', 'utf8');
    assert.equal(detectSourceKind(fortisys), 'syslog');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestJsonDataset imports rows with counts and keeps raw lines searchable', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-json-ingest-'));
  try {
    const file = join(dir, 'events.jsonl');
    writeFileSync(
      file,
      [JSON.stringify(CLOUDTRAIL), JSON.stringify(SYSMON_PROCESS), '{bad', ''].join('\n'),
      'utf8',
    );
    const db = openDb(join(dir, 'json.db'));
    try {
      const res = await ingestJsonDataset(db, { tenant: 't', label: 'win', target: file });
      assert.equal(res.rows, 2);
      assert.equal(res.skipped, 1);
      assert.match(res.summary.join('\n'), /mapped: 1, raw-only retained: 1, skipped 1 malformed\/empty records/);
      const rows = db.prepare('SELECT src_ip, raw_line FROM events ORDER BY id').all() as { src_ip: string | null; raw_line: string }[];
      assert.equal(rows[0].src_ip, '198.51.100.4');
      assert.equal(rows[1].src_ip, null);
      assert.match(rows[1].raw_line, /whoami/);
      const found = queryEvents(db, 't', { label: 'win', q: 'GetObject' });
      assert.equal(found.events.length, 1);
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
