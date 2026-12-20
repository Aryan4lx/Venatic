import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdirSync } from 'node:fs';
import { readZeekLog } from '../zeek.js';
import { openDb, type EventRow } from '../store.js';
import { ingestZeekDataset } from '../ingest.js';
import { queryEvents } from '../events.js';

const fixture = 'fixtures/zeek/dns.log';

test('readZeekLog parses tab-delimited zeek directives and maps dns rows', async () => {
  if (!existsSync(fixture)) return; // fixture only present in the repo checkout
  const rows: EventRow[] = [];
  const result = await readZeekLog(fixture, (e) => rows.push(e));
  assert.equal(result.kind, 'dns');
  assert.ok(rows.length > 100, `expected many dns rows, got ${rows.length}`);
  const first = rows[0];
  assert.ok(first.dst_host && first.dst_host.length > 0);
  assert.ok(first.src_ip && first.src_ip.startsWith('10.'));
  assert.ok(first.ts !== null && first.ts !== undefined);
  assert.ok(rows.some((r) => r.rcode === 'NXDOMAIN'));
});

test('readZeekLog maps the dns answers vector to IP-only dns_answers', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'dns.log');
  try {
    writeFileSync(
      log,
      ['#separator \x09', '#fields\tts\tuid\tid.orig_h\tid.resp_h\tproto\tquery\tqtype_name\trcode_name\tanswers'].join('\n') +
        '\n' +
        ['1767254400.001000\tCt1\t10.0.0.5\t10.0.0.1\tudp\tflux.example.net\tA\tNOERROR\t1.2.3.4,5.6.7.8,cdn.example.net'].join('\n') +
        '\n' +
        ['1767254400.002000\tCt2\t10.0.0.5\t10.0.0.1\tudp\tnx.example.net\tA\tNXDOMAIN\t-'].join('\n') +
        '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.deepEqual(rows[0].dns_answers, ['1.2.3.4', '5.6.7.8']); // CNAME entries dropped, IPs kept
    assert.equal(rows[1].dns_answers, undefined); // unset vector -> undefined
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog maps ssl.log into TLS event columns', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'ssl.log');
  try {
    writeFileSync(
      log,
      [
        ['#separator \\x09', '#path\tssl', '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\tsubject\tissuer\tja3'].join('\n'),
        ['1767254400.001000\tCs1\t10.0.0.5\t51000\t203.0.113.77\t443\tTLSv10\tTLS_RSA_WITH_AES_128_CBC_SHA\tLegacy.Example.\tCN=legacy.example\tCN=legacy.example\tabc123'].join('\n'),
        ['1767254400.002000\tCs2\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-'].join('\n'),
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    const result = await readZeekLog(log, (e) => rows.push(e));
    assert.equal(result.kind, 'ssl');
    assert.equal(rows.length, 1);
    assert.equal(rows[0].ts, 1767254400001);
    assert.equal(rows[0].src_ip, '10.0.0.5');
    assert.equal(rows[0].dst_ip, '203.0.113.77');
    assert.equal(rows[0].dst_port, 443);
    assert.equal(rows[0].proto, 'tls');
    assert.equal(rows[0].dst_host, 'legacy.example');
    assert.equal(rows[0].tls_version, 'TLSv10');
    assert.equal(rows[0].tls_cipher, 'TLS_RSA_WITH_AES_128_CBC_SHA');
    assert.equal(rows[0].tls_cert_subject, 'CN=legacy.example');
    assert.equal(rows[0].tls_cert_issuer, 'CN=legacy.example');
    assert.equal(rows[0].tls_ja3, 'abc123');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestZeekDataset imports ssl.log rows and exposes TLS columns through event search', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const logs = join(dir, 'logs');
    mkdirSync(logs);
    writeFileSync(
      join(logs, 'ssl.log'),
      ['#separator \\x09', '#path\tssl', '#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tja3', '1767254400.0\t10.0.0.5\t203.0.113.77\t443\tTLSv12\tdeadbeef'].join('\n') + '\n',
    );
    const res = await ingestZeekDataset(db, { tenant: 'acme', target: logs, label: 'zeek-ssl' });
    assert.equal(res.rows, 1);
    assert.ok(res.summary[1]?.includes('ssl: 1'));
    const found = queryEvents(db, 'acme', { label: 'zeek-ssl', q: 'deadbeef' });
    assert.equal(found.events.length, 1);
    assert.equal(found.events[0].tls_ja3, 'deadbeef');
    assert.equal(found.events[0].tls_version, 'TLSv12');
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
