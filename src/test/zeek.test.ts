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

test('readZeekLog enriches conn.log with flow, state, history, app and packet counts', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'conn.log');
  try {
    writeFileSync(
      log,
      [
        '#separator \\x09',
        '#path\tconn',
        '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tcommunity_id\tconn_state\thistory\tservice\torig_pkts\tresp_pkts',
        '1767254400.001000\tCconn1\t10.0.0.5\t51000\t203.0.113.77\t443\ttcp\t1:abc\tSF\tShADadFf\tssl\t5\t7',
        '1767254400.002000\tCconn2\t10.0.0.6\t51001\t203.0.113.78\t80\ttcp\t1:def\tS0\tS\t-\t-\t-',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.equal(rows[0].flow_uid, 'Cconn1');
    assert.equal(rows[0].community_id, '1:abc');
    assert.equal(rows[0].conn_state, 'SF');
    assert.equal(rows[0].history, 'ShADadFf');
    assert.equal(rows[0].app, 'ssl');
    assert.equal(rows[0].src_pkts, 5);
    assert.equal(rows[0].dst_pkts, 7);
    assert.equal(rows[1].app, undefined);
    assert.equal(rows[1].src_pkts, undefined);
    assert.equal(rows[1].dst_pkts, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog enriches ssl.log with flow uid, JA3S, validation and cert-match flag', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'ssl.log');
  try {
    writeFileSync(
      log,
      [
        '#separator \\x09',
        '#path\tssl',
        '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tserver_name\tja3s\tvalidation_status\tsni_matches_cert',
        '1767254400.001000\tCssl1\t10.0.0.5\t51000\t203.0.113.77\t443\tlegacy.example\tja3s123\tok\tT',
        '1767254400.002000\tCssl2\t10.0.0.5\t51001\t203.0.113.77\t443\tbad.example\t-\t-\tF',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.equal(rows[0].flow_uid, 'Cssl1');
    assert.equal(rows[0].tls_ja3s, 'ja3s123');
    assert.equal(rows[0].tls_validation, 'ok');
    assert.equal(rows[0].tls_sni_match, 1);
    assert.equal(rows[1].tls_ja3s, undefined);
    assert.equal(rows[1].tls_validation, undefined);
    assert.equal(rows[1].tls_sni_match, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog enriches http.log with flow uid, referrer, status msg, port and proto', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'http.log');
  try {
    writeFileSync(
      log,
      [
        '#separator \\x09',
        '#path\thttp',
        '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\thost\tmethod\turi\tstatus_code\tstatus_msg\treferrer',
        '1767254400.001000\tChttp1\t10.0.0.5\t51000\t203.0.113.77\t80\tportal.example\tGET\t/login\t200\tOK\thttp://ref.example/',
        '1767254400.002000\tChttp2\t10.0.0.5\t51001\t203.0.113.77\t80\tportal.example\tGET\t/x\t404\t-\t-',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.equal(rows[0].flow_uid, 'Chttp1');
    assert.equal(rows[0].http_referrer, 'http://ref.example/');
    assert.equal(rows[0].http_status_msg, 'OK');
    assert.equal(rows[0].src_port, 51000);
    assert.equal(rows[0].proto, 'tcp');
    assert.equal(rows[1].http_referrer, undefined);
    assert.equal(rows[1].http_status_msg, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog enriches dns.log with flow uid, TTL vector, rejection flag and canonical rcode', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'dns.log');
  try {
    writeFileSync(
      log,
      [
        '#separator \\x09',
        '#path\tdns',
        '#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\trcode_name\tanswers\tTTLs\trejected',
        '1767254400.001000\tCdns1\t10.0.0.5\t10.0.0.1\t53\tudp\tflux.example.net\tA\tNOERROR\t1.2.3.4\t300,60,abc\tT',
        '1767254400.002000\tCdns2\t10.0.0.5\t10.0.0.1\t53\tudp\tnx.example.net\tA\t3\t-\t-\tF',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.equal(rows[0].flow_uid, 'Cdns1');
    assert.deepEqual(rows[0].dns_ttls, [300, 60]);
    assert.equal(rows[0].dns_rejected, 1);
    assert.equal(rows[0].rcode, 'NOERROR');
    assert.equal(rows[1].dns_ttls, undefined);
    assert.equal(rows[1].dns_rejected, undefined);
    assert.equal(rows[1].rcode, 'NXDOMAIN');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog maps files.log with sha256-only hash and keeps hostless file rows', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'files.log');
  try {
    writeFileSync(
      log,
      [
        '#separator \\x09',
        '#path\tfiles',
        '#fields\tts\ttx_hosts\trx_hosts\tconn_uids\tfilename\tmime_type\tsha256\tmd5',
        '1767254400.001000\t10.0.0.5,10.0.0.9\t203.0.113.77\tCf1,Cf2\tpayload.bin\tapplication/octet-stream\tAABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\tdeadbeef',
        '1767254400.002000\t-\t-\t-\tlonely.txt\ttext/plain\t-\tdeadbeef',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.equal(rows[0].src_ip, '10.0.0.5');
    assert.equal(rows[0].dst_ip, '203.0.113.77');
    assert.equal(rows[0].flow_uid, 'Cf1');
    assert.equal(rows[0].file_name, 'payload.bin');
    assert.equal(rows[0].mime_type, 'application/octet-stream');
    assert.equal(rows[0].file_hash, 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899');
    assert.equal(rows[1].src_ip, null);
    assert.equal(rows[1].dst_ip, null);
    assert.equal(rows[1].file_name, 'lonely.txt');
    assert.equal(rows[1].file_hash, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog maps smb_files.log action, file path and app', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const log = join(dir, 'smb_files.log');
  try {
    writeFileSync(
      log,
      [
        '#separator \\x09',
        '#path\tsmb_files',
        '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\taction\tpath\tname',
        '1767254400.001000\tCsmb1\t10.0.0.5\t51000\t10.0.0.2\t445\tSMB_FILE_OPEN\t\\\\files\\share\tdoc.docx',
        '1767254400.002000\tCsmb2\t10.0.0.5\t51001\t10.0.0.2\t445\tSMB_FILE_DELETE\t-\told.txt',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(log, (e) => rows.push(e));
    assert.equal(rows.length, 2);
    assert.equal(rows[0].flow_uid, 'Csmb1');
    assert.equal(rows[0].action, 'open');
    assert.equal(rows[0].file_name, '\\\\files\\share\\doc.docx');
    assert.equal(rows[0].app, 'smb');
    assert.equal(rows[1].action, 'deleted');
    assert.equal(rows[1].file_name, 'old.txt');
    assert.equal(rows[1].app, 'smb');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog maps kerberos.log and ntlm.log auth fields', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const krb = join(dir, 'kerberos.log');
  const ntlm = join(dir, 'ntlm.log');
  try {
    writeFileSync(
      krb,
      [
        '#separator \\x09',
        '#path\tkerberos',
        '#fields\tts\tuid\tid.orig_h\tid.resp_h\tsuccess\tclient\terror_msg',
        '1767254400.001000\tCk1\t10.0.0.5\t10.0.0.2\tT\tjsmith\t-',
        '1767254400.002000\tCk2\t10.0.0.5\t10.0.0.2\tF\tjsmith\tKRB_ERR_GENERIC',
      ].join('\n') + '\n',
    );
    writeFileSync(
      ntlm,
      [
        '#separator \\x09',
        '#path\tntlm',
        '#fields\tts\tuid\tid.orig_h\tid.resp_h\tusername\tsuccess\tstatus',
        '1767254400.003000\tCn1\t10.0.0.5\t10.0.0.2\tjsmith\tT\t-',
        '1767254400.004000\tCn2\t10.0.0.5\t10.0.0.2\tjsmith\tF\tSTATUS_LOGON_FAILURE',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(krb, (e) => rows.push(e));
    await readZeekLog(ntlm, (e) => rows.push(e));
    assert.equal(rows.length, 4);
    assert.equal(rows[0].app, 'kerberos');
    assert.equal(rows[0].flow_uid, 'Ck1');
    assert.equal(rows[0].user_name, 'jsmith');
    assert.equal(rows[0].auth_result, 'success');
    assert.equal(rows[0].error_msg, undefined);
    assert.equal(rows[1].auth_result, 'fail');
    assert.equal(rows[1].error_msg, 'KRB_ERR_GENERIC');
    assert.equal(rows[2].app, 'ntlm');
    assert.equal(rows[2].flow_uid, 'Cn1');
    assert.equal(rows[2].user_name, 'jsmith');
    assert.equal(rows[2].auth_result, 'success');
    assert.equal(rows[2].error_msg, undefined);
    assert.equal(rows[3].auth_result, 'fail');
    assert.equal(rows[3].error_msg, 'STATUS_LOGON_FAILURE');
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('readZeekLog maps notice.log and weird.log into threat fields', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const notice = join(dir, 'notice.log');
  const weird = join(dir, 'weird.log');
  try {
    writeFileSync(
      notice,
      [
        '#separator \\x09',
        '#path\tnotice',
        '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tnote\tmsg\tsub',
        '1767254400.001000\tCno1\t10.0.0.5\t51000\t203.0.113.77\t80\ttcp\tScan::Port_Scan\t10.0.0.5 scanned\tlocal',
      ].join('\n') + '\n',
    );
    writeFileSync(
      weird,
      [
        '#separator \\x09',
        '#path\tweird',
        '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tname\taddl',
        '1767254400.002000\tCw1\t10.0.0.5\t51000\t203.0.113.77\t80\tbad_TCP_checksum\textra detail',
        '1767254400.003000\tCw2\t10.0.0.5\t51000\t203.0.113.77\t80\tbad_TCP_checksum\t-',
      ].join('\n') + '\n',
    );
    const rows: EventRow[] = [];
    await readZeekLog(notice, (e) => rows.push(e));
    await readZeekLog(weird, (e) => rows.push(e));
    assert.equal(rows.length, 3);
    assert.equal(rows[0].threat_name, 'Scan::Port_Scan');
    assert.equal(rows[0].threat_type, 'zeek-notice');
    assert.equal(rows[0].flow_uid, 'Cno1');
    assert.equal(rows[0].src_ip, '10.0.0.5');
    assert.equal(rows[0].src_port, 51000);
    assert.equal(rows[0].dst_port, 80);
    assert.equal(rows[0].proto, 'tcp');
    assert.equal(rows[0].raw_line, 'note=Scan::Port_Scan|msg=10.0.0.5 scanned|sub=local');
    assert.equal(rows[1].threat_name, 'bad_TCP_checksum');
    assert.equal(rows[1].threat_type, 'zeek-weird');
    assert.equal(rows[1].flow_uid, 'Cw1');
    assert.equal(rows[1].raw_line, 'extra detail');
    assert.equal(rows[2].raw_line, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestZeekDataset counts files.log as supported and does not skip it', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeek-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const logs = join(dir, 'logs');
    mkdirSync(logs);
    writeFileSync(
      join(logs, 'files.log'),
      ['#separator \\x09', '#path\tfiles', '#fields\tts\ttx_hosts\trx_hosts\tfilename\tsha256', '1767254400.0\t10.0.0.5\t203.0.113.77\tpayload.bin\taabbccddeeff00112233445566778899aabbccddeeff00112233445566778899'].join('\n') + '\n',
    );
    const res = await ingestZeekDataset(db, { tenant: 'acme', target: logs, label: 'zeek-files' });
    assert.equal(res.rows, 1);
    assert.equal(res.skipped, 0);
    assert.ok(res.summary[1]?.includes('files: 1'));
    assert.ok(!res.summary[1]?.includes('skipped unsupported: files'));
    const found = queryEvents(db, 'acme', { label: 'zeek-files', q: 'payload.bin' });
    assert.equal(found.events.length, 1);
    assert.equal(found.events[0].file_hash, 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899');
  } finally {
    db.close();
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
