import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readZeekLog } from '../zeek.js';
import type { EventRow } from '../store.js';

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
