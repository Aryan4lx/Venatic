import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { ingestPcapDataset } from '../pcap.js';
import { openDb } from '../store.js';

// minimal parseable Zeek conn.log (same shape zeek -r writes into the logsdir)
const CONN_LOG = [
  '#separator \\x09',
  '#set_separator\t,',
  '#empty_field\t(empty)',
  '#unset_field\t-',
  '#path\tconn',
  '#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes',
  '#types\ttime\taddr\taddr\tport\tenumerated\tstring\tinterval\tcount\tcount',
  '1700000000.000000\t10.0.0.5\t93.184.216.34\t443\ttcp\t-\t1.000000\t100\t200',
  '1700000030.000000\t10.0.0.5\t93.184.216.34\t443\ttcp\t-\t1.000000\t110\t210',
].join('\n');

function withTempDir(fn: (dir: string, db: DatabaseSync) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'th-pcap-test-'));
  const db = openDb(join(dir, 'test.db'));
  return fn(dir, db).finally(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  });
}

test('pcap: verifies zeek, runs it into a temp logsdir, ingests the logs, cleans up', async () => {
  await withTempDir(async (dir, db) => {
    const pcap = join(dir, 'capture.pcap');
    writeFileSync(pcap, 'fake pcap bytes');
    let sawVersion = false;
    let logsDir = '';
    const run = async (cmd: string, args: string[]): Promise<void> => {
      assert.equal(cmd, 'zeek');
      if (args[0] === '--version') {
        sawVersion = true;
        return;
      }
      assert.ok(sawVersion, 'version check must run before the trace is processed');
      assert.deepEqual(args.slice(0, 3), ['-C', '-r', pcap]);
      const dirArg = args.find((a) => a.startsWith('Log::default_logsdir='));
      assert.ok(dirArg, 'zeek must be pointed at the temp logsdir');
      logsDir = dirArg.split('=').slice(1).join('=');
      writeFileSync(join(logsDir, 'conn.log'), CONN_LOG);
    };
    const r = await ingestPcapDataset(db, { target: pcap, tenant: 't1', label: 'cap1', zeek: 'zeek', run });
    assert.ok(r.summary.length > 0);
    const n = (db.prepare('SELECT COUNT(*) AS n FROM events').get() as { n: number }).n;
    assert.equal(n, 2);
    assert.equal(existsSync(logsDir), false, 'temp logsdir must be removed after ingest');
  });
});

test('pcap: a missing or non-runnable zeek yields a clear error', async () => {
  await withTempDir(async (_dir, db) => {
    const run = async (): Promise<void> => {
      throw Object.assign(new Error('spawn zeek ENOENT'), { code: 'ENOENT' });
    };
    await assert.rejects(
      ingestPcapDataset(db, { target: 'x.pcap', tenant: 't1', zeek: 'zeek', run }),
      /not found or not runnable/,
    );
  });
});

test('pcap: zeek runtime failure surfaces stderr and cleans the temp logsdir', async () => {
  await withTempDir(async (dir, db) => {
    const pcap = join(dir, 'capture.pcap');
    writeFileSync(pcap, 'fake pcap bytes');
    let logsDir = '';
    const run = async (_cmd: string, args: string[]): Promise<void> => {
      if (args[0] === '--version') return;
      logsDir = args.find((a) => a.startsWith('Log::default_logsdir='))!.split('=').slice(1).join('=');
      throw new Error('zeek: fatal error, failed to open trace');
    };
    await assert.rejects(
      ingestPcapDataset(db, { target: pcap, tenant: 't1', zeek: 'zeek', run }),
      /failed to open trace/,
    );
    assert.equal(existsSync(logsDir), false, 'temp logsdir must be removed on failure too');
  });
});
