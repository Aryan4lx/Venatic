import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import type { DatabaseSync } from 'node:sqlite';
import { ingestZeekDataset, type IngestOpts, type IngestResult } from './ingest.js';

const execFileP = promisify(execFile);

export interface PcapOpts {
  target: string; // pcap or pcapng file
  tenant: string;
  label?: string;
  replace?: boolean;
  /** zeek command; default: $ZEEK or 'zeek' on PATH */
  zeek?: string;
  /** injectable runner (tests stub this) */
  run?: (cmd: string, args: string[]) => Promise<void>;
}

async function runZeek(cmd: string, args: string[]): Promise<void> {
  try {
    await execFileP(cmd, args, { windowsHide: true });
  } catch (e) {
    const err = e as NodeJS.ErrnoException & { stderr?: string };
    const stderr = (err.stderr ?? '').trim();
    const wrapped = new Error(stderr || err.message) as NodeJS.ErrnoException;
    wrapped.code = err.code; // keep ENOENT/EACCES visible to the caller's fail-fast check
    throw wrapped;
  }
}

/** Ingest a packet capture: run `zeek -r` over it into a temp logsdir, then import the logs as an events dataset. */
export async function ingestPcapDataset(db: DatabaseSync, o: PcapOpts): Promise<IngestResult> {
  const zeek = o.zeek ?? process.env.ZEEK ?? 'zeek';
  const run = o.run ?? runZeek;
  // fail fast with a clean message before touching the capture
  try {
    await run(zeek, ['--version']);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'EACCES') {
      throw new Error(`zeek command '${zeek}' not found or not runnable - install Zeek or pass --zeek / set $ZEEK`);
    }
    throw e;
  }
  const dir = mkdtempSync(join(tmpdir(), 'th-pcap-'));
  try {
    // -C: NIC checksum offload makes zeek silently drop packets from ordinary captures
    await run(zeek, ['-C', '-r', o.target, `Log::default_logsdir=${dir}`]);
    const io: IngestOpts = { target: dir, tenant: o.tenant, label: o.label, replace: o.replace };
    return await ingestZeekDataset(db, io);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}
