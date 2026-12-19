// Shared staged-upload root helpers: /api/stage writes here and /api/import may
// delete a target only inside this root.
import { readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';

export const STAGE_ROOT = join(tmpdir(), 'venatic-stage');

export interface StageUsage {
  root: string;
  uploads: number;
  bytes: number;
  staleUploads: number;
  staleBytes: number;
}

export interface StageCleanupResult {
  removed: string[];
  freedBytes: number;
}

/** remove the whole upload-XXXX dir a staged path lives in (never the root itself); best-effort */
export function rmStagedUpload(path: string): void {
  const rel = relative(STAGE_ROOT, resolve(path));
  const top = rel.split(sep)[0];
  if (rel && top && top !== '..' && !isAbsolute(top)) {
    try { rmSync(join(STAGE_ROOT, top), { recursive: true, force: true }); } catch { /* AV/indexer may hold the file */ }
  }
}

export function inStageRoot(p: string): boolean {
  const r = resolve(p);
  return r === STAGE_ROOT || r.startsWith(STAGE_ROOT + sep);
}

function dirBytes(path: string): number {
  let total = 0;
  try {
    for (const e of readdirSync(path, { withFileTypes: true })) {
      const full = join(path, e.name);
      try {
        if (e.isDirectory()) total += dirBytes(full);
        else if (e.isFile()) total += statSync(full).size;
      } catch { /* disappeared or locked mid-scan */ }
    }
  } catch { /* missing or unreadable dir */ }
  return total;
}

function stagedUploads(root: string, nowMs: number): { full: string; bytes: number; ageMs: number }[] {
  let entries;
  try { entries = readdirSync(root, { withFileTypes: true }); } catch { return []; }
  const out: { full: string; bytes: number; ageMs: number }[] = [];
  for (const e of entries) {
    if (!e.isDirectory() || !e.name.startsWith('upload-')) continue;
    const full = join(root, e.name);
    try {
      // Windows cleaners reset dir mtimes, so age = older of birthtime/mtime; birthtime can be 0 on platforms without it
      const st = statSync(full);
      const born = st.birthtimeMs > 0 ? st.birthtimeMs : st.mtimeMs;
      out.push({ full, bytes: dirBytes(full), ageMs: nowMs - Math.min(born, st.mtimeMs) });
    } catch { /* AV/indexer may hold the file; try again next start */ }
  }
  return out;
}

/** report staged upload count/size and how much of it is old enough to sweep */
export function stageUsage(root: string, maxAgeMs: number, nowMs = Date.now()): StageUsage {
  const uploads = stagedUploads(root, nowMs);
  const stale = uploads.filter((u) => u.ageMs > maxAgeMs);
  return {
    root,
    uploads: uploads.length,
    bytes: uploads.reduce((n, u) => n + u.bytes, 0),
    staleUploads: stale.length,
    staleBytes: stale.reduce((n, u) => n + u.bytes, 0),
  };
}

/** remove upload-* dirs older than maxAgeMs; dryRun reports what would be removed */
export function cleanupStage(root: string, maxAgeMs: number, opts: { nowMs?: number; dryRun?: boolean } = {}): StageCleanupResult {
  const stale = stagedUploads(root, opts.nowMs ?? Date.now()).filter((u) => u.ageMs > maxAgeMs);
  const result: StageCleanupResult = { removed: [], freedBytes: 0 };
  for (const u of stale) {
    if (!opts.dryRun) {
      try { rmSync(u.full, { recursive: true, force: true }); } catch { continue; /* AV/indexer may hold the file; try again next start */ }
    }
    result.removed.push(u.full);
    result.freedBytes += u.bytes;
  }
  return result;
}

/** startup sweep: drop upload-* dirs abandoned by servers that died mid-upload (24h grace so a concurrent instance's in-flight uploads survive) */
export function sweepStaleStage(root: string, maxAgeMs: number): void {
  cleanupStage(root, maxAgeMs);
}
