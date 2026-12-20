// Long-running operations shared by the worker process: imports, previews,
// model training, run-all hunts and scheduled runs.
import type { DatabaseSync } from 'node:sqlite';
import { closeSync, existsSync, mkdtempSync, openSync, readSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { openDb, getDataset } from './store.js';
import { resolveDbPath } from './config.js';
import { ingestCsvDataset, ingestEvtxDataset, ingestJsonDataset, ingestSiemDataset, ingestSyslogDataset, ingestZeekDataset } from './ingest.js';
import { ingestPrefixDataset, resolvePrefixDataset, trainProtoClassifier } from './prefixes.js';
import { trainLineAutoencoder } from './loglines.js';
import { trainAutoencoder } from './nn.js';
import { huntPayload, huntReadiness, resolveEventsDataset } from './huntpayload.js';
import { allHuntCatalog } from './extensions.js';
import { runSchedule } from './schedules.js';
import { rmStagedUpload, inStageRoot } from './staging.js';
import type { Job, JobResult } from './jobs.js';
import { recordActivity } from './activity.js';

export interface ImportBody { kind?: string; path?: string; tenant?: string; label?: string; replace?: boolean; cleanup?: boolean }
export interface ImportPreviewBody { tenant?: string; path?: string; label?: string }
export interface TrainBody { tenant?: string; label?: string; epochs?: number }

export type JobProgress = (progress: number, message?: string) => void;

/** detect what an import path holds, mirroring the browser upload sniffing and CLI auto-detection. */
export function detectSourceKind(path: string): string {
  if (!existsSync(path)) throw new Error(`path not found: ${path}`);
  if (statSync(path).isDirectory()) return 'zeek';
  const name = path.toLowerCase();
  const fd = openSync(path, 'r');
  let head = '';
  try {
    const buf = Buffer.alloc(4096);
    const n = readSync(fd, buf, 0, 4096, 0);
    head = buf.subarray(0, n).toString('utf8');
  } finally {
    closeSync(fd);
  }
  const first = head.split(/\r?\n/).find((l) => l.trim() !== '') ?? '';
  if (/classify_prefix/i.test(name) || head.includes('classify_prefix')) return 'prefixes';
  if (name.endsWith('.evtx') || head.startsWith('ElfFile\0')) return 'evtx';
  if (name.endsWith('.csv')) {
    const header = first.replace(/^\uFEFF/, '').toLowerCase().split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
    if (header.includes('prefix') || header.includes('payload_prefix')) return 'prefixes';
    return 'dns-csv';
  }
  if (/\.(json|jsonl|ndjson)(\.gz)?$/i.test(name)) return 'json';
  if (name.endsWith('.gz')) return 'zeek';
  if (first.startsWith('#separator')) return 'zeek';
  if (first.startsWith('#')) return 'siem';
  if (/^[A-Za-z_][\w.-]*=/.test(first)) return 'siem';
  if (/^\s*[\[{]/.test(first)) return 'json';
  if (/^<\d{1,3}>/.test(first) || /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s/.test(first) || /^%ASA-/.test(first)) return 'syslog';
  throw new Error(`could not detect source kind for '${basename(path)}' - expected a Zeek log/folder, SIEM export, JSON/NDJSON, syslog, EVTX, protocol prefixes, or DNS CSV`);
}

async function runIngest(db: DatabaseSync, kind: string, opts: { target: string; tenant: string; label?: string; replace?: boolean }): Promise<{ label: string; rows: number; skipped: number; summary: string[] }> {
  if (kind === 'zeek') return ingestZeekDataset(db, opts);
  if (kind === 'siem') return ingestSiemDataset(db, opts);
  if (kind === 'json') return ingestJsonDataset(db, opts);
  if (kind === 'syslog') return ingestSyslogDataset(db, opts);
  if (kind === 'evtx') return ingestEvtxDataset(db, opts);
  if (kind === 'dns-csv') return ingestCsvDataset(db, opts);
  if (kind === 'prefixes') return ingestPrefixDataset(db, opts);
  throw new Error(`unknown ingest kind '${kind}' (zeek, siem, json, syslog, evtx, dns-csv, prefixes)`);
}

export async function handleImport(db: DatabaseSync, b: ImportBody): Promise<JobResult> {
  if (!b.tenant) throw new Error('tenant is required');
  if (!b.path) throw new Error('path is required');
  const path = b.path;
  const startedAtMs = Date.now();
  let name = b.kind || 'import';
  // Local workstation tool: like the CLI, it reads whatever local path the
  // operator points it at. Local-only bind + Host guard keep others out.
  const opts = { target: path, tenant: b.tenant, label: b.label, replace: b.replace };
  try {
    name = b.kind || detectSourceKind(path);
    const r = await (async () => {
      try {
        return await runIngest(db, name, opts);
      } catch (err) {
        // a failed staged import has nowhere else to go - drop its staging copy too
        if (b.cleanup === true && inStageRoot(path)) rmStagedUpload(path);
        throw err;
      }
    })();
    // staged uploads ask for cleanup: the files are fully consumed into sqlite.
    // only ever delete inside the staging root - a caller-named path is never removed.
    if (b.cleanup === true && inStageRoot(path)) rmStagedUpload(path);
    recordActivity(db, {
      tenant: b.tenant,
      kind: 'import',
      name,
      dataset: r.label,
      status: 'ok',
      startedAtMs,
      rows: r.rows,
      skipped: r.skipped,
      message: r.summary.join(' | '),
    });
    return { ok: true, label: r.label, rows: r.rows, summary: r.summary };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    recordActivity(db, { tenant: b.tenant, kind: 'import', name, status: 'error', startedAtMs, error: message, message });
    throw err;
  }
}

export async function handleImportPreview(db: DatabaseSync, b: ImportPreviewBody): Promise<JobResult> {
  if (!b.tenant) throw new Error('tenant is required');
  if (!b.path) throw new Error('path is required');
  const kind = detectSourceKind(b.path);
  const dir = mkdtempSync(join(tmpdir(), 'venatic-preview-'));
  const previewDb = openDb(join(dir, 'preview.db'));
  try {
    const r = await runIngest(previewDb, kind, { target: b.path, tenant: b.tenant, label: b.label, replace: true });
    const existing = getDataset(db, b.tenant, r.label);
    return {
      kind,
      label: r.label,
      rows: r.rows,
      summary: r.summary,
      exists: Boolean(existing),
      importedAt: existing ? existing.imported_at : null,
    };
  } finally {
    previewDb.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

export async function handleMlTrain(db: DatabaseSync, dbOpt: string | undefined, b: TrainBody, onEpoch?: (epoch: number, total: number) => void): Promise<JobResult> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolveEventsDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 60 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 500) throw new Error('epochs must be an integer between 1 and 500');
  return { ...(await trainAutoencoder(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs, onEpoch)) };
}

export async function handleMlLinesTrain(db: DatabaseSync, dbOpt: string | undefined, b: TrainBody, onEpoch?: (epoch: number, total: number) => void): Promise<JobResult> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolveEventsDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 20 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 200) throw new Error('epochs must be an integer between 1 and 200');
  return { ...(await trainLineAutoencoder(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs, onEpoch)) };
}

export async function handleProtoTrain(db: DatabaseSync, dbOpt: string | undefined, b: TrainBody, onEpoch?: (epoch: number, total: number) => void): Promise<JobResult> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolvePrefixDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 20 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 200) throw new Error('epochs must be an integer between 1 and 200');
  return { ...(await trainProtoClassifier(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs, onEpoch)) };
}

export async function handleRunAll(db: DatabaseSync, dbPath: string, b: { tenant?: string; label?: string | null }, progress: JobProgress): Promise<JobResult> {
  if (!b.tenant) throw new Error('tenant is required');
  const label = typeof b.label === 'string' && b.label !== '' ? b.label : null;
  const hunts = huntReadiness(db, dbPath, b.tenant, label);
  const ready = hunts.filter((h) => h.ready);
  const byHunt: Record<string, Record<string, unknown>> = {};
  const errors: string[] = [];
  progress(5, `hunting 0/${ready.length}`);
  for (let i = 0; i < ready.length; i++) {
    const h = ready[i];
    try {
      const q = new URLSearchParams({ hunt: h.id });
      if (label) q.set('label', label);
      if (h.id === 'ensemble') q.set('limit', '500'); // full bounded queue for the workbench; the UI pages it locally
      const payload = await huntPayload(db, dbPath, b.tenant, q);
      if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
        byHunt[h.id] = payload as Record<string, unknown>;
      } else {
        errors.push(`${h.id}: unexpected empty payload`);
      }
    } catch (err) {
      errors.push(`${h.id}: ${err instanceof Error ? err.message : String(err)}`);
    }
    progress(5 + Math.round(((i + 1) / Math.max(1, ready.length)) * 90), `hunting ${i + 1}/${ready.length}`);
  }
  return {
    readiness: { tenant: b.tenant, datasetLabel: label, hunts, catalog: allHuntCatalog() },
    byHunt,
    errors,
  };
}

export async function executeJob(db: DatabaseSync, dbPath: string, job: Job, progress: JobProgress): Promise<JobResult> {
  const payload = job.payload;
  const tenant = typeof payload.tenant === 'string' ? payload.tenant : job.tenant;
  switch (job.kind) {
    case 'import': {
      progress(5, `importing ${typeof payload.path === 'string' ? basename(payload.path) : 'source'}`);
      const r = await handleImport(db, payload as ImportBody);
      progress(99, 'import complete');
      return r;
    }
    case 'import_preview': {
      progress(10, 'previewing import');
      const r = await handleImportPreview(db, payload as ImportPreviewBody);
      progress(99, 'preview ready');
      return r;
    }
    case 'ml_train': {
      progress(5, 'training host model');
      const epochs = typeof payload.epochs === 'number' ? payload.epochs : 60;
      return handleMlTrain(db, dbPath, payload as TrainBody, (done) => progress(5 + Math.round((done / Math.max(1, epochs)) * 90), `epoch ${done}/${epochs}`));
    }
    case 'ml_lines_train': {
      progress(5, 'training log-line model');
      const epochs = typeof payload.epochs === 'number' ? payload.epochs : 20;
      return handleMlLinesTrain(db, dbPath, payload as TrainBody, (done) => progress(5 + Math.round((done / Math.max(1, epochs)) * 90), `epoch ${done}/${epochs}`));
    }
    case 'ml_proto_train': {
      progress(5, 'training protocol model');
      const epochs = typeof payload.epochs === 'number' ? payload.epochs : 20;
      return handleProtoTrain(db, dbPath, payload as TrainBody, (done) => progress(5 + Math.round((done / Math.max(1, epochs)) * 90), `epoch ${done}/${epochs}`));
    }
    case 'run_all':
      return handleRunAll(db, dbPath, { tenant, label: typeof payload.label === 'string' ? payload.label : null }, progress);
    case 'schedule': {
      const scheduleId = Number(payload.scheduleId);
      if (!Number.isInteger(scheduleId) || scheduleId <= 0) throw new Error('schedule job is missing scheduleId');
      progress(10, `running schedule #${scheduleId}`);
      const r = await runSchedule(db, dbPath, scheduleId);
      if (!r.ok) throw new Error(r.error ?? `schedule #${scheduleId} failed`);
      progress(99, r.schedule.lastMessage ?? 'schedule complete');
      return { ok: true, schedule: { ...r.schedule } };
    }
    default:
      throw new Error(`unknown job kind '${String(job.kind)}'`);
  }
}
