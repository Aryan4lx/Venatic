// Local web dashboard: thin JSON API over the exact engine the CLI uses.
// Binds 127.0.0.1 only - this is a workstation tool, not a network service.
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import { closeSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readSync, rmSync, statSync, type Dirent } from 'node:fs';
import { tmpdir } from 'node:os';
import { exec } from 'node:child_process';
import { createRequire } from 'node:module';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  openDb, listTenants, listDatasets, getDataset, latestDataset, deleteDataset, diffCounts, diffKindOf,
  iterAdded, iterRemoved, iterChanged,
  type Dataset,
  type DiffKind,
} from '../store.js';
import { inferProxies } from '../policy.js';
import { isInternalIp, tenantProfile, type HostProfile } from '../profile.js';
import { trainAutoencoder } from '../nn.js';
import { trainLineAutoencoder } from '../loglines.js';
import { hostInventory, hostRoles, netEdges, zoneFlows, type Role } from '../netmap.js';
import { importInventory } from '../inventory.js';
import { readXlsx } from '../xlsx.js';
import { ingestCsvDataset, ingestSiemDataset, ingestZeekDataset } from '../ingest.js';
import { resolveDbPath } from '../config.js';
import { listModels } from '../models.js';
import { hostZeekAssets, listZeekAssets } from '../zeekassets.js';
import { listSuppressions, addSuppression, removeSuppression } from '../suppressions.js';
import { listThresholds, setThreshold, removeThreshold } from '../thresholds.js';
import { listFeedback, setFeedback, removeFeedback } from '../feedback.js';
import { listIntel, addIntel, removeIntel } from '../intel.js';
import { getBook, saveNote, removeNote, saveSavedQuery, removeSavedQuery } from '../book.js';
import { huntPayload, huntReadiness, resolveEventsDataset } from '../huntpayload.js';
import { HUNT_CATALOG } from '../huntcatalog.js';
import { queryEvents, iterateEvents, eventCsvRow, EVENT_CSV_COLUMNS } from '../events.js';
import { generateEvidence, type EvidenceRequest } from '../evidence.js';
import { csvRow } from '../csvout.js';
import { apiContracts, apiErrorBody, diffCsvColumns, diffCsvRow, errorCodeForStatus, isApiErrorCode, type ApiErrorCode } from '../contracts.js';
import { ingestPrefixDataset, resolvePrefixDataset, trainProtoClassifier, scanProtoAnomalies } from '../prefixes.js';
import { listSchedules, saveSchedule, removeSchedule, runSchedule, runDueSchedules, findSchedule, listScheduleRuns } from '../schedules.js';
import { seedDemoTenant, seedSampleDataset, type DemoResult } from '../sample.js';

export interface ServeOpts {
  db?: string;
  port?: number;
  open?: boolean;
  /** when set, every /api call must carry header x-venatic-token (also via VENATIC_PASSWORD) */
  password?: string;
  /** per-file cap for staged uploads (/api/stage), megabytes */
  stageCapMb?: number;
  /** background schedule check interval in ms; 0 disables the timer */
  schedulerMs?: number;
}

const HERE = dirname(fileURLToPath(import.meta.url));

function asset(name: string): string {
  // server.ts sits inside web/ both in src (tsx) and dist; under tsx fall back to
  // node_modules for the chart lib since src/web has no copied assets
  const p = join(HERE, name);
  if (existsSync(p)) return p;
  if (name === 'chart.umd.js') {
    // dev (tsx/src) fallback: the package main is the CJS build, which crashes in a browser -
    // serve the real browser UMD from the package dir instead (build copies this same file)
    return join(dirname(createRequire(import.meta.url).resolve('chart.js')), 'chart.umd.min.js');
  }
  return p;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const buf = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': buf.length });
  res.end(buf);
}

function sendError(res: ServerResponse, status: number, message: string, code?: ApiErrorCode, details?: unknown): void {
  sendJson(res, status, apiErrorBody(status, message, code, details));
}

function sendDownload(res: ServerResponse, type: string, filename: string, body: string): void {
  const buf = Buffer.from(body, 'utf8');
  res.writeHead(200, { 'content-type': type, 'content-length': buf.length, 'content-disposition': `attachment; filename="${filename}"` });
  res.end(buf);
}

/** a handler can set statusCode on its error to override the default 400 */
function statusOf(err: unknown): number {
  const s = (err as { statusCode?: unknown } | null)?.statusCode;
  return typeof s === 'number' ? s : 400;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

interface ImportBody { kind?: string; path?: string; tenant?: string; label?: string; replace?: boolean; cleanup?: boolean }

/** detect what an import path holds, mirroring the browser upload sniffing and CLI auto-detection. */
function detectSourceKind(path: string): string {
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
  if (name.endsWith('.csv')) {
    const header = first.replace(/^\uFEFF/, '').toLowerCase().split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
    if (header.includes('prefix') || header.includes('payload_prefix')) return 'prefixes';
    return 'dns-csv';
  }
  if (name.endsWith('.gz')) return 'zeek';
  if (first.startsWith('#separator')) return 'zeek';
  if (first.startsWith('#')) return 'siem';
  if (/^[A-Za-z_][\w.-]*=/.test(first)) return 'siem';
  throw new Error(`could not detect source kind for '${basename(path)}' - expected a Zeek log/folder, SIEM export, protocol prefixes, or DNS CSV`);
}

// staged uploads land here; /api/import may delete a target only inside this root
const STAGE_ROOT = join(tmpdir(), 'venatic-stage');
const STAGE_CAP_MB_DEFAULT = 512;

/** remove the whole upload-XXXX dir a staged path lives in (never the root itself); best-effort */
function rmStagedUpload(path: string): void {
  const rel = relative(STAGE_ROOT, resolve(path));
  const top = rel.split(sep)[0];
  if (rel && top && top !== '..' && !isAbsolute(top)) {
    try { rmSync(join(STAGE_ROOT, top), { recursive: true, force: true }); } catch { /* AV/indexer may hold the file */ }
  }
}

function inStageRoot(p: string): boolean {
  const r = resolve(p);
  return r === STAGE_ROOT || r.startsWith(STAGE_ROOT + sep);
}

/** startup sweep: drop upload-* dirs abandoned by servers that died mid-upload (24h grace so a concurrent instance's in-flight uploads survive) */
export function sweepStaleStage(root: string, maxAgeMs: number): void {
  let entries: Dirent[];
  try { entries = readdirSync(root, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (!e.isDirectory() || !e.name.startsWith('upload-')) continue;
    const full = join(root, e.name);
    try {
      // Windows cleaners reset dir mtimes, so age = older of birthtime/mtime; birthtime can be 0 on platforms without it
      const st = statSync(full);
      const born = st.birthtimeMs > 0 ? st.birthtimeMs : st.mtimeMs;
      if (Date.now() - Math.min(born, st.mtimeMs) > maxAgeMs) rmSync(full, { recursive: true, force: true });
    } catch { /* AV/indexer may hold a file; try again next start */ }
  }
}

interface StageResult { ok: true; dir: string; file: string }

/** POST /api/stage?name=<file>[&dir=<staging dir>] - raw body streamed to disk, one file per call. */
async function handleStage(req: IncomingMessage, o: ServeOpts, url: URL): Promise<StageResult> {
  // browsers may send a path-ish name; only the basename is honored (traversal guard)
  const name = (url.searchParams.get('name') ?? '').replace(/^.*[\\/]/, '');
  if (!name || name === '.' || name === '..') throw new Error('name is required');
  mkdirSync(STAGE_ROOT, { recursive: true });
  const dirParam = url.searchParams.get('dir');
  let dir: string;
  if (dirParam) {
    if (!inStageRoot(dirParam)) throw new Error('dir is outside the staging area');
    dir = resolve(dirParam);
    if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new Error('staged folder no longer exists');
  } else {
    dir = mkdtempSync(join(STAGE_ROOT, 'upload-'));
  }
  const capMb = o.stageCapMb ?? STAGE_CAP_MB_DEFAULT;
  const cap = capMb * 1024 * 1024;
  const target = join(dir, name);
  // nested folders can hold same-named logs; silently overwriting would drop data
  if (existsSync(target)) {
    const err = new Error(`'${name}' is already staged in this folder`) as Error & { statusCode?: number };
    err.statusCode = 409;
    throw err;
  }
  const ws = createWriteStream(target);
  // stream errors surface as events, not write() throws - capture or they crash the process
  let wsErr: unknown;
  ws.on('error', (e) => { wsErr = e; });
  let total = 0;
  try {
    for await (const chunk of req) {
      total += (chunk as Buffer).length;
      if (total > cap) {
        req.pause(); // stop consuming; the 413 below must reach the client before the socket dies
        const err = new Error(`file exceeds the ${capMb} MB staging cap`) as Error & { statusCode?: number };
        err.statusCode = 413;
        throw err;
      }
      ws.write(chunk as Buffer);
      if (wsErr) throw wsErr;
    }
  } catch (err) {
    try { rmSync(target, { force: true }); } catch { /* staged copy cleanup is best-effort */ }
    throw err;
  } finally {
    await new Promise<void>((res) => ws.end(() => res()));
  }
  if (wsErr) throw wsErr; // flush-time errors (e.g. ENOSPC) only surface at end
  return { ok: true, dir, file: name };
}

async function runIngest(db: DatabaseSync, kind: string, opts: { target: string; tenant: string; label?: string; replace?: boolean }): Promise<{ label: string; rows: number; summary: string[] }> {
  if (kind === 'zeek') return ingestZeekDataset(db, opts);
  if (kind === 'siem') return ingestSiemDataset(db, opts);
  if (kind === 'dns-csv') return ingestCsvDataset(db, opts);
  if (kind === 'prefixes') return ingestPrefixDataset(db, opts);
  throw new Error(`unknown ingest kind '${kind}' (zeek, siem, dns-csv, prefixes)`);
}

async function handleImport(db: DatabaseSync, b: ImportBody): Promise<{ ok: true; label: string; rows: number; summary: string[] }> {
  if (!b.tenant) throw new Error('tenant is required');
  if (!b.path) throw new Error('path is required');
  const path = b.path;
  // Local workstation tool: like the CLI, it reads whatever local path the
  // operator points it at. Local-only bind + Host guard keep others out.
  const opts = { target: path, tenant: b.tenant, label: b.label, replace: b.replace };
  const r = await (async () => {
    try {
      return await runIngest(db, b.kind || detectSourceKind(path), opts);
    } catch (err) {
      // a failed staged import has nowhere else to go - drop its staging copy too
      if (b.cleanup === true && inStageRoot(path)) rmStagedUpload(path);
      throw err;
    }
  })();
  // staged uploads ask for cleanup: the files are fully consumed into sqlite.
  // only ever delete inside the staging root - a caller-named path is never removed.
  if (b.cleanup === true && inStageRoot(path)) rmStagedUpload(path);
  return { ok: true, label: r.label, rows: r.rows, summary: r.summary };
}

interface ImportPreviewBody { tenant?: string; path?: string; label?: string }

async function handleImportPreview(db: DatabaseSync, b: ImportPreviewBody): Promise<unknown> {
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

interface SampleBody { tenant?: string; replace?: boolean }
interface SampleResult { ok: true; label: string; rows: number; summary: string[] }

function handleImportSample(db: DatabaseSync, b: SampleBody): SampleResult {
  if (!b.tenant) throw new Error('tenant is required');
  const r = seedSampleDataset(db, b.tenant, b.replace === true);
  return { ok: true, ...r };
}

interface DemoBody { replace?: boolean }

function handleDemoTenant(db: DatabaseSync, b: DemoBody): DemoResult & { ok: true } {
  return { ok: true, ...seedDemoTenant(db, b.replace === true) };
}

interface TrainBody { tenant?: string; label?: string; epochs?: number }
async function handleMlTrain(db: DatabaseSync, dbOpt: string | undefined, b: TrainBody): Promise<unknown> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolveEventsDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 60 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 500) throw new Error('epochs must be an integer between 1 and 500');
  return trainAutoencoder(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs);
}

interface LinesTrainBody { tenant?: string; label?: string; epochs?: number }
async function handleMlLinesTrain(db: DatabaseSync, dbOpt: string | undefined, b: LinesTrainBody): Promise<unknown> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolveEventsDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 20 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 200) throw new Error('epochs must be an integer between 1 and 200');
  return trainLineAutoencoder(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs);
}

interface ProtoTrainBody { tenant?: string; label?: string; epochs?: number }
async function handleProtoTrain(db: DatabaseSync, dbOpt: string | undefined, b: ProtoTrainBody): Promise<unknown> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolvePrefixDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 20 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 200) throw new Error('epochs must be an integer between 1 and 200');
  return trainProtoClassifier(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs);
}

interface BriefBody { tenant?: string; datasetLabel?: string; rows?: unknown[] }

const BRIEF_MAX_ROWS = 100;
const BRIEF_PROMPT = 'You are a SOC triage assistant for threat-hunt findings. Ground every claim in the FINDINGS JSON below; never invent hosts, IPs, URIs, or events. Output exactly these sections: Summary (2-3 sentences), Likely real threats (ranked with scores), Likely benign noise (with reasons from the data), First three things to open. Be concise.';

function buildBriefPrompt(tenant: string, datasetLabel: string, rows: unknown[]): string {
  return `${BRIEF_PROMPT}\nTenant: ${tenant} - dataset: ${datasetLabel}\nFINDINGS JSON:\n${JSON.stringify(rows)}`;
}

/** an Error carrying an HTTP status for the route's statusOf() mapper */
function httpErr(statusCode: number, message: string): Error {
  return Object.assign(new Error(message), { statusCode });
}

export async function callLlm(endpoint: string, model: string, prompt: string, timeoutMs = 120000): Promise<string> {
  let res: Response;
  try {
    res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model, messages: [{ role: 'user', content: prompt }], temperature: 0.2 }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw httpErr(502, `llm request failed: ${err instanceof Error ? err.message : String(err)} (${endpoint})`);
  }
  if (!res.ok) throw httpErr(502, `llm request failed: HTTP ${res.status} from ${endpoint}`);
  let parsed: { choices?: Array<{ message?: { content?: string } }> };
  try {
    parsed = await res.json() as typeof parsed;
  } catch {
    throw httpErr(502, `llm request failed: non-JSON response from ${endpoint}`);
  }
  const content = parsed.choices?.[0]?.message?.content;
  if (typeof content !== 'string') throw httpErr(502, `llm request failed: no message content in response from ${endpoint}`);
  return content;
}

export function briefingEndpointAllowed(endpoint: string): boolean {
  try {
    const url = new URL(endpoint);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1';
  } catch {
    return false;
  }
}

function assertBriefEndpointAllowed(endpoint: string): void {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error('THREATHUNT_LLM_URL is not a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('THREATHUNT_LLM_URL must use http or https');
  }
  if (!briefingEndpointAllowed(endpoint) && process.env.THREATHUNT_LLM_ALLOW_REMOTE !== '1') {
    throw new Error('briefing endpoint must be loopback (localhost, 127.0.0.1, ::1) - set THREATHUNT_LLM_ALLOW_REMOTE=1 to allow sending findings to a remote endpoint');
  }
}

async function handleBrief(b: BriefBody): Promise<unknown> {
  const endpoint = process.env.THREATHUNT_LLM_URL;
  const model = process.env.THREATHUNT_LLM_MODEL;
  if (!endpoint || !model) throw new Error('briefing not configured - set THREATHUNT_LLM_URL and THREATHUNT_LLM_MODEL');
  assertBriefEndpointAllowed(endpoint);
  const rows = Array.isArray(b.rows) ? b.rows : [];
  if (!rows.length) throw new Error('no findings to brief - run all hunts first');
  const shown = rows.slice(0, BRIEF_MAX_ROWS);
  const capNote = rows.length > BRIEF_MAX_ROWS ? `Note: showing first ${BRIEF_MAX_ROWS} of ${rows.length} findings.\n` : '';
  const brief = await callLlm(endpoint, model, capNote + buildBriefPrompt(b.tenant ?? 'unknown', b.datasetLabel ?? 'unknown', shown));
  return { brief, model, generated_at: new Date().toISOString() };
}

function sendFile(res: ServerResponse, path: string, type: string): void {
  try {
    const buf = readFileSync(path);
    res.writeHead(200, { 'content-type': type, 'content-length': buf.length });
    res.end(buf);
  } catch (err) {
    sendError(res, 500, `cannot read ${path}: ${err instanceof Error ? err.message : String(err)}`, 'internal_error');
  }
}

/** diff rows are capped so a multi-million-row diff cannot blow up the browser */
const SECTION_CAP = 5000;

interface DiffPayload {
  kind: DiffKind;
  baseline: { label: string; imported_at: string; row_count: number };
  incoming: { label: string; imported_at: string; row_count: number };
  counts: { added: number; removed: number; changed: number; unchanged: number };
  added: { hostname: string; count: number | null }[];
  removed: { hostname: string; count: number | null }[];
  changed: { hostname: string; oldCount: number; newCount: number; delta: number }[];
}

function diffKindPair(baseline: Dataset, incoming: Dataset): DiffKind {
  const kind = diffKindOf(baseline);
  const incomingKind = diffKindOf(incoming);
  if (kind !== incomingKind) {
    throw new Error(`cannot diff '${baseline.label}' (${baseline.kind}) against '${incoming.label}' (${incoming.kind}) - pick two datasets of the same kind`);
  }
  return kind;
}

function resolveDiffPair(db: DatabaseSync, url: URL): { from: Dataset; to: Dataset } {
  const tenant = url.searchParams.get('tenant');
  if (!tenant) throw new Error('tenant is required');
  const fromLabel = url.searchParams.get('from');
  if (!fromLabel) throw new Error('from is required');
  const from = getDataset(db, tenant, fromLabel);
  if (!from) throw new Error(`no dataset '${fromLabel}' for tenant '${tenant}'`);
  const kind = diffKindOf(from);
  const toLabel = url.searchParams.get('to');
  const to = toLabel ? getDataset(db, tenant, toLabel) : latestDataset(db, tenant, kind);
  if (!to) throw new Error(toLabel ? `no dataset '${toLabel}' for tenant '${tenant}'` : 'no incoming dataset');
  return { from, to };
}

function csvFileSlug(s: string): string {
  return s.replace(/[^a-zA-Z0-9._-]+/g, '_') || 'dataset';
}

async function writeCsvLine(res: ServerResponse, line: string): Promise<void> {
  if (res.write(`${line}\r\n`)) return;
  await new Promise<void>((resolveWait) => {
    const done = (): void => {
      res.off('drain', done);
      res.off('close', done);
      resolveWait();
    };
    res.once('drain', done);
    res.once('close', done);
  });
}

async function streamDiffCsv(res: ServerResponse, db: DatabaseSync, from: Dataset, to: Dataset, kind: DiffKind): Promise<void> {
  res.writeHead(200, {
    'content-type': 'text/csv; charset=utf-8',
    'content-disposition': `attachment; filename="venatic-${csvFileSlug(from.label)}-vs-${csvFileSlug(to.label)}.csv"`,
  });
  await writeCsvLine(res, `\uFEFF${csvRow(diffCsvColumns(kind))}`);
  for (const r of iterAdded(db, from.id, to.id, kind)) await writeCsvLine(res, csvRow(diffCsvRow('new', r)));
  for (const r of iterRemoved(db, from.id, to.id, kind)) await writeCsvLine(res, csvRow(diffCsvRow('removed', r)));
  for (const r of iterChanged(db, from.id, to.id, kind)) await writeCsvLine(res, csvRow(diffCsvRow('changed', r)));
  res.end();
}

async function streamEventsCsv(res: ServerResponse, db: DatabaseSync, tenant: string, params: URLSearchParams): Promise<void> {
  const { dataset, rows } = iterateEvents(db, tenant, {
    label: params.get('label'),
    src: params.get('src'),
    dst: params.get('dst'),
    port: params.get('port'),
    proto: params.get('proto'),
    q: params.get('q'),
    from: params.get('from'),
    to: params.get('to'),
  });
  res.writeHead(200, {
    'content-type': 'text/csv; charset=utf-8',
    'content-disposition': `attachment; filename="venatic-events-${csvFileSlug(dataset.label)}.csv"`,
  });
  try {
    await writeCsvLine(res, `\uFEFF${EVENT_CSV_COLUMNS.join(',')}`);
    for (const e of rows) await writeCsvLine(res, eventCsvRow(e));
  } finally {
    res.end();
  }
}

function diffPayload(db: Parameters<typeof listTenants>[0], baseline: Dataset, incoming: Dataset): DiffPayload {
  const kind = diffKindPair(baseline, incoming);
  const counts = diffCounts(db, baseline.id, incoming.id, kind);
  const take = <T>(iter: IterableIterator<T>, score: (x: T) => number): T[] =>
    Array.from(iter).sort((a, b) => score(b) - score(a)).slice(0, SECTION_CAP);
  const added = take(iterAdded(db, baseline.id, incoming.id, kind), (x) => x.count ?? 0);
  const removed = take(iterRemoved(db, baseline.id, incoming.id, kind), (x) => x.count ?? 0);
  const changed = take(iterChanged(db, baseline.id, incoming.id, kind), (x) => Math.abs(x.newCount - x.oldCount)).map((x) => ({
    hostname: x.hostname,
    oldCount: x.oldCount,
    newCount: x.newCount,
    delta: x.newCount - x.oldCount,
  }));
  return {
    kind,
    baseline: { label: baseline.label, imported_at: baseline.imported_at, row_count: baseline.row_count },
    incoming: { label: incoming.label, imported_at: incoming.imported_at, row_count: incoming.row_count },
    counts,
    added,
    removed,
    changed,
  };
}

interface ProfileSummary {
  hosts: number;
  internal: number;
  external: number;
  roles: { server: number; client: number; unknown: number };
  coverage: Record<string, number>;
  proxies: { ip: string; clients: number; extTargets: number; users: number }[];
  top: { ip: string; role: Role; peers: number; extPeerCount: number; conns: number; bytes: number; datasetsSeen: number }[];
}

function profileSummary(db: DatabaseSync, tenant: string): ProfileSummary {
  const hosts = [...tenantProfile(db, tenant).values()];
  const latest = db.prepare("SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' ORDER BY imported_at DESC, id DESC LIMIT 1").get(tenant) as { id: number } | undefined;
  const rolesMap: Map<string, Role> = latest ? hostRoles(db, latest.id) : new Map<string, Role>();
  const roles = { server: 0, client: 0, unknown: 0 };
  const roleOf = (h: HostProfile): Role => rolesMap.get(h.ip) ?? 'unknown';
  for (const h of hosts) roles[roleOf(h)]++;
  const coverage: Record<string, number> = {};
  for (const h of hosts) {
    const bucket = h.datasetsSeen >= 3 ? '3+' : String(h.datasetsSeen);
    coverage[bucket] = (coverage[bucket] ?? 0) + 1;
  }
  return {
    hosts: hosts.length,
    internal: hosts.filter((h) => isInternalIp(h.ip)).length,
    external: hosts.filter((h) => !isInternalIp(h.ip)).length,
    roles,
    coverage,
    // heuristic inference, labeled "inferred" wherever shown
    proxies: inferProxies(db, tenant).map((p) => ({ ip: p.ip, clients: p.clients, extTargets: p.extTargets.length, users: p.users.length })),
    top: hosts
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, 25)
      .map((h) => ({ ip: h.ip, role: roleOf(h), peers: h.peers, extPeerCount: h.extPeerCount, conns: h.conns, bytes: h.bytes, datasetsSeen: h.datasetsSeen })),
  };
}

export async function startServe(o: ServeOpts = {}): Promise<{ port: number; close(): void; url: string }> {
  const dbPath = resolveDbPath(o.db);
  const db = openDb(dbPath);
  sweepStaleStage(STAGE_ROOT, 24 * 3600 * 1000); // reclaim staged uploads left by servers that died mid-upload
  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    try {
      // The POST routes change state, and any web page can fire a cross-site POST
      // at 127.0.0.1 even without reading the response - reject foreign Host headers.
      const addr = server.address() as AddressInfo;
      const host = (req.headers.host ?? '').toLowerCase();
      // Browsers omit a default :80 from Host - accept the bare names on port 80.
      if (host !== `127.0.0.1:${addr.port}` && host !== `localhost:${addr.port}` && !(addr.port === 80 && (host === '127.0.0.1' || host === 'localhost'))) {
        return sendError(res, 403, 'forbidden - the dashboard is local-only', 'forbidden');
      }
      // optional shared-password auth: the app shell loads, then the UI prompts
      const password = o.password ?? process.env.VENATIC_PASSWORD ?? '';
      if (password && url.pathname.startsWith('/api/')) {
        // compare sha256 digests so wrong-length guesses get no timing signal
        const given = createHash('sha256').update(String(req.headers['x-venatic-token'] ?? ''), 'utf8').digest();
        const want = createHash('sha256').update(password, 'utf8').digest();
        if (!timingSafeEqual(given, want)) {
          return sendError(res, 401, 'unauthorized - set the x-venatic-token header to the dashboard password', 'unauthorized');
        }
      }
      switch (true) {
        case req.method === 'POST' && req.headers['sec-fetch-site'] === 'cross-site':
          // a webpage can silently POST here (no preflight); nothing legitimate does it
          return sendError(res, 403, 'cross-site requests are not accepted', 'forbidden');
        case req.method === 'POST' && url.pathname === '/api/stage':
          return sendJson(res, 200, await handleStage(req, o, url));
        case req.method === 'POST' && url.pathname === '/api/import':
          return sendJson(res, 200, await handleImport(db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as ImportBody));
        case req.method === 'POST' && url.pathname === '/api/import-preview':
          return sendJson(res, 200, await handleImportPreview(db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as ImportPreviewBody));
        case req.method === 'POST' && url.pathname === '/api/import-sample':
          return sendJson(res, 200, handleImportSample(db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as SampleBody));
        case req.method === 'POST' && url.pathname === '/api/demo-tenant':
          return sendJson(res, 200, handleDemoTenant(db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as DemoBody));
        case req.method === 'POST' && url.pathname === '/api/ml-train':
          return sendJson(res, 200, await handleMlTrain(db, o.db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as TrainBody));
        case req.method === 'POST' && url.pathname === '/api/ml-lines-train':
          return sendJson(res, 200, await handleMlLinesTrain(db, o.db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as LinesTrainBody));
        case req.method === 'POST' && url.pathname === '/api/ml-proto-train':
          return sendJson(res, 200, await handleProtoTrain(db, o.db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as ProtoTrainBody));
        case url.pathname === '/api/proto-scan': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const ds = resolvePrefixDataset(db, tenant, url.searchParams.get('label'));
          const threshold = Number(url.searchParams.get('threshold') ?? '0.95');
          const limit = Number(url.searchParams.get('limit') ?? '25');
          const findings = await scanProtoAnomalies(db, ds.id, resolveDbPath(o.db), tenant, threshold, limit);
          return sendJson(res, 200, { label: ds.label, findings });
        }
        case req.method === 'POST' && url.pathname === '/api/evidence': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as Record<string, unknown>;
          if (b.kind !== 'finding' && b.kind !== 'queue') throw new Error("kind must be 'finding' or 'queue'");
          const evidenceReq: EvidenceRequest = {
            tenant: typeof b.tenant === 'string' ? b.tenant : '',
            label: typeof b.label === 'string' ? b.label : null,
            kind: b.kind,
            format: typeof b.format === 'string' ? b.format : undefined,
            finding: b.finding,
            rawLimit: typeof b.rawLimit === 'number' ? b.rawLimit : undefined,
          };
          const result = await generateEvidence(db, dbPath, evidenceReq);
          let type = 'text/markdown; charset=utf-8';
          if (result.format === 'json') type = 'application/json; charset=utf-8';
          else if (result.format === 'html') type = 'text/html; charset=utf-8';
          return sendDownload(res, type, result.filename, result.body);
        }
        case req.method === 'POST' && url.pathname === '/api/brief':
          return sendJson(res, 200, await handleBrief((JSON.parse((await readBody(req)) || '{}') ?? {}) as BriefBody));
        case url.pathname === '/':
          return sendFile(res, asset('app.html'), 'text/html; charset=utf-8');
        case url.pathname === '/chart.umd.js':
          return sendFile(res, asset('chart.umd.js'), 'text/javascript; charset=utf-8');
        case url.pathname === '/api/tenants':
          return sendJson(res, 200, listTenants(db));
        case url.pathname === '/api/datasets':
          return sendJson(res, 200, listDatasets(db, url.searchParams.get('tenant') ?? undefined));
        case url.pathname === '/api/models': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, { tenant, models: listModels(db, dbPath, tenant) });
        }
        case req.method === 'POST' && url.pathname === '/api/datasets/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; label?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.label !== 'string' || b.label.trim() === '') throw new Error('label is required');
          const tenant = b.tenant.trim();
          const label = b.label.trim();
          const ds = getDataset(db, tenant, label);
          if (!ds) throw new Error(`no dataset '${label}' for tenant '${tenant}'`);
          deleteDataset(db, ds.id);
          return sendJson(res, 200, { ok: true, tenant, label: ds.label, kind: ds.kind, rows: ds.row_count });
        }
        case url.pathname === '/api/diff': {
          const { from, to } = resolveDiffPair(db, url);
          return sendJson(res, 200, diffPayload(db, from, to));
        }
        case url.pathname === '/api/diff-csv': {
          const { from, to } = resolveDiffPair(db, url);
          const kind = diffKindPair(from, to);
          return await streamDiffCsv(res, db, from, to, kind);
        }
        case req.method === 'GET' && url.pathname === '/api/suppressions': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, listSuppressions(db, tenant));
        }
        case req.method === 'POST' && url.pathname === '/api/suppressions': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown; pattern?: unknown; note?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.pattern !== 'string') throw new Error('pattern is required');
          const rule = addSuppression(db, b.tenant.trim(), {
            hunt: typeof b.hunt === 'string' ? b.hunt : undefined,
            pattern: b.pattern,
            note: typeof b.note === 'string' ? b.note : undefined,
          });
          return sendJson(res, 200, { ok: true, rule });
        }
        case req.method === 'POST' && url.pathname === '/api/suppressions/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; id?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const id = typeof b.id === 'number' ? b.id : Number(b.id);
          if (!removeSuppression(db, b.tenant.trim(), id)) throw new Error(`no suppression #${id}`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'GET' && url.pathname === '/api/feedback': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, listFeedback(db, tenant));
        }
        case req.method === 'POST' && url.pathname === '/api/feedback': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown; pattern?: unknown; verdict?: unknown; note?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.pattern !== 'string') throw new Error('pattern is required');
          if (typeof b.verdict !== 'string') throw new Error('verdict is required');
          const rule = setFeedback(db, b.tenant.trim(), {
            hunt: typeof b.hunt === 'string' ? b.hunt : undefined,
            pattern: b.pattern,
            verdict: b.verdict,
            note: typeof b.note === 'string' ? b.note : undefined,
          });
          return sendJson(res, 200, { ok: true, rule });
        }
        case req.method === 'POST' && url.pathname === '/api/feedback/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; id?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const id = typeof b.id === 'number' ? b.id : Number(b.id);
          if (!removeFeedback(db, b.tenant.trim(), id)) throw new Error(`no feedback #${id}`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'GET' && url.pathname === '/api/thresholds': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, listThresholds(db, tenant));
        }
        case req.method === 'POST' && url.pathname === '/api/thresholds': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown; minScore?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.hunt !== 'string') throw new Error('hunt is required');
          const minScore = typeof b.minScore === 'number' ? b.minScore : Number(b.minScore);
          const threshold = setThreshold(db, b.tenant.trim(), b.hunt, minScore);
          return sendJson(res, 200, { ok: true, threshold });
        }
        case req.method === 'POST' && url.pathname === '/api/thresholds/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.hunt !== 'string') throw new Error('hunt is required');
          if (!removeThreshold(db, b.tenant.trim(), b.hunt)) throw new Error(`no threshold for hunt '${b.hunt}'`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'GET' && url.pathname === '/api/book': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, getBook(db, tenant));
        }
        case req.method === 'POST' && url.pathname === '/api/book/notes': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown; subject?: unknown; detail?: unknown; note?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const note = saveNote(db, b.tenant.trim(), {
            hunt: String(b.hunt ?? ''),
            subject: String(b.subject ?? ''),
            detail: typeof b.detail === 'string' ? b.detail : undefined,
            note: String(b.note ?? ''),
          });
          return sendJson(res, 200, { ok: true, note });
        }
        case req.method === 'POST' && url.pathname === '/api/book/notes/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown; subject?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (!removeNote(db, b.tenant.trim(), String(b.hunt ?? ''), String(b.subject ?? ''))) throw new Error(`no note for '${String(b.subject ?? '')}'`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'POST' && url.pathname === '/api/book/queries': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; name?: unknown; sev?: unknown; detector?: unknown; sort?: unknown; search?: unknown; grouped?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const query = saveSavedQuery(db, b.tenant.trim(), {
            name: String(b.name ?? ''),
            sev: typeof b.sev === 'string' ? b.sev : undefined,
            detector: typeof b.detector === 'string' ? b.detector : undefined,
            sort: typeof b.sort === 'string' ? b.sort : undefined,
            search: typeof b.search === 'string' ? b.search : undefined,
            grouped: typeof b.grouped === 'boolean' ? b.grouped : undefined,
          });
          return sendJson(res, 200, { ok: true, query });
        }
        case req.method === 'POST' && url.pathname === '/api/book/queries/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; id?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const id = typeof b.id === 'number' ? b.id : Number(b.id);
          if (!removeSavedQuery(db, b.tenant.trim(), id)) throw new Error(`no saved view #${id}`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'GET' && url.pathname === '/api/intel': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, listIntel(db, tenant));
        }
        case req.method === 'POST' && url.pathname === '/api/intel': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; value?: unknown; kind?: unknown; note?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.value !== 'string') throw new Error('indicator value is required');
          const indicator = addIntel(db, b.tenant.trim(), {
            value: b.value,
            kind: typeof b.kind === 'string' ? b.kind : undefined,
            note: typeof b.note === 'string' ? b.note : undefined,
          });
          return sendJson(res, 200, { ok: true, indicator });
        }
        case req.method === 'POST' && url.pathname === '/api/intel/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; id?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const id = typeof b.id === 'number' ? b.id : Number(b.id);
          if (!removeIntel(db, b.tenant.trim(), id)) throw new Error(`no intel indicator #${id}`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'GET' && url.pathname === '/api/schedules': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, listSchedules(db, tenant));
        }
        case req.method === 'GET' && url.pathname === '/api/schedule-runs': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const rawId = url.searchParams.get('scheduleId');
          let scheduleId: number | undefined;
          if (rawId !== null && rawId !== '') {
            scheduleId = Number(rawId);
            if (!Number.isInteger(scheduleId) || scheduleId <= 0) throw new Error('scheduleId must be a positive integer');
          }
          const rawLimit = url.searchParams.get('limit');
          const limit = rawLimit == null || rawLimit === '' ? 20 : Number(rawLimit);
          if (!Number.isFinite(limit)) throw new Error('limit must be a number');
          return sendJson(res, 200, listScheduleRuns(db, tenant, scheduleId, limit));
        }
        case req.method === 'POST' && url.pathname === '/api/schedules': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; hunt?: unknown; label?: unknown; everyMinutes?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.hunt !== 'string') throw new Error('hunt is required');
          const everyMinutes = typeof b.everyMinutes === 'number' ? b.everyMinutes : Number(b.everyMinutes);
          const schedule = saveSchedule(db, b.tenant.trim(), {
            hunt: b.hunt,
            label: typeof b.label === 'string' ? b.label : undefined,
            everyMinutes,
          });
          return sendJson(res, 200, { ok: true, schedule });
        }
        case req.method === 'POST' && url.pathname === '/api/schedules/delete': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; id?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const id = typeof b.id === 'number' ? b.id : Number(b.id);
          if (!removeSchedule(db, b.tenant.trim(), id)) throw new Error(`no schedule #${id}`);
          return sendJson(res, 200, { ok: true });
        }
        case req.method === 'POST' && url.pathname === '/api/schedules/run': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; id?: unknown };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          const id = typeof b.id === 'number' ? b.id : Number(b.id);
          if (!findSchedule(db, b.tenant.trim(), id)) throw new Error(`no schedule #${id}`);
          return sendJson(res, 200, await runSchedule(db, dbPath, id));
        }
        case url.pathname === '/api/hunts': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const label = url.searchParams.get('label');
          return sendJson(res, 200, { tenant, datasetLabel: label, hunts: huntReadiness(db, dbPath, tenant, label), catalog: HUNT_CATALOG });
        }
        case url.pathname === '/api/hunt-catalog': {
          return sendJson(res, 200, { hunts: HUNT_CATALOG });
        }
        case url.pathname === '/api/contracts': {
          return sendJson(res, 200, apiContracts());
        }
        case url.pathname === '/api/hunt': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, await huntPayload(db, dbPath, tenant, url.searchParams));
        }
        case url.pathname === '/api/inventory': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const ds = resolveEventsDataset(db, tenant, url.searchParams.get('label'));
          return sendJson(res, 200, hostInventory(db, ds.id));
        }
        case url.pathname === '/api/netmap': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const ds = resolveEventsDataset(db, tenant, url.searchParams.get('label'));
          return sendJson(res, 200, { edges: netEdges(db, ds.id), zoneFlows: zoneFlows(db, ds.id) });
        }
        case req.method === 'POST' && url.pathname === '/api/import-inventory': {
          const b = (JSON.parse((await readBody(req)) || '{}') ?? {}) as { tenant?: unknown; path?: unknown; replace?: boolean };
          if (typeof b.tenant !== 'string' || b.tenant.trim() === '') throw new Error('tenant is required');
          if (typeof b.path !== 'string' || b.path.trim() === '') throw new Error('path is required');
          const rows = readXlsx(readFileSync(b.path));
          return sendJson(res, 200, { ok: true, ...importInventory(db, b.tenant.trim(), rows, { replace: b.replace === true }) });
        }
        case url.pathname === '/api/zeek-assets': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, listZeekAssets(db, tenant));
        }
        case url.pathname === '/api/assets': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const rows = db.prepare('SELECT kind, name, cidr, ip, site, role, owner FROM assets WHERE tenant = ? ORDER BY kind, name').all(tenant) as {
            kind: string; name: string | null; cidr: string | null; ip: string | null; site: string | null; role: string | null; owner: string | null;
          }[];
          return sendJson(res, 200, {
            hosts: rows.filter((r) => r.kind === 'host').length,
            ranges: rows.filter((r) => r.kind === 'range').length,
            nameOnly: rows.filter((r) => r.kind === 'host' && r.ip === null).length,
            assets: rows,
          });
        }
        case url.pathname === '/api/profile': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, profileSummary(db, tenant));
        }
        case url.pathname === '/api/host': {
          const tenant = url.searchParams.get('tenant');
          const ip = url.searchParams.get('ip');
          if (!tenant || !ip) throw new Error('tenant and ip are required');
          const hp = tenantProfile(db, tenant).get(ip);
          const za = hostZeekAssets(db, tenant, ip);
          if (!hp && !za.hostnames.length && !za.macs.length && !za.services.length && !za.software.length) {
            return sendError(res, 404, `unknown host '${ip}' for tenant '${tenant}'`, 'not_found');
          }
          return sendJson(res, 200, {
            ip,
            peers: hp?.peers ?? 0,
            peerIps: hp ? [...hp.peerIps].sort((a, b) => a.localeCompare(b)) : [],
            ports: hp ? [...hp.ports].sort((a, b) => a - b) : [],
            extPeerCount: hp?.extPeerCount ?? 0,
            conns: hp?.conns ?? 0,
            bytes: hp?.bytes ?? 0,
            inboundServiceConns: hp?.inboundServiceConns ?? 0,
            inboundServicePeers: hp?.inboundServicePeers ?? 0,
            firstSeenMs: hp?.firstSeenMs ?? null,
            lastSeenMs: hp?.lastSeenMs ?? null,
            datasetsSeen: hp?.datasetsSeen ?? 0,
            internal: isInternalIp(ip),
            hostnames: za.hostnames,
            macs: za.macs,
            services: za.services,
            software: za.software,
          });
        }
        case url.pathname === '/api/events-csv': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return await streamEventsCsv(res, db, tenant, url.searchParams);
        }
        case url.pathname === '/api/events': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const rawLimit = url.searchParams.get('limit');
          const limit = rawLimit === null ? 50 : Number(rawLimit);
          return sendJson(res, 200, queryEvents(db, tenant, {
            label: url.searchParams.get('label'),
            src: url.searchParams.get('src'),
            dst: url.searchParams.get('dst'),
            port: url.searchParams.get('port'),
            proto: url.searchParams.get('proto'),
            q: url.searchParams.get('q'),
            from: url.searchParams.get('from'),
            to: url.searchParams.get('to'),
            limit,
          }));
        }
        default:
          return sendError(res, 404, 'not found', 'not_found');
      }
    } catch (err) {
      const status = statusOf(err);
      const e = err as { code?: unknown; details?: unknown } | null;
      const code = isApiErrorCode(e?.code) ? e.code : errorCodeForStatus(status);
      return sendError(res, status, err instanceof Error ? err.message : String(err), code, e?.details);
    }
  });
  const requested = o.port ?? 8422;
  await new Promise<void>((res, rej) => {
    server.once('listening', res);
    server.once('error', rej);
    server.listen(requested, '127.0.0.1');
  });
  const port = (server.address() as AddressInfo).port; // port 0 -> actual ephemeral port
  const url = `http://127.0.0.1:${port}`;
  let timer: ReturnType<typeof setInterval> | undefined;
  if (o.schedulerMs !== 0) {
    let busy = false;
    timer = setInterval(() => {
      if (busy) return;
      busy = true;
      void runDueSchedules(db, dbPath).catch(() => {}).finally(() => { busy = false; });
    }, o.schedulerMs ?? 60_000);
    timer.unref?.();
  }
  const close = (): void => {
    if (timer) clearInterval(timer);
    server.close();
    db.close();
  };
  if (o.open !== false) {
    let cmd = `xdg-open "${url}"`;
    if (process.platform === 'win32') cmd = `start "" "${url}"`;
    else if (process.platform === 'darwin') cmd = `open "${url}"`;
    exec(cmd, () => {});
  }
  return { port, close, url };
}
