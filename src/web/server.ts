// Local web dashboard: thin JSON API over the exact engine the CLI uses.
// Binds 127.0.0.1 only - this is a workstation tool, not a network service.
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import { createWriteStream, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, type Dirent } from 'node:fs';
import { tmpdir } from 'node:os';
import { exec } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  openDb, listTenants, listDatasets, getDataset, latestDataset, diffCounts,
  iterAdded, iterRemoved, iterChanged,
  type Dataset,
} from '../store.js';
import { huntBeaconing, huntLongConns, huntVolume, huntDnsTunnel, huntFftBeacons, huntDnsClusters, huntLateral, huntPortScan, huntTransfer, huntExfil, huntWeb, huntDdnsC2, huntResponseOutlier, huntPcr, huntIngress, huntRareUri, huntDga, huntAuthBrute, huntFastFlux, huntIsoForest } from '../hunts.js';
import { huntPolicy, inferProxies } from '../policy.js';
import { huntGaps } from '../gaps.js';
import { isInternalIp, tenantProfile, type HostProfile } from '../profile.js';
import { scoreHosts, trainAutoencoder } from '../nn.js';
import { runEnsemble } from '../ensemble.js';
import { hostInventory, hostRoles, netEdges, zoneFlows, type Role } from '../netmap.js';
import { tenantRanges } from '../ranges.js';
import { tenantChokepoints } from '../chokepoints.js';
import { tenantInventory, importInventory } from '../inventory.js';
import { tenantDrift } from '../drift.js';
import { tenantPeers } from '../peers.js';
import { tenantEpochs } from '../epochs.js';
import { readXlsx } from '../xlsx.js';
import { ingestCsvDataset, ingestSiemDataset, ingestZeekDataset } from '../ingest.js';
import { resolveDbPath } from '../config.js';

export interface ServeOpts {
  db?: string;
  port?: number;
  open?: boolean;
  /** when set, every /api call must carry header x-venatic-token (also via VENATIC_PASSWORD) */
  password?: string;
  /** per-file cap for staged uploads (/api/stage), megabytes */
  stageCapMb?: number;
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

async function handleImport(db: DatabaseSync, b: ImportBody): Promise<{ ok: true; label: string; rows: number; summary: string[] }> {
  if (!b.tenant) throw new Error('tenant is required');
  if (!b.path) throw new Error('path is required');
  const path = b.path;
  // Local workstation tool: like the CLI, it reads whatever local path the
  // operator points it at. Local-only bind + Host guard keep others out.
  const opts = { target: path, tenant: b.tenant, label: b.label, replace: b.replace };
  const r = await (async () => {
    try {
      if (b.kind === 'zeek') return ingestZeekDataset(db, opts);
      if (b.kind === 'siem') return ingestSiemDataset(db, opts);
      if (b.kind === 'dns-csv') return ingestCsvDataset(db, opts);
      throw new Error(`unknown ingest kind '${b.kind ?? ''}' (zeek, siem, dns-csv)`);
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

interface TrainBody { tenant?: string; label?: string; epochs?: number }
async function handleMlTrain(db: DatabaseSync, dbOpt: string | undefined, b: TrainBody): Promise<unknown> {
  if (!b.tenant) throw new Error('tenant is required');
  const ds = resolveEventsDataset(db, b.tenant, b.label ?? null);
  const epochs = b.epochs === undefined ? 60 : b.epochs;
  if (typeof epochs !== 'number' || !Number.isInteger(epochs) || epochs < 1 || epochs > 500) throw new Error('epochs must be an integer between 1 and 500');
  return trainAutoencoder(db, ds.id, resolveDbPath(dbOpt), b.tenant, ds.label, epochs);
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

async function handleBrief(b: BriefBody): Promise<unknown> {
  const endpoint = process.env.THREATHUNT_LLM_URL;
  const model = process.env.THREATHUNT_LLM_MODEL;
  if (!endpoint || !model) throw new Error('briefing not configured - set THREATHUNT_LLM_URL and THREATHUNT_LLM_MODEL');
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
    sendJson(res, 500, { error: `cannot read ${path}: ${err instanceof Error ? err.message : String(err)}` });
  }
}

/** diff rows are capped so a multi-million-row diff cannot blow up the browser */
const SECTION_CAP = 5000;

interface DiffPayload {
  baseline: { label: string; imported_at: string; row_count: number };
  incoming: { label: string; imported_at: string; row_count: number };
  counts: { added: number; removed: number; changed: number; unchanged: number };
  added: { hostname: string; count: number | null }[];
  removed: { hostname: string; count: number | null }[];
  changed: { hostname: string; oldCount: number; newCount: number; delta: number }[];
}

function diffPayload(db: Parameters<typeof listTenants>[0], baseline: Dataset, incoming: Dataset): DiffPayload {
  const counts = diffCounts(db, baseline.id, incoming.id);
  const take = <T>(iter: IterableIterator<T>, score: (x: T) => number): T[] =>
    Array.from(iter).sort((a, b) => score(b) - score(a)).slice(0, SECTION_CAP);
  const added = take(iterAdded(db, baseline.id, incoming.id), (x) => x.count ?? 0);
  const removed = take(iterRemoved(db, baseline.id, incoming.id), (x) => x.count ?? 0);
  const changed = take(iterChanged(db, baseline.id, incoming.id), (x) => Math.abs(x.newCount - x.oldCount)).map((x) => ({
    hostname: x.hostname,
    oldCount: x.oldCount,
    newCount: x.newCount,
    delta: x.newCount - x.oldCount,
  }));
  return {
    baseline: { label: baseline.label, imported_at: baseline.imported_at, row_count: baseline.row_count },
    incoming: { label: incoming.label, imported_at: incoming.imported_at, row_count: incoming.row_count },
    counts,
    added,
    removed,
    changed,
  };
}

const HUNT_NAMES = ['beaconing', 'fft-beacons', 'long-conns', 'volume', 'dnstunnel', 'dns-clusters', 'lateral', 'scan', 'transfer', 'exfil', 'policy', 'gaps', 'web', 'ddns-c2', 'resp-outlier', 'pcr', 'ingress', 'rare-uri', 'dga', 'auth-brute', 'fast-flux', 'coverage', 'chokepoints', 'inventory', 'drift', 'peers', 'epochs', 'ml-anomaly', 'iso-forest', 'ensemble'] as const;

function resolveEventsDataset(db: Parameters<typeof listTenants>[0], tenant: string, label: string | null): Dataset {
  const ds = label ? getDataset(db, tenant, label) : latestDataset(db, tenant, 'events');
  if (!ds) throw new Error(label ? `no dataset '${label}' for tenant '${tenant}'` : `no events dataset for tenant '${tenant}'`);
  if (ds.kind !== 'events') throw new Error(`dataset '${ds.label}' is a DNS baseline (kind=dns) - this endpoint runs on event data`);
  return ds;
}

async function huntPayload(db: Parameters<typeof listTenants>[0], tenant: string, q: URLSearchParams): Promise<unknown> {
  const name = q.get('hunt') ?? '';
  if (!(HUNT_NAMES as readonly string[]).includes(name)) {
    throw new Error(`unknown hunt '${name}' (one of: ${HUNT_NAMES.join(', ')})`);
  }
  const label = q.get('label');
  const ds = resolveEventsDataset(db, tenant, label);
  const num = (k: string): number | undefined => {
    const v = q.get(k);
    if (v === null || v === '') return undefined;
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0) throw new Error(`invalid ${k}: '${v}'`);
    return n;
  };
  let findings: unknown;
  switch (name) {
    case 'beaconing':
      findings = huntBeaconing(db, ds.id, { minConns: num('min-conns'), maxCv: num('max-cv'), minIntervalMs: num('min-interval'), limit: num('limit') });
      break;
    case 'fft-beacons':
      findings = huntFftBeacons(db, ds.id, { minConns: num('min-conns'), limit: num('limit') });
      break;
    case 'long-conns':
      findings = huntLongConns(db, ds.id, { minDurationMs: num('min-duration'), limit: num('limit') });
      break;
    case 'volume':
      findings = huntVolume(db, ds.id, { by: q.get('by') === 'dst' ? 'dst' : 'src', limit: num('limit') }).map((x) => ({
        ...x,
        // JSON has no Infinity; null = "any traffic at all" (median was 0)
        medianRatio: Number.isFinite(x.medianRatio) ? x.medianRatio : null,
      }));
      break;
    case 'dns-clusters':
      findings = huntDnsClusters(db, ds.id, { limit: num('limit') });
      break;
    case 'lateral':
      findings = huntLateral(db, ds.id, { minConns: num('min-conns'), limit: num('limit') });
      break;
    case 'scan':
      findings = huntPortScan(db, ds.id, { minPairs: num('min-pairs'), limit: num('limit') });
      break;
    case 'transfer':
      findings = huntTransfer(db, ds.id, { limit: num('limit') });
      break;
    case 'exfil':
      findings = huntExfil(db, ds.id, { limit: num('limit') });
      break;
    case 'web':
      findings = huntWeb(db, ds.id, { min404: num('min-404'), limit: num('limit') });
      break;
    case 'ddns-c2':
      findings = huntDdnsC2(db, ds.id, { limit: num('limit') });
      break;
    case 'resp-outlier':
      findings = huntResponseOutlier(db, ds.id, { limit: num('limit') });
      break;
    case 'pcr':
      findings = huntPcr(db, ds.id, { limit: num('limit') });
      break;
    case 'ingress':
      findings = huntIngress(db, ds.id, { limit: num('limit') });
      break;
    case 'rare-uri':
      findings = huntRareUri(db, ds.id, { limit: num('limit') });
      break;
    case 'dga':
      findings = huntDga(db, ds.id, { limit: num('limit') });
      break;
    case 'auth-brute':
      findings = huntAuthBrute(db, ds.id, { limit: num('limit') });
      break;
    case 'fast-flux':
      findings = huntFastFlux(db, ds.id, { limit: num('limit') });
      break;
    case 'policy':
      findings = huntPolicy(db, tenant, ds.id, { limit: num('limit') });
      break;
    // tenant-scoped coverage hunts: full result spread alongside the dataset meta
    case 'coverage':
      return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, ...tenantRanges(db, tenant) };
    case 'chokepoints':
      return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, ...tenantChokepoints(db, tenant) };
    case 'inventory':
      return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, ...tenantInventory(db, tenant) };
    case 'drift':
      return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, ...tenantDrift(db, tenant) };
    case 'peers':
      return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, ...tenantPeers(db, tenant) };
    case 'epochs':
      return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, ...tenantEpochs(db, tenant) };
    case 'gaps': {
      const g = huntGaps(db, tenant, { fromLabel: q.get('from') ?? undefined, toLabel: q.get('to') ?? undefined, limit: num('limit') });
      const meta = (d: Pick<Dataset, 'label' | 'imported_at' | 'row_count'>) => ({ label: d.label, imported_at: d.imported_at, row_count: d.row_count });
      if (!g) {
        return { dataset: meta(ds), note: `visibility gaps need at least two events datasets - tenant '${tenant}' has fewer`, findings: [] };
      }
      const toDs = getDataset(db, tenant, g.to.label);
      if (!toDs) throw new Error(`no dataset '${g.to.label}' for tenant '${tenant}'`);
      return { dataset: meta(toDs), from: g.from.label, to: g.to.label, findings: g.gaps };
    }
    case 'dnstunnel':
      findings = huntDnsTunnel(db, ds.id, { minConns: num('min-conns'), limit: num('limit') });
      break;
    case 'ml-anomaly':
      findings = await scoreHosts(db, ds.id, resolveDbPath(q.get('db') ?? undefined), tenant, num('limit') ?? 25);
      break;
    case 'iso-forest':
      findings = huntIsoForest(db, ds.id, { limit: num('limit') });
      break;
    default: // 'ensemble' - name was validated above
      findings = await runEnsemble(db, ds.id, resolveDbPath(q.get('db') ?? undefined), tenant, num('limit') ?? 50);
  }
  return { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, findings };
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
  const db = openDb(resolveDbPath(o.db));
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
        return sendJson(res, 403, { error: 'forbidden - the dashboard is local-only' });
      }
      // optional shared-password auth: the app shell loads, then the UI prompts
      const password = o.password ?? process.env.VENATIC_PASSWORD ?? '';
      if (password && url.pathname.startsWith('/api/')) {
        // compare sha256 digests so wrong-length guesses get no timing signal
        const given = createHash('sha256').update(String(req.headers['x-venatic-token'] ?? ''), 'utf8').digest();
        const want = createHash('sha256').update(password, 'utf8').digest();
        if (!timingSafeEqual(given, want)) {
          return sendJson(res, 401, { error: 'unauthorized - set the x-venatic-token header to the dashboard password' });
        }
      }
      switch (true) {
        case req.method === 'POST' && req.headers['sec-fetch-site'] === 'cross-site':
          // a webpage can silently POST here (no preflight); nothing legitimate does it
          return sendJson(res, 403, { error: 'cross-site requests are not accepted' });
        case req.method === 'POST' && url.pathname === '/api/stage':
          return sendJson(res, 200, await handleStage(req, o, url));
        case req.method === 'POST' && url.pathname === '/api/import':
          return sendJson(res, 200, await handleImport(db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as ImportBody));
        case req.method === 'POST' && url.pathname === '/api/ml-train':
          return sendJson(res, 200, await handleMlTrain(db, o.db, (JSON.parse((await readBody(req)) || '{}') ?? {}) as TrainBody));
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
        case url.pathname === '/api/diff': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const fromLabel = url.searchParams.get('from');
          if (!fromLabel) throw new Error('from is required');
          const from = getDataset(db, tenant, fromLabel);
          if (!from) throw new Error(`no dataset '${fromLabel}' for tenant '${tenant}'`);
          const toLabel = url.searchParams.get('to');
          const to = toLabel ? getDataset(db, tenant, toLabel) : latestDataset(db, tenant, from.kind);
          if (!to) throw new Error(toLabel ? `no dataset '${toLabel}' for tenant '${tenant}'` : 'no incoming dataset');
          return sendJson(res, 200, diffPayload(db, from, to));
        }
        case url.pathname === '/api/hunt': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          return sendJson(res, 200, await huntPayload(db, tenant, url.searchParams));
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
          if (!hp) return sendJson(res, 404, { error: `unknown host '${ip}' for tenant '${tenant}'` });
          return sendJson(res, 200, {
            ip: hp.ip,
            peers: hp.peers,
            peerIps: [...hp.peerIps].sort((a, b) => a.localeCompare(b)),
            ports: [...hp.ports].sort((a, b) => a - b),
            extPeerCount: hp.extPeerCount,
            conns: hp.conns,
            bytes: hp.bytes,
            inboundServiceConns: hp.inboundServiceConns,
            inboundServicePeers: hp.inboundServicePeers,
            firstSeenMs: hp.firstSeenMs,
            lastSeenMs: hp.lastSeenMs,
            datasetsSeen: hp.datasetsSeen,
            internal: isInternalIp(ip),
          });
        }
        case url.pathname === '/api/events': {
          const tenant = url.searchParams.get('tenant');
          if (!tenant) throw new Error('tenant is required');
          const ds = resolveEventsDataset(db, tenant, url.searchParams.get('label'));
          const rawLimit = url.searchParams.get('limit');
          let limit = 50;
          if (rawLimit !== null) {
            limit = Number(rawLimit);
            if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('limit must be an integer between 1 and 200');
          }
          const src = url.searchParams.get('src');
          const dst = url.searchParams.get('dst');
          // filters are boolean-selected constant fragments; values bind via ? placeholders
          const sql =
            'SELECT * FROM events WHERE dataset_id = ?' +
            (src === null ? '' : ' AND src_ip = ?') +
            (dst === null ? '' : ' AND dst_ip = ?') +
            ' ORDER BY ts DESC LIMIT ?';
          const params: (string | number)[] = [ds.id];
          if (src !== null) params.push(src);
          if (dst !== null) params.push(dst);
          params.push(limit);
          const events = db.prepare(sql).all(...params);
          return sendJson(res, 200, { dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count }, events });
        }
        default:
          return sendJson(res, 404, { error: 'not found' });
      }
    } catch (err) {
      return sendJson(res, statusOf(err), { error: err instanceof Error ? err.message : String(err) });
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
  const close = (): void => {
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
