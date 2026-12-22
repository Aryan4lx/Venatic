// Tenant known-bad intel indicators (domains, IPs, CIDRs, SHA-256 hashes) and cross-check scanning.
import type { DatabaseSync } from 'node:sqlite';
import { isIP } from 'node:net';
import { c } from './hunts.js';

export type IntelKind = 'domain' | 'ip' | 'cidr' | 'sha256';
export type IntelVia = 'hostname' | 'dns-answer' | 'dst_ip' | 'src_ip' | 'file-hash';

export interface IntelIndicator {
  id: number;
  tenant: string;
  kind: IntelKind;
  value: string;
  note: string;
  createdAt: string;
}

export interface IntelInput {
  value: string;
  kind?: string;
  note?: string;
}

export interface IntelHit {
  indicator: string;
  kind: IntelKind;
  note: string;
  matched: string;
  via: IntelVia;
  count: number;
  firstTs: number | null;
  lastTs: number | null;
  clients: string[];
}

export interface IntelScanResult {
  dataset: { label: string; kind: string };
  indicatorCount: number;
  hits: IntelHit[];
}

export interface IntelScanOptions {
  indicators?: IntelIndicator[];
  limit?: number;
}

function ensureSchema(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS intel_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_intel_indicator ON intel_indicators(tenant, kind, value COLLATE NOCASE)');
}

function rowToIndicator(row: Record<string, unknown>): IntelIndicator {
  return {
    id: Number(row.id),
    tenant: String(row.tenant),
    kind: String(row.kind) as IntelKind,
    value: String(row.value),
    note: String(row.note),
    createdAt: String(row.createdAt),
  };
}

function normalizeDomain(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (s.startsWith('*.')) s = s.slice(2);
  s = s.replace(/\.$/, '');
  if (!s || s.length > 253 || s.includes('://') || /[\/\s@]/.test(s)) return null;
  const labels = s.split('.');
  if (labels.length < 2 || /^[0-9]+$/.test(labels[labels.length - 1])) return null;
  for (const label of labels) {
    if (!label || label.length > 63 || !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label)) return null;
  }
  return s;
}

interface ParsedIp {
  version: 4 | 6;
  value: bigint;
}

function parseIpv4Parts(raw: string): bigint | null {
  if (isIP(raw) !== 4) return null;
  const parts = raw.split('.').map(Number);
  return (BigInt(parts[0]) << 24n) | (BigInt(parts[1]) << 16n) | (BigInt(parts[2]) << 8n) | BigInt(parts[3]);
}

function parseIp(raw: string): ParsedIp | null {
  const s = raw.trim().toLowerCase();
  const family = isIP(s);
  if (family === 4) {
    const value = parseIpv4Parts(s);
    return value === null ? null : { version: 4, value };
  }
  if (family !== 6) return null;
  let work = s;
  const v4tail = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(work);
  if (v4tail) {
    const v4 = parseIpv4Parts(v4tail[1]);
    if (v4 === null) return null;
    work = work.slice(0, v4tail.index) + ((v4 >> 16n) & 0xffffn).toString(16) + ':' + (v4 & 0xffffn).toString(16);
  }
  const dbl = work.indexOf('::');
  let groups: string[];
  if (dbl !== -1) {
    const left = work.slice(0, dbl) ? work.slice(0, dbl).split(':') : [];
    const right = work.slice(dbl + 2) ? work.slice(dbl + 2).split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    groups = work.split(':');
    if (groups.length !== 8) return null;
  }
  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return { version: 6, value };
}

function formatIp(version: 4 | 6, value: bigint): string {
  if (version === 4) {
    return [24, 16, 8, 0].map((shift) => Number((value >> BigInt(shift)) & 0xffn)).join('.');
  }
  const parts: number[] = [];
  for (let i = 7; i >= 0; i--) parts.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (parts[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && parts[j] === 0) j++;
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = (n: number) => n.toString(16);
  if (bestLen < 2) return parts.map(hex).join(':');
  const left = parts.slice(0, bestStart).map(hex).join(':');
  const right = parts.slice(bestStart + bestLen).map(hex).join(':');
  return `${left}::${right}`;
}

interface ParsedCidr {
  version: 4 | 6;
  base: bigint;
  prefix: number;
}

function parseCidr(raw: string): ParsedCidr | null {
  const slash = raw.indexOf('/');
  if (slash <= 0 || slash !== raw.lastIndexOf('/')) return null;
  const ip = parseIp(raw.slice(0, slash));
  if (!ip) return null;
  const p = raw.slice(slash + 1).trim();
  if (!/^\d{1,3}$/.test(p)) return null;
  const prefix = Number(p);
  const bits = ip.version === 4 ? 32 : 128;
  if (prefix < 1 || prefix > bits) return null;
  const mask = prefix === bits ? (1n << BigInt(bits)) - 1n : (((1n << BigInt(prefix)) - 1n) << BigInt(bits - prefix));
  return { version: ip.version, base: ip.value & mask, prefix };
}

export function normalizeHash(raw: string): string | null {
  const s = (raw ?? '').trim();
  return /^[0-9a-f]{64}$/i.test(s) ? s.toLowerCase() : null;
}

export function normalizeIntelValue(value: string, kind?: string): { kind: IntelKind; value: string } {
  const raw = (value ?? '').trim();
  if (!raw) throw new Error('indicator value is required');
  if (raw.length > 512) throw new Error('indicator value is too long (max 512 characters)');
  const explicit = (kind ?? '').trim().toLowerCase();
  if (explicit && explicit !== 'domain' && explicit !== 'ip' && explicit !== 'cidr' && explicit !== 'sha256') {
    throw new Error(`invalid kind '${kind}' - expected domain, ip, cidr or sha256`);
  }
  let detected: IntelKind;
  let normalized: string;
  if (explicit === 'sha256') {
    const hash = normalizeHash(raw);
    if (!hash) throw new Error(`invalid SHA-256 hash '${raw}'`);
    detected = 'sha256';
    normalized = hash;
  } else if (raw.includes('://')) throw new Error(`invalid indicator '${raw}' - expected a domain, IP, CIDR or SHA-256 hash`);
  else if (raw.includes('/')) {
    const cidr = parseCidr(raw);
    if (!cidr) throw new Error(`invalid CIDR '${raw}'`);
    detected = 'cidr';
    normalized = `${formatIp(cidr.version, cidr.base)}/${cidr.prefix}`;
  } else if (isIP(raw)) {
    const ip = parseIp(raw);
    if (!ip) throw new Error(`invalid IP address '${raw}'`);
    detected = 'ip';
    normalized = formatIp(ip.version, ip.value);
  } else {
    const hash = normalizeHash(raw);
    if (hash) {
      detected = 'sha256';
      normalized = hash;
    } else {
      const domain = normalizeDomain(raw);
      if (!domain) throw new Error(`invalid indicator '${raw}' - expected a domain, IP, CIDR or SHA-256 hash`);
      detected = 'domain';
      normalized = domain;
    }
  }
  if (explicit && explicit !== detected) throw new Error(`kind '${explicit}' does not match '${raw}' (detected ${detected})`);
  return { kind: detected, value: normalized };
}

export function listIntel(db: DatabaseSync, tenant: string): IntelIndicator[] {
  ensureSchema(db);
  const rows = db
    .prepare('SELECT id, tenant, kind, value, note, created_at AS createdAt FROM intel_indicators WHERE tenant = ? ORDER BY id DESC')
    .all(tenant) as Record<string, unknown>[];
  return rows.map(rowToIndicator);
}

export function addIntel(db: DatabaseSync, tenant: string, input: IntelInput): IntelIndicator {
  ensureSchema(db);
  const t = (tenant ?? '').trim();
  if (!t) throw new Error('tenant is required');
  const { kind, value } = normalizeIntelValue(input.value, input.kind);
  const note = (input.note ?? '').trim();
  if (note.length > 512) throw new Error('note is too long (max 512 characters)');
  const existing = db
    .prepare('SELECT id FROM intel_indicators WHERE tenant = ? AND kind = ? AND value = ? COLLATE NOCASE')
    .get(t, kind, value) as { id: number } | undefined;
  if (existing) throw new Error(`intel indicator #${existing.id} already exists for '${value}'`);
  const res = db.prepare('INSERT INTO intel_indicators (tenant, kind, value, note) VALUES (?, ?, ?, ?)').run(t, kind, value, note);
  const row = db
    .prepare('SELECT id, tenant, kind, value, note, created_at AS createdAt FROM intel_indicators WHERE id = ?')
    .get(Number(res.lastInsertRowid)) as Record<string, unknown>;
  return rowToIndicator(row);
}

export function removeIntel(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureSchema(db);
  if (!Number.isInteger(id) || id <= 0) throw new Error('id must be a positive integer');
  const res = db.prepare('DELETE FROM intel_indicators WHERE id = ? AND tenant = ?').run(id, tenant);
  return Number(res.changes) > 0;
}

export function importIntel(db: DatabaseSync, tenant: string, values: readonly string[], note?: string): { added: number; skipped: number; invalid: string[] } {
  let added = 0;
  let skipped = 0;
  const invalid: string[] = [];
  for (const raw of values) {
    const value = raw.trim();
    if (!value || value.startsWith('#')) continue;
    try {
      addIntel(db, tenant, { value, note });
      added++;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('already exists')) skipped++;
      else invalid.push(`${value}: ${msg}`);
    }
  }
  return { added, skipped, invalid };
}

interface CompiledIntel {
  domains: Map<string, IntelIndicator>;
  exactIps: Map<string, IntelIndicator>;
  cidrs: { ind: IntelIndicator; version: 4 | 6; base: bigint; prefix: number }[];
  hashes: Map<string, IntelIndicator>;
}

function ipKey(version: 4 | 6, value: bigint): string {
  return `${version}:${value.toString(16)}`;
}

function compileIntel(indicators: readonly IntelIndicator[]): CompiledIntel {
  const compiled: CompiledIntel = { domains: new Map(), exactIps: new Map(), cidrs: [], hashes: new Map() };
  for (const ind of indicators) {
    if (ind.kind === 'domain') {
      compiled.domains.set(ind.value, ind);
    } else if (ind.kind === 'ip') {
      const ip = parseIp(ind.value);
      if (ip) compiled.exactIps.set(ipKey(ip.version, ip.value), ind);
    } else if (ind.kind === 'sha256') {
      const hash = normalizeHash(ind.value);
      if (hash) compiled.hashes.set(hash, ind);
    } else {
      const cidr = parseCidr(ind.value);
      if (cidr) compiled.cidrs.push({ ind, ...cidr });
    }
  }
  return compiled;
}

function normalizeHost(raw: string): string {
  let s = raw.trim().toLowerCase().replace(/\.$/, '');
  const hostPort = /^([^:]+):\d+$/.exec(s);
  if (hostPort) s = hostPort[1];
  return s;
}

function matchHost(compiled: CompiledIntel, host: string): IntelIndicator[] {
  const labels = host.split('.');
  const out: IntelIndicator[] = [];
  for (let i = 0; i <= labels.length - 2; i++) {
    const cand = labels.slice(i).join('.');
    const hit = compiled.domains.get(cand);
    if (hit) out.push(hit);
  }
  return out;
}

function matchIp(compiled: CompiledIntel, ip: ParsedIp): IntelIndicator[] {
  const out: IntelIndicator[] = [];
  const exact = compiled.exactIps.get(ipKey(ip.version, ip.value));
  if (exact) out.push(exact);
  for (const cidr of compiled.cidrs) {
    if (cidr.version !== ip.version) continue;
    const bits = ip.version === 4 ? 32 : 128;
    const shift = BigInt(bits - cidr.prefix);
    if ((ip.value >> shift) === (cidr.base >> shift)) out.push(cidr.ind);
  }
  return out;
}

interface Row {
  [key: string]: unknown;
}

interface Agg {
  count: number;
  firstTs: number | null;
  lastTs: number | null;
  raws: Set<string>;
  parsed?: ParsedIp;
}

function numOrNull(v: unknown): number | null {
  return v === null || v === undefined ? null : Number(v);
}

function mergeAgg(map: Map<string, Agg>, key: string, raw: string, n: unknown, first: unknown, last: unknown, parsed?: ParsedIp): void {
  const count = Number(n);
  const firstTs = numOrNull(first);
  const lastTs = numOrNull(last);
  const cur = map.get(key);
  if (!cur) {
    map.set(key, { count, firstTs, lastTs, raws: new Set([raw]), parsed });
    return;
  }
  cur.count += count;
  cur.raws.add(raw);
  if (firstTs !== null) cur.firstTs = cur.firstTs === null ? firstTs : Math.min(cur.firstTs, firstTs);
  if (lastTs !== null) cur.lastTs = cur.lastTs === null ? lastTs : Math.max(cur.lastTs, lastTs);
}

function topClients(db: DatabaseSync, datasetId: number, column: 'dst_host' | 'dst_ip', rawValues: Iterable<string>): string[] {
  const vals = [...rawValues].slice(0, 200);
  if (!vals.length) return [];
  const stmt = column === 'dst_host'
    ? db.prepare("SELECT src_ip, COUNT(*) AS n FROM events WHERE dataset_id = ? AND dst_host = ? AND src_ip IS NOT NULL AND TRIM(src_ip) <> '' GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT 5")
    : db.prepare("SELECT src_ip, COUNT(*) AS n FROM events WHERE dataset_id = ? AND dst_ip = ? AND src_ip IS NOT NULL AND TRIM(src_ip) <> '' GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT 5");
  const totals = new Map<string, number>();
  for (const val of vals) {
    const rows = stmt.all(datasetId, val) as Row[];
    for (const row of rows) {
      const src = String(row.src_ip);
      totals.set(src, (totals.get(src) ?? 0) + Number(row.n));
    }
  }
  return [...totals.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 5).map(([src]) => src);
}

export function scanIntel(db: DatabaseSync, tenant: string, datasetId: number, opts: IntelScanOptions = {}): IntelScanResult {
  const ds = db.prepare('SELECT label, kind FROM datasets WHERE id = ?').get(datasetId) as Row | undefined;
  if (!ds) throw new Error(`no dataset #${datasetId}`);
  const dataset = { label: String(ds.label), kind: String(ds.kind) };
  const indicators = opts.indicators ?? listIntel(db, tenant);
  const result = (hits: IntelHit[]): IntelScanResult => {
    hits.sort((a, b) => b.count - a.count || a.indicator.localeCompare(b.indicator) || a.matched.localeCompare(b.matched) || a.via.localeCompare(b.via));
    return { dataset, indicatorCount: indicators.length, hits: opts.limit === undefined ? hits : hits.slice(0, Math.max(0, opts.limit)) };
  };
  if (dataset.kind !== 'dns' && dataset.kind !== 'events') {
    throw new Error(`dataset '${dataset.label}' is kind=${dataset.kind} - intel cross-check supports dns and events datasets`);
  }
  if (!indicators.length) return result([]);
  const compiled = compileIntel(indicators);
  const hits: IntelHit[] = [];
  const pushHit = (ind: IntelIndicator, matched: string, via: IntelVia, agg: Agg, clients: string[]): void => {
    hits.push({ indicator: ind.value, kind: ind.kind, note: ind.note, matched, via, count: agg.count, firstTs: agg.firstTs, lastTs: agg.lastTs, clients });
  };
  if (dataset.kind === 'dns') {
    const hostRows = db.prepare('SELECT hostname AS hostname, COALESCE(count, 0) AS n FROM hosts WHERE dataset_id = ?').all(datasetId) as Row[];
    const hostAgg = new Map<string, Agg>();
    for (const row of hostRows) {
      const raw = String(row.hostname ?? '');
      const host = normalizeHost(raw);
      if (!host) continue;
      const count = Number(row.n) > 0 ? Number(row.n) : 1;
      mergeAgg(hostAgg, host, raw, count, null, null);
    }
    for (const [host, agg] of hostAgg) {
      for (const ind of matchHost(compiled, host)) pushHit(ind, host, 'hostname', agg, []);
    }
    return result(hits);
  }
  const hostRows = db
    .prepare("SELECT dst_host AS value, COUNT(*) AS n, MIN(ts) AS firstTs, MAX(ts) AS lastTs FROM events WHERE dataset_id = ? AND dst_host IS NOT NULL AND TRIM(dst_host) <> '' GROUP BY dst_host")
    .all(datasetId) as Row[];
  const hostAgg = new Map<string, Agg>();
  for (const row of hostRows) {
    const raw = String(row.value ?? '');
    const host = normalizeHost(raw);
    if (!host) continue;
    mergeAgg(hostAgg, host, raw, row.n, row.firstTs, row.lastTs);
  }
  for (const [host, agg] of hostAgg) {
    for (const ind of matchHost(compiled, host)) {
      pushHit(ind, host, 'hostname', agg, topClients(db, datasetId, 'dst_host', agg.raws));
    }
  }
  const collectIps = (column: 'dst_ip' | 'src_ip'): Map<string, Agg> => {
    const rows = (column === 'dst_ip'
      ? db.prepare("SELECT dst_ip AS value, COUNT(*) AS n, MIN(ts) AS firstTs, MAX(ts) AS lastTs FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL AND TRIM(dst_ip) <> '' GROUP BY dst_ip").all(datasetId)
      : db.prepare("SELECT src_ip AS value, COUNT(*) AS n, MIN(ts) AS firstTs, MAX(ts) AS lastTs FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL AND TRIM(src_ip) <> '' GROUP BY src_ip").all(datasetId)) as Row[];
    const agg = new Map<string, Agg>();
    for (const row of rows) {
      const raw = String(row.value ?? '').trim();
      const ip = parseIp(raw);
      if (!ip) continue;
      mergeAgg(agg, ipKey(ip.version, ip.value), raw, row.n, row.firstTs, row.lastTs, ip);
    }
    return agg;
  };
  for (const via of ['dst_ip', 'src_ip'] as const) {
    const ips = collectIps(via);
    for (const agg of ips.values()) {
      if (!agg.parsed) continue;
      const matched = formatIp(agg.parsed.version, agg.parsed.value);
      const clients = via === 'src_ip' ? [matched] : topClients(db, datasetId, 'dst_ip', agg.raws);
      for (const ind of matchIp(compiled, agg.parsed)) pushHit(ind, matched, via, agg, clients);
    }
  }
  const answerRows = db
    .prepare("SELECT dns_answers AS answers, COUNT(*) AS n, MIN(ts) AS firstTs, MAX(ts) AS lastTs FROM events WHERE dataset_id = ? AND dns_answers IS NOT NULL AND dns_answers <> '' GROUP BY dns_answers")
    .all(datasetId) as Row[];
  const answerAgg = new Map<string, Agg>();
  for (const row of answerRows) {
    let answers: unknown;
    try { answers = JSON.parse(String(row.answers ?? '[]')); } catch { continue; }
    if (!Array.isArray(answers)) continue;
    const seen = new Set<string>();
    for (const item of answers) {
      if (typeof item !== 'string') continue;
      const ip = parseIp(item);
      if (!ip) continue;
      const key = ipKey(ip.version, ip.value);
      if (seen.has(key)) continue;
      seen.add(key);
      mergeAgg(answerAgg, key, item, row.n, row.firstTs, row.lastTs, ip);
    }
  }
  for (const agg of answerAgg.values()) {
    if (!agg.parsed) continue;
    const matched = formatIp(agg.parsed.version, agg.parsed.value);
    for (const ind of matchIp(compiled, agg.parsed)) pushHit(ind, matched, 'dns-answer', agg, []);
  }
  if (compiled.hashes.size) {
    const hashRows = db
      .prepare("SELECT LOWER(file_hash) AS hash, COUNT(*) AS n, MIN(ts) AS firstTs, MAX(ts) AS lastTs FROM events WHERE dataset_id = ? AND file_hash IS NOT NULL AND TRIM(file_hash) <> '' GROUP BY LOWER(file_hash)")
      .all(datasetId) as Row[];
    const clientStmt = db.prepare("SELECT src_ip, COUNT(*) AS n FROM events WHERE dataset_id = ? AND LOWER(file_hash) = ? AND src_ip IS NOT NULL AND TRIM(src_ip) <> '' GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT 5");
    for (const row of hashRows) {
      const hash = String(row.hash ?? '').trim().toLowerCase();
      const ind = compiled.hashes.get(hash);
      if (!ind) continue;
      const agg: Agg = { count: Number(row.n), firstTs: numOrNull(row.firstTs), lastTs: numOrNull(row.lastTs), raws: new Set([hash]) };
      const clients = (clientStmt.all(datasetId, hash) as Row[]).map((r) => String(r.src_ip));
      pushHit(ind, hash, 'file-hash', agg, clients);
    }
  }
  return result(hits);
}

function fmtTs(ms: number): string {
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 16);
}

export function renderIntel(scan: IntelScanResult, o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(scan.hits, null, 2));
  console.log(`intel cross-check: ${scan.indicatorCount} indicator(s), ${scan.hits.length} hit(s)\n`);
  if (!scan.indicatorCount) {
    console.log('no intel indicators configured for this tenant - add one with: th intel-add -t <tenant> <domain|ip|cidr|sha256>');
    return;
  }
  if (!scan.hits.length) {
    console.log('no known-bad indicators matched this dataset');
    return;
  }
  for (const h of scan.hits) {
    const seen = h.firstTs === null ? '' : `  first ${fmtTs(h.firstTs)}${h.lastTs !== null && h.lastTs !== h.firstTs ? ` last ${fmtTs(h.lastTs)}` : ''}`;
    console.log(`${c('red', h.kind.padEnd(6))} ${h.via.padEnd(10)} ${h.matched}  <- ${h.indicator}  (${h.count} row${h.count === 1 ? '' : 's'}${seen})`);
    const extra = [h.note, h.clients.length ? `clients ${h.clients.join(', ')}` : ''].filter(Boolean).join(' - ');
    if (extra) console.log(`       ${c('gray', extra)}`);
  }
}
