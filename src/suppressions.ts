// Tenant suppression rules that hide known-good findings from hunts and the ensemble queue.
import type { DatabaseSync } from 'node:sqlite';

export interface SuppressionRule {
  id: number;
  tenant: string;
  hunt: string;
  pattern: string;
  note: string;
  createdAt: string;
}

export interface SuppressionInput {
  hunt?: string;
  pattern: string;
  note?: string;
}

export interface FilterResult<T> {
  kept: T[];
  suppressed: number;
  byRule?: Record<number, number>;
}

const HUNT_ALIASES: Record<string, string> = { 'dns-cluster': 'dns-clusters' };
const REGEX_SPECIAL = new Set(['.', '+', '^', '$', '{', '}', '(', ')', '|', '[', ']', '\\']);

function normHunt(h: string): string {
  const s = h.trim().toLowerCase();
  return HUNT_ALIASES[s] ?? s;
}

function ensureSchema(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS suppressions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    hunt TEXT NOT NULL DEFAULT '*',
    pattern TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_suppressions_rule ON suppressions(tenant, hunt, pattern COLLATE NOCASE)');
}

function rowToRule(row: Record<string, unknown>): SuppressionRule {
  return {
    id: Number(row.id),
    tenant: String(row.tenant),
    hunt: String(row.hunt),
    pattern: String(row.pattern),
    note: String(row.note),
    createdAt: String(row.createdAt),
  };
}

export function listSuppressions(db: DatabaseSync, tenant: string): SuppressionRule[] {
  ensureSchema(db);
  const rows = db
    .prepare('SELECT id, tenant, hunt, pattern, note, created_at AS createdAt FROM suppressions WHERE tenant = ? ORDER BY id DESC')
    .all(tenant) as Record<string, unknown>[];
  return rows.map(rowToRule);
}

export function addSuppression(db: DatabaseSync, tenant: string, input: SuppressionInput): SuppressionRule {
  ensureSchema(db);
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');
  const pattern = (input.pattern ?? '').trim();
  if (!pattern) throw new Error('pattern is required');
  if (pattern.length > 512) throw new Error('pattern is too long (max 512 characters)');
  const hunt = ((input.hunt ?? '').trim() || '*').toLowerCase();
  if (hunt !== '*' && !/^[a-z0-9_-]+$/.test(hunt)) throw new Error(`invalid hunt '${hunt}'`);
  const note = (input.note ?? '').trim();
  if (note.length > 512) throw new Error('note is too long (max 512 characters)');
  const existing = db
    .prepare("SELECT id FROM suppressions WHERE tenant = ? AND hunt = ? AND pattern = ? COLLATE NOCASE")
    .get(t, hunt, pattern) as { id: number } | undefined;
  if (existing) throw new Error(`suppression #${existing.id} already covers '${pattern}' for '${hunt}'`);
  const res = db.prepare('INSERT INTO suppressions (tenant, hunt, pattern, note) VALUES (?, ?, ?, ?)').run(t, hunt, pattern, note);
  const row = db
    .prepare('SELECT id, tenant, hunt, pattern, note, created_at AS createdAt FROM suppressions WHERE id = ?')
    .get(Number(res.lastInsertRowid)) as Record<string, unknown>;
  return rowToRule(row);
}

export function removeSuppression(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureSchema(db);
  if (!Number.isInteger(id) || id <= 0) throw new Error('id must be a positive integer');
  const res = db.prepare('DELETE FROM suppressions WHERE id = ? AND tenant = ?').run(id, tenant);
  return Number(res.changes) > 0;
}

export function globToRegExp(pattern: string): RegExp {
  let out = '';
  for (const ch of pattern) {
    if (ch === '*') out += '.*';
    else if (ch === '?') out += '.';
    else if (REGEX_SPECIAL.has(ch)) out += '\\' + ch;
    else out += ch;
  }
  return new RegExp('^' + out + '$', 'i');
}

const MAX_DEPTH = 3;

function collectStrings(v: unknown, out: string[], depth: number): void {
  if (v === null || v === undefined || depth > MAX_DEPTH) return;
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
    const s = String(v);
    if (s) out.push(s);
    return;
  }
  if (Array.isArray(v)) {
    for (const item of v) collectStrings(item, out, depth + 1);
    return;
  }
  if (typeof v === 'object') {
    for (const item of Object.values(v as Record<string, unknown>)) collectStrings(item, out, depth + 1);
  }
}

export function findingKeys(row: unknown): string[] {
  const out: string[] = [];
  collectStrings(row, out, 0);
  const r = row as Record<string, unknown>;
  const src = r.src_ip ?? r.src;
  const dst = r.dst_ip ?? r.dst ?? r.host;
  const port = r.dst_port ?? r.port;
  if (typeof src === 'string' && typeof dst === 'string') {
    out.push(`${src} -> ${dst}`);
    if (typeof port === 'number' || typeof port === 'string') {
      out.push(`${src} -> ${dst}:${port}`);
      out.push(`${dst}:${port}`);
    }
  }
  if (typeof r.ip === 'string' && (typeof r.port === 'number' || typeof r.port === 'string')) out.push(`${r.ip}:${r.port}`);
  return out;
}

export function huntMatches(ruleHunt: string, hunt: string, ensemble = false): boolean {
  const r = ruleHunt.trim().toLowerCase();
  if (r === '*') return true;
  if (ensemble && r === 'ensemble') return true;
  return normHunt(r) === normHunt(hunt);
}

interface CompiledRule {
  rule: SuppressionRule;
  re: RegExp;
}

function compile(rules: SuppressionRule[]): CompiledRule[] {
  return rules.map((rule) => ({ rule, re: globToRegExp(rule.pattern) }));
}

export function filterSuppressed<T>(rules: SuppressionRule[], hunt: string, rows: readonly T[]): FilterResult<T> {
  const active = compile(rules.filter((r) => huntMatches(r.hunt, hunt)));
  if (!active.length || !rows.length) return { kept: [...rows], suppressed: 0 };
  const kept: T[] = [];
  const byRule: Record<number, number> = {};
  let suppressed = 0;
  for (const row of rows) {
    const keys = findingKeys(row);
    const hits = active.filter((c) => keys.some((k) => c.re.test(k)));
    if (hits.length) {
      suppressed++;
      for (const c of hits) byRule[c.rule.id] = (byRule[c.rule.id] ?? 0) + 1;
    } else kept.push(row);
  }
  return { kept, suppressed, ...(suppressed ? { byRule } : {}) };
}

export function ensembleKeys(row: { subject: string; detail: string }): string[] {
  const out = [row.subject, row.detail];
  for (const raw of `${row.subject} ${row.detail}`.split(/[\s,;()]+/)) {
    const token = raw.replace(/^[\[\]{}"'`]+|[\[\]{}"'`:.,]+$/g, '');
    if (!token) continue;
    out.push(token);
    const hostPort = /^(.+):(\d+)$/.exec(token);
    if (hostPort) out.push(hostPort[1], hostPort[2]);
  }
  return out;
}

export function filterEnsembleRows<T extends { hunt: string; subject: string; detail: string }>(rules: SuppressionRule[], rows: readonly T[]): FilterResult<T> {
  const active = compile(rules);
  if (!active.length || !rows.length) return { kept: [...rows], suppressed: 0 };
  const kept: T[] = [];
  const byRule: Record<number, number> = {};
  let suppressed = 0;
  for (const row of rows) {
    const keys = ensembleKeys(row);
    const hits = active.filter((c) => huntMatches(c.rule.hunt, row.hunt, true) && keys.some((k) => c.re.test(k)));
    if (hits.length) {
      suppressed++;
      for (const c of hits) byRule[c.rule.id] = (byRule[c.rule.id] ?? 0) + 1;
    } else kept.push(row);
  }
  return { kept, suppressed, ...(suppressed ? { byRule } : {}) };
}

export function filterDnsClusterResult<C, O, T extends { clusters: C[]; outliers: O[] }>(
  rules: SuppressionRule[],
  result: T,
): { result: T; suppressed: number; byRule?: Record<number, number> } {
  const clusters = filterSuppressed(rules, 'dns-clusters', result.clusters);
  const outliers = filterSuppressed(rules, 'dns-clusters', result.outliers);
  const suppressed = clusters.suppressed + outliers.suppressed;
  if (!suppressed) return { result, suppressed: 0 };
  const byRule: Record<number, number> = {};
  for (const counts of [clusters.byRule, outliers.byRule]) {
    for (const [id, n] of Object.entries(counts ?? {})) byRule[Number(id)] = (byRule[Number(id)] ?? 0) + n;
  }
  return { result: { ...result, clusters: clusters.kept as C[], outliers: outliers.kept as O[] }, suppressed, byRule };
}

export function filterReportFindings<F, T extends { findings: F[] }>(
  rules: SuppressionRule[],
  hunt: string,
  report: T,
): { report: T; suppressed: number; byRule?: Record<number, number> } {
  const f = filterSuppressed(rules, hunt, report.findings);
  if (!f.suppressed) return { report, suppressed: 0 };
  return { report: { ...report, findings: f.kept }, suppressed: f.suppressed, ...(f.byRule ? { byRule: f.byRule } : {}) };
}
