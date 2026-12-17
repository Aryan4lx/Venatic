// Analyst dispositions that adjust finding scores instead of hiding findings.
import type { DatabaseSync } from 'node:sqlite';
import { ensembleKeys, findingKeys, globToRegExp, huntMatches } from './suppressions.js';

export const FEEDBACK_VERDICTS = ['confirmed', 'false-positive', 'needs-follow-up'] as const;
export type FeedbackVerdict = (typeof FEEDBACK_VERDICTS)[number];

export interface FindingFeedback {
  id: number;
  tenant: string;
  hunt: string;
  pattern: string;
  verdict: FeedbackVerdict;
  note: string;
  createdAt: string;
  updatedAt: string;
}

export interface FeedbackInput {
  hunt?: string;
  pattern: string;
  verdict: string;
  note?: string;
}

const CONFIRMED_BONUS = 10;

const FEEDBACK_TABLE = `CREATE TABLE IF NOT EXISTS finding_feedback (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant TEXT NOT NULL,
  hunt TEXT NOT NULL DEFAULT '*',
  pattern TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN ('confirmed', 'false-positive', 'needs-follow-up')),
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
)`;

function ensureSchema(db: DatabaseSync): void {
  const existing = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'finding_feedback'").get() as { sql: string } | undefined;
  if (existing && !String(existing.sql).includes('needs-follow-up')) {
    // rebuild legacy two-verdict tables so the CHECK constraint accepts the new disposition
    db.exec(`BEGIN;
      ALTER TABLE finding_feedback RENAME TO finding_feedback_v1;
      CREATE TABLE finding_feedback (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant TEXT NOT NULL,
        hunt TEXT NOT NULL DEFAULT '*',
        pattern TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK (verdict IN ('confirmed', 'false-positive', 'needs-follow-up')),
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      INSERT INTO finding_feedback (id, tenant, hunt, pattern, verdict, note, created_at, updated_at)
        SELECT id, tenant, hunt, pattern, verdict, note, created_at, updated_at FROM finding_feedback_v1;
      DROP TABLE finding_feedback_v1;
    COMMIT;`);
  }
  db.exec(FEEDBACK_TABLE);
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_feedback_rule ON finding_feedback(tenant, hunt, pattern COLLATE NOCASE)');
}

function rowToFeedback(row: Record<string, unknown>): FindingFeedback {
  return {
    id: Number(row.id),
    tenant: String(row.tenant),
    hunt: String(row.hunt),
    pattern: String(row.pattern),
    verdict: String(row.verdict) as FeedbackVerdict,
    note: String(row.note),
    createdAt: String(row.createdAt),
    updatedAt: String(row.updatedAt),
  };
}

function normalizeVerdict(value: string): FeedbackVerdict {
  const verdict = value.trim().toLowerCase();
  if (!(FEEDBACK_VERDICTS as readonly string[]).includes(verdict)) {
    throw new Error(`invalid verdict '${value}' (one of: ${FEEDBACK_VERDICTS.join(', ')})`);
  }
  return verdict as FeedbackVerdict;
}

function normalizeHunt(value: string | undefined): string {
  const hunt = ((value ?? '').trim() || '*').toLowerCase();
  if (hunt !== '*' && !/^[a-z0-9_-]+$/.test(hunt)) throw new Error(`invalid hunt '${hunt}'`);
  return hunt;
}

export function listFeedback(db: DatabaseSync, tenant: string): FindingFeedback[] {
  ensureSchema(db);
  const rows = db
    .prepare('SELECT id, tenant, hunt, pattern, verdict, note, created_at AS createdAt, updated_at AS updatedAt FROM finding_feedback WHERE tenant = ? ORDER BY id DESC')
    .all(tenant) as Record<string, unknown>[];
  return rows.map(rowToFeedback);
}

export function setFeedback(db: DatabaseSync, tenant: string, input: FeedbackInput): FindingFeedback {
  ensureSchema(db);
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');
  const pattern = (input.pattern ?? '').trim();
  if (!pattern) throw new Error('pattern is required');
  if (pattern.length > 512) throw new Error('pattern is too long (max 512 characters)');
  const hunt = normalizeHunt(input.hunt);
  const verdict = normalizeVerdict(input.verdict ?? '');
  const noteInput = input.note === undefined ? undefined : input.note.trim();
  if (noteInput !== undefined && noteInput.length > 512) throw new Error('note is too long (max 512 characters)');
  const existing = db
    .prepare('SELECT id, note FROM finding_feedback WHERE tenant = ? AND hunt = ? AND pattern = ? COLLATE NOCASE')
    .get(t, hunt, pattern) as { id: number; note: string } | undefined;
  if (existing) {
    const note = noteInput === undefined ? existing.note : noteInput;
    db.prepare("UPDATE finding_feedback SET verdict = ?, note = ?, updated_at = datetime('now') WHERE id = ?").run(verdict, note, existing.id);
    const row = db
      .prepare('SELECT id, tenant, hunt, pattern, verdict, note, created_at AS createdAt, updated_at AS updatedAt FROM finding_feedback WHERE id = ?')
      .get(existing.id) as Record<string, unknown>;
    return rowToFeedback(row);
  }
  const res = db
    .prepare('INSERT INTO finding_feedback (tenant, hunt, pattern, verdict, note) VALUES (?, ?, ?, ?, ?)')
    .run(t, hunt, pattern, verdict, noteInput ?? '');
  const row = db
    .prepare('SELECT id, tenant, hunt, pattern, verdict, note, created_at AS createdAt, updated_at AS updatedAt FROM finding_feedback WHERE id = ?')
    .get(Number(res.lastInsertRowid)) as Record<string, unknown>;
  return rowToFeedback(row);
}

export function removeFeedback(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureSchema(db);
  if (!Number.isInteger(id) || id <= 0) throw new Error('id must be a positive integer');
  const res = db.prepare('DELETE FROM finding_feedback WHERE id = ? AND tenant = ?').run(id, tenant);
  return Number(res.changes) > 0;
}

export function adjustFeedbackScore(score: number, verdict: FeedbackVerdict): number {
  if (verdict === 'confirmed') return Math.min(100, Math.round(score + CONFIRMED_BONUS));
  if (verdict === 'needs-follow-up') return Math.max(0, Math.min(100, Math.round(score)));
  return Math.max(0, Math.round(score * 0.5));
}

interface CompiledFeedback {
  rule: FindingFeedback;
  re: RegExp;
}

function compile(rules: readonly FindingFeedback[]): CompiledFeedback[] {
  // specific hunt rules win over wildcard rules; newest wins among equals
  return [...rules]
    .sort((a, b) => Number(a.hunt === '*') - Number(b.hunt === '*') || b.id - a.id)
    .map((rule) => ({ rule, re: globToRegExp(rule.pattern) }));
}

function matchKeys(active: readonly CompiledFeedback[], keys: readonly string[]): FindingFeedback | undefined {
  for (const c of active) {
    if (keys.some((k) => c.re.test(k))) return c.rule;
  }
  return undefined;
}

function annotate<T>(row: T, rule: FindingFeedback): T {
  const r = row as Record<string, unknown>;
  const out: Record<string, unknown> = { ...r, feedback: rule.verdict, feedbackPattern: rule.pattern };
  if (typeof r.score === 'number') {
    out.baseScore = r.score;
    out.score = adjustFeedbackScore(r.score, rule.verdict);
  }
  return out as T;
}

/** Per-rule counts of rows whose disposition came from that rule (same precedence as applyFeedback*). */
export function feedbackImpacts(rules: readonly FindingFeedback[], hunt: string, rows: readonly unknown[], ensemble = false): Record<number, number> {
  const active = compile(ensemble ? rules : rules.filter((r) => huntMatches(r.hunt, hunt)));
  if (!active.length || !rows.length) return {};
  const counts: Record<number, number> = {};
  for (const row of rows) {
    if (row === null || typeof row !== 'object') continue;
    const keys = ensemble ? ensembleKeys(row as { subject: string; detail: string }) : findingKeys(row);
    const rule = ensemble
      ? active.find((c) => huntMatches(c.rule.hunt, String((row as { hunt?: unknown }).hunt ?? ''), true) && keys.some((k) => c.re.test(k)))?.rule
      : matchKeys(active, keys);
    if (rule) counts[rule.id] = (counts[rule.id] ?? 0) + 1;
  }
  return counts;
}

export function applyFeedbackRows<T>(rules: readonly FindingFeedback[], hunt: string, rows: readonly T[]): T[] {
  const active = compile(rules.filter((r) => huntMatches(r.hunt, hunt)));
  if (!active.length || !rows.length) return [...rows];
  return rows.map((row) => {
    if (row === null || typeof row !== 'object') return row;
    const rule = matchKeys(active, findingKeys(row));
    return rule ? annotate(row, rule) : row;
  });
}

export function applyFeedbackEnsembleRows<T extends { hunt: string; subject: string; detail: string; score: number }>(
  rules: readonly FindingFeedback[],
  rows: readonly T[],
): T[] {
  const active = compile(rules);
  if (!active.length || !rows.length) return [...rows];
  return rows.map((row) => {
    const keys = ensembleKeys(row);
    const rule = active.find((c) => huntMatches(c.rule.hunt, row.hunt, true) && keys.some((k) => c.re.test(k)))?.rule;
    return rule ? annotate(row, rule) : row;
  });
}

export function applyFeedbackDnsClusterResult<C, O, T extends { clusters: C[]; outliers: O[] }>(
  rules: readonly FindingFeedback[],
  result: T,
): T {
  const clusters = applyFeedbackRows(rules, 'dns-clusters', result.clusters);
  const outliers = applyFeedbackRows(rules, 'dns-clusters', result.outliers);
  return { ...result, clusters, outliers };
}
