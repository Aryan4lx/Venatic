// Tenant per-hunt minimum score thresholds that hide low-severity findings at output time.
import type { DatabaseSync } from 'node:sqlite';

export const SCORED_HUNTS = [
  'beaconing', 'fft-beacons', 'dnstunnel', 'lateral', 'scan', 'transfer', 'exfil', 'policy', 'web',
  'ddns-c2', 'resp-outlier', 'pcr', 'ingress', 'rare-uri', 'dga', 'auth-brute', 'fast-flux', 'misconfig',
  'intel', 'coverage', 'chokepoints', 'inventory', 'drift', 'peers', 'epochs', 'ml-anomaly', 'ml-lines', 'iso-forest',
  'ensemble',
] as const;

export interface HuntThreshold {
  tenant: string;
  hunt: string;
  minScore: number;
  updatedAt: string;
}

export interface ThresholdFilterResult<T> {
  kept: T[];
  belowThreshold: number;
  minScore?: number;
}

function ensureSchema(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS hunt_thresholds (
    tenant TEXT NOT NULL,
    hunt TEXT NOT NULL,
    min_score INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (tenant, hunt)
  )`);
}

function normalizeHunt(hunt: string): string {
  const h = hunt.trim().toLowerCase();
  if (!/^[a-z0-9_-]+$/.test(h)) throw new Error(`invalid hunt '${hunt.trim()}'`);
  if (!(SCORED_HUNTS as readonly string[]).includes(h)) {
    throw new Error(`hunt '${h}' has no numeric score (thresholds apply to scored hunts: ${SCORED_HUNTS.join(', ')})`);
  }
  return h;
}

function rowToThreshold(row: Record<string, unknown>): HuntThreshold {
  return {
    tenant: String(row.tenant),
    hunt: String(row.hunt),
    minScore: Number(row.min_score),
    updatedAt: String(row.updatedAt),
  };
}

export function listThresholds(db: DatabaseSync, tenant: string): HuntThreshold[] {
  ensureSchema(db);
  const rows = db
    .prepare('SELECT tenant, hunt, min_score, updated_at AS updatedAt FROM hunt_thresholds WHERE tenant = ? ORDER BY hunt')
    .all(tenant) as Record<string, unknown>[];
  return rows.map(rowToThreshold);
}

export function setThreshold(db: DatabaseSync, tenant: string, hunt: string, minScore: number): HuntThreshold {
  ensureSchema(db);
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');
  const h = normalizeHunt(hunt);
  if (!Number.isInteger(minScore) || minScore < 0 || minScore > 100) throw new Error('minScore must be an integer between 0 and 100');
  db.prepare(`INSERT INTO hunt_thresholds (tenant, hunt, min_score) VALUES (?, ?, ?)
    ON CONFLICT(tenant, hunt) DO UPDATE SET min_score = excluded.min_score, updated_at = datetime('now')`).run(t, h, minScore);
  const row = db
    .prepare('SELECT tenant, hunt, min_score, updated_at AS updatedAt FROM hunt_thresholds WHERE tenant = ? AND hunt = ?')
    .get(t, h) as Record<string, unknown>;
  return rowToThreshold(row);
}

export function removeThreshold(db: DatabaseSync, tenant: string, hunt: string): boolean {
  ensureSchema(db);
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');
  const h = hunt.trim().toLowerCase();
  if (!/^[a-z0-9_-]+$/.test(h)) throw new Error(`invalid hunt '${hunt.trim()}'`);
  const res = db.prepare('DELETE FROM hunt_thresholds WHERE tenant = ? AND hunt = ?').run(t, h);
  return Number(res.changes) > 0;
}

export function filterByThreshold<T>(
  thresholds: readonly HuntThreshold[],
  hunt: string,
  rows: readonly T[],
): ThresholdFilterResult<T> {
  const h = hunt.trim().toLowerCase();
  const minScore = thresholds.find((x) => x.hunt === h)?.minScore;
  if (minScore === undefined) return { kept: [...rows], belowThreshold: 0 };
  if (!rows.length) return { kept: [], belowThreshold: 0, minScore };
  const kept: T[] = [];
  let belowThreshold = 0;
  for (const row of rows) {
    const score = (row as { score?: unknown } | null)?.score;
    if (typeof score === 'number' && score < minScore) belowThreshold++;
    else kept.push(row);
  }
  return { kept, belowThreshold, minScore };
}

export function filterEnsembleByThresholds<T extends { hunt: string; score: number }>(
  thresholds: readonly HuntThreshold[],
  rows: readonly T[],
): { kept: T[]; belowThreshold: number; byThreshold?: Record<string, number> } {
  if (!thresholds.length || !rows.length) return { kept: [...rows], belowThreshold: 0 };
  const byHunt = new Map(thresholds.map((x) => [x.hunt, x.minScore]));
  const ensembleMin = byHunt.get('ensemble');
  const kept: T[] = [];
  const byThreshold: Record<string, number> = {};
  let belowThreshold = 0;
  for (const row of rows) {
    const huntName = row.hunt.trim().toLowerCase();
    const huntMin = byHunt.get(huntName);
    const limits = [huntMin, ensembleMin].filter((v): v is number => v !== undefined);
    if (limits.length && row.score < Math.max(...limits)) {
      belowThreshold++;
      if (huntMin !== undefined && row.score < huntMin) byThreshold[huntName] = (byThreshold[huntName] ?? 0) + 1;
      if (ensembleMin !== undefined && row.score < ensembleMin) byThreshold.ensemble = (byThreshold.ensemble ?? 0) + 1;
    } else kept.push(row);
  }
  return { kept, belowThreshold, ...(belowThreshold ? { byThreshold } : {}) };
}
