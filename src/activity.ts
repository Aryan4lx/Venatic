// Local operational activity journal: imports, hunts and schedule outcomes.
// Best-effort and local-only - never network telemetry, never breaks the main operation.
import type { DatabaseSync } from 'node:sqlite';

export type ActivityKind = 'import' | 'hunt' | 'schedule';
export type ActivityStatus = 'ok' | 'error';

export interface ActivityInput {
  tenant: string;
  kind: ActivityKind;
  name: string;
  dataset?: string | null;
  status: ActivityStatus;
  startedAtMs: number;
  durationMs?: number;
  rows?: number | null;
  skipped?: number | null;
  message?: string;
  error?: string | null;
}

export interface ActivityRow {
  id: number;
  tenant: string;
  kind: ActivityKind;
  name: string;
  dataset: string | null;
  status: ActivityStatus;
  startedAt: string;
  durationMs: number;
  rows: number | null;
  skipped: number;
  message: string;
  error: string | null;
}

export interface ActivityPage {
  total: number;
  limit: number;
  offset: number;
  items: ActivityRow[];
}

export interface ActivityBase {
  tenant: string;
  kind: ActivityKind;
  name: string;
}

export interface ActivityOutcome {
  dataset?: string | null;
  rows?: number | null;
  skipped?: number | null;
  message?: string;
}

export interface ListActivityOpts {
  tenant?: string;
  kind?: string;
  limit?: number;
  offset?: number;
}

const MAX_ROWS_PER_TENANT = 1000;
const MAX_TEXT = 500;

export function ensureActivityTables(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS activity_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tenant TEXT NOT NULL,
      kind TEXT NOT NULL,
      name TEXT NOT NULL,
      dataset TEXT,
      status TEXT NOT NULL,
      started_at TEXT NOT NULL,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      rows INTEGER,
      skipped INTEGER NOT NULL DEFAULT 0,
      message TEXT NOT NULL DEFAULT '',
      error TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_activity_tenant_id ON activity_log (tenant, id DESC);
    CREATE INDEX IF NOT EXISTS idx_activity_kind_id ON activity_log (kind, id DESC);
  `);
}

function clip(v: string | null | undefined): string {
  return (v ?? '').slice(0, MAX_TEXT);
}

/** Append one activity row. Failures are swallowed so observability never breaks the operation. */
export function recordActivity(db: DatabaseSync, input: ActivityInput): void {
  if (!input.tenant) return;
  try {
    ensureActivityTables(db);
    const now = Date.now();
    const startedMs = Number.isFinite(input.startedAtMs) ? input.startedAtMs : now;
    const durationMs = input.durationMs === undefined ? Math.max(0, now - startedMs) : Math.max(0, Math.round(input.durationMs));
    const skipped = input.skipped === undefined || input.skipped === null ? 0 : Math.max(0, Math.round(input.skipped));
    const rows = input.rows === undefined || input.rows === null ? null : input.rows;
    const error = clip(input.error) || null;
    const message = clip(input.message ?? input.error ?? '');
    db.prepare(
      `INSERT INTO activity_log (tenant, kind, name, dataset, status, started_at, duration_ms, rows, skipped, message, error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      input.tenant,
      input.kind,
      clip(input.name) || input.kind,
      input.dataset ? clip(input.dataset) : null,
      input.status,
      new Date(startedMs).toISOString(),
      durationMs,
      rows,
      skipped,
      message,
      error,
    );
    db.prepare(
      `DELETE FROM activity_log
       WHERE tenant = ? AND id NOT IN (SELECT id FROM activity_log WHERE tenant = ? ORDER BY id DESC LIMIT ?)`,
    ).run(input.tenant, input.tenant, MAX_ROWS_PER_TENANT);
  } catch {
    // metrics are secondary to the import/hunt itself
  }
}

/** Run an operation, then record its success or failure as one activity row. */
export async function runActivity<T>(
  db: DatabaseSync,
  base: ActivityBase,
  fn: () => Promise<T>,
  describe: (result: T) => ActivityOutcome,
): Promise<T> {
  const startedAtMs = Date.now();
  try {
    const result = await fn();
    const outcome = describe(result);
    recordActivity(db, { ...base, ...outcome, status: 'ok', startedAtMs });
    return result;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    recordActivity(db, { ...base, status: 'error', startedAtMs, error: message, message });
    throw err;
  }
}

export function listActivityPage(db: DatabaseSync, opts: ListActivityOpts = {}): ActivityPage {
  ensureActivityTables(db);
  const tenant = opts.tenant ?? '';
  let kind = '';
  if (opts.kind) {
    if (opts.kind !== 'import' && opts.kind !== 'hunt' && opts.kind !== 'schedule') {
      throw new Error('kind must be one of import, hunt, schedule');
    }
    kind = opts.kind;
  }
  const args = [tenant, tenant, kind, kind];
  const rawLimit = opts.limit ?? 50;
  const limit = Number.isFinite(rawLimit) ? Math.min(100, Math.max(1, Math.trunc(rawLimit))) : 50;
  const rawOffset = opts.offset ?? 0;
  const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;
  const totalRow = db.prepare(
    "SELECT COUNT(*) AS n FROM activity_log WHERE (? = '' OR tenant = ?) AND (? = '' OR kind = ?)",
  ).get(...args) as { n: number | bigint };
  const rawRows = db.prepare(
    "SELECT id, tenant, kind, name, dataset, status, started_at, duration_ms, rows, skipped, message, error\n     FROM activity_log WHERE (? = '' OR tenant = ?) AND (? = '' OR kind = ?) ORDER BY id DESC LIMIT ? OFFSET ?",
  ).all(...args, limit, offset) as Record<string, unknown>[];
  const items = rawRows.map((r): ActivityRow => ({
    id: Number(r.id),
    tenant: String(r.tenant),
    kind: String(r.kind) as ActivityKind,
    name: String(r.name),
    dataset: r.dataset === null || r.dataset === undefined ? null : String(r.dataset),
    status: String(r.status) === 'error' ? 'error' : 'ok',
    startedAt: String(r.started_at),
    durationMs: Number(r.duration_ms),
    rows: r.rows === null || r.rows === undefined ? null : Number(r.rows),
    skipped: Number(r.skipped),
    message: String(r.message ?? ''),
    error: r.error === null || r.error === undefined ? null : String(r.error),
  }));
  return { total: Number(totalRow.n), limit, offset, items };
}
