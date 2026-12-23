// Tenant-scoped scheduled hunt runs. A schedule stores the target hunt (and
// optional dataset label) plus its cadence; the local dashboard timer runs due
// schedules and records the last result on the row.
import type { DatabaseSync } from 'node:sqlite';
import { getHunt } from './huntcatalog.js';
import { allHuntIds, getLocalHunt } from './extensions.js';
import { huntPayload } from './huntpayload.js';
import { activeJobForRef, enqueueJob, hasActiveJob, type Job } from './jobs.js';
import { recordActivity } from './activity.js';

export interface Schedule {
  id: number;
  tenant: string;
  hunt: string;
  label: string;
  everyMinutes: number;
  enabled: boolean;
  lastRunAt: string | null;
  lastStatus: 'ok' | 'error' | null;
  lastDataset: string | null;
  lastTotal: number | null;
  lastMessage: string | null;
  createdAt: string;
}

export interface ScheduleInput {
  hunt: string;
  label?: string;
  everyMinutes: number;
}

export interface ScheduleRun {
  ok: boolean;
  schedule: Schedule;
  error?: string;
}

export interface ScheduleRunRecord {
  id: number;
  scheduleId: number;
  tenant: string;
  runAt: string;
  status: 'ok' | 'error';
  dataset: string | null;
  total: number | null;
  message: string;
}

const MAX_RUNS_PER_SCHEDULE = 50;

interface Row {
  id: number;
  tenant: string;
  hunt: string;
  label: string;
  every_minutes: number;
  enabled: number;
  last_run_at: string | null;
  last_status: string | null;
  last_dataset: string | null;
  last_total: number | null;
  last_message: string | null;
  created_at: string;
}

function ensureTables(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS hunt_schedules (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    hunt TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    every_minutes INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_status TEXT,
    last_dataset TEXT,
    last_total INTEGER,
    last_message TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(tenant, hunt, label)
  )`);
  db.exec(`CREATE TABLE IF NOT EXISTS schedule_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_id INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    run_at TEXT NOT NULL,
    status TEXT NOT NULL,
    dataset TEXT,
    total INTEGER,
    message TEXT NOT NULL
  )`);
  db.exec('CREATE INDEX IF NOT EXISTS idx_schedule_runs_schedule ON schedule_runs(tenant, schedule_id, id DESC)');
}

function rowOf(r: Row): Schedule {
  return {
    id: r.id,
    tenant: r.tenant,
    hunt: r.hunt,
    label: r.label,
    everyMinutes: r.every_minutes,
    enabled: r.enabled === 1,
    lastRunAt: r.last_run_at,
    lastStatus: r.last_status === 'ok' || r.last_status === 'error' ? r.last_status : null,
    lastDataset: r.last_dataset,
    lastTotal: r.last_total,
    lastMessage: r.last_message,
    createdAt: r.created_at,
  };
}

const SELECT = 'SELECT id, tenant, hunt, label, every_minutes, enabled, last_run_at, last_status, last_dataset, last_total, last_message, created_at FROM hunt_schedules';

function asRows(rows: unknown[]): Row[] {
  // SAFETY: every query selects exactly the columns declared on Row.
  return rows as unknown as Row[];
}

function asRow(row: unknown): Row | undefined {
  // SAFETY: every query selects exactly the columns declared on Row.
  return row as unknown as Row | undefined;
}

export function listSchedules(db: DatabaseSync, tenant: string): Schedule[] {
  ensureTables(db);
  const rows = asRows(db.prepare(`${SELECT} WHERE tenant = ? ORDER BY hunt, label, id`).all(tenant));
  return rows.map(rowOf);
}

function getSchedule(db: DatabaseSync, tenant: string, id: number): Schedule | undefined {
  ensureTables(db);
  const row = db.prepare(`${SELECT} WHERE tenant = ? AND id = ?`).get(tenant, id) as Row | undefined;
  return row ? rowOf(row) : undefined;
}

export function saveSchedule(db: DatabaseSync, tenant: string, input: ScheduleInput): Schedule {
  ensureTables(db);
  if (tenant.trim() === '') throw new Error('tenant is required');
  const hunt = input.hunt.trim();
  const def = getHunt(hunt) ?? getLocalHunt(hunt)?.def;
  if (!def || !def.supportsSchedules) {
    throw new Error(`unknown hunt '${hunt}' (one of: ${allHuntIds().join(', ')})`);
  }
  const label = (input.label ?? '').trim();
  if (label.length > 100) throw new Error('dataset label must be at most 100 characters');
  const every = Number(input.everyMinutes);
  if (!Number.isInteger(every) || every < 1 || every > 10080) {
    throw new Error('every must be a whole number of minutes between 1 and 10080');
  }
  db.prepare(
    `INSERT INTO hunt_schedules (tenant, hunt, label, every_minutes, enabled, created_at)
     VALUES (?, ?, ?, ?, 1, ?)
     ON CONFLICT(tenant, hunt, label) DO UPDATE SET every_minutes = excluded.every_minutes, enabled = 1`,
  ).run(tenant, hunt, label, every, new Date().toISOString());
  const row = asRow(db.prepare(`${SELECT} WHERE tenant = ? AND hunt = ? AND label = ?`).get(tenant, hunt, label));
  if (!row) throw new Error('schedule save failed');
  return rowOf(row);
}

export function removeSchedule(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureTables(db);
  const removed = db.prepare('DELETE FROM hunt_schedules WHERE tenant = ? AND id = ?').run(tenant, id).changes > 0;
  if (removed) db.prepare('DELETE FROM schedule_runs WHERE tenant = ? AND schedule_id = ?').run(tenant, id);
  return removed;
}

const RUN_SELECT = 'SELECT id, schedule_id AS scheduleId, tenant, run_at AS runAt, status, dataset, total, message FROM schedule_runs';

export interface ScheduleRunPage {
  rows: ScheduleRunRecord[];
  total: number;
  limit: number;
  offset: number;
}

/** One bounded page of schedule run history plus the matching total. */
export function listScheduleRunsPage(db: DatabaseSync, tenant: string, scheduleId?: number, limit = 20, offset = 0): ScheduleRunPage {
  ensureTables(db);
  const n = Math.min(100, Math.max(1, Math.trunc(limit) || 20));
  const off = Math.max(0, Math.trunc(offset) || 0);
  const count = scheduleId == null
    ? db.prepare('SELECT COUNT(*) AS n FROM schedule_runs WHERE tenant = ?').get(tenant)
    : db.prepare('SELECT COUNT(*) AS n FROM schedule_runs WHERE tenant = ? AND schedule_id = ?').get(tenant, scheduleId);
  const rows = scheduleId == null
    ? db.prepare(`${RUN_SELECT} WHERE tenant = ? ORDER BY id DESC LIMIT ? OFFSET ?`).all(tenant, n, off)
    : db.prepare(`${RUN_SELECT} WHERE tenant = ? AND schedule_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`).all(tenant, scheduleId, n, off);
  // SAFETY: RUN_SELECT aliases exactly the columns declared on ScheduleRunRecord.
  return {
    rows: (rows as unknown as ScheduleRunRecord[]).map((r) => ({
      ...r,
      status: r.status === 'ok' ? 'ok' : 'error',
    })),
    total: Number((count as { n?: number } | undefined)?.n ?? 0),
    limit: n,
    offset: off,
  };
}

export function listScheduleRuns(db: DatabaseSync, tenant: string, scheduleId?: number, limit = 20): ScheduleRunRecord[] {
  return listScheduleRunsPage(db, tenant, scheduleId, limit).rows;
}

function recordScheduleRun(
  db: DatabaseSync,
  scheduleId: number,
  tenant: string,
  runAt: string,
  status: 'ok' | 'error',
  dataset: string | null,
  total: number | null,
  message: string,
): void {
  db.prepare('INSERT INTO schedule_runs (schedule_id, tenant, run_at, status, dataset, total, message) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(scheduleId, tenant, runAt, status, dataset, total, message);
  db.prepare(`DELETE FROM schedule_runs WHERE tenant = ? AND schedule_id = ? AND id NOT IN (
    SELECT id FROM schedule_runs WHERE tenant = ? AND schedule_id = ? ORDER BY id DESC LIMIT ?
  )`).run(tenant, scheduleId, tenant, scheduleId, MAX_RUNS_PER_SCHEDULE);
}

function countFindings(payload: unknown): { dataset: string; total: number; skipped: number } {
  const p = (payload && typeof payload === 'object' ? payload : {}) as {
    dataset?: { label?: unknown };
    findings?: unknown;
    suppressed?: unknown;
    belowThreshold?: unknown;
  };
  const dataset = typeof p.dataset?.label === 'string' ? p.dataset.label : '';
  const f = p.findings;
  let total = 0;
  if (Array.isArray(f)) total = f.length;
  else if (f && typeof f === 'object') {
    const o = f as { rows?: unknown; clusters?: unknown };
    if (Array.isArray(o.rows)) total = o.rows.length;
    else if (Array.isArray(o.clusters)) total = o.clusters.length;
  }
  const suppressed = typeof p.suppressed === 'number' ? p.suppressed : 0;
  const below = typeof p.belowThreshold === 'number' ? p.belowThreshold : 0;
  return { dataset, total, skipped: suppressed + below };
}

/** record an interrupted/cancelled scheduled attempt so the cadence does not immediately re-fire it */
export function recordScheduleFailure(db: DatabaseSync, tenant: string, scheduleId: number, at: string, message: string): boolean {
  ensureTables(db);
  const row = db.prepare('SELECT hunt, label FROM hunt_schedules WHERE tenant = ? AND id = ?').get(tenant, scheduleId) as { hunt?: unknown; label?: unknown } | undefined;
  if (!row) return false;
  recordScheduleRun(db, scheduleId, tenant, at, 'error', null, null, message);
  db.prepare(
    "UPDATE hunt_schedules SET last_run_at = ?, last_status = 'error', last_dataset = NULL, last_total = NULL, last_message = ? WHERE tenant = ? AND id = ?",
  ).run(at, message, tenant, scheduleId);
  recordActivity(db, {
    tenant,
    kind: 'schedule',
    name: typeof row?.hunt === 'string' ? `schedule #${scheduleId} (${row.hunt})` : `schedule #${scheduleId}`,
    dataset: typeof row?.label === 'string' ? row.label : null,
    status: 'error',
    startedAtMs: Date.now(),
    durationMs: 0,
    error: message,
    message,
  });
  return true;
}

export function isScheduleDue(s: Schedule, nowMs: number): boolean {
  if (!s.enabled) return false;
  if (!s.lastRunAt) return true;
  const last = Date.parse(s.lastRunAt);
  if (!Number.isFinite(last)) return true;
  return nowMs - last >= s.everyMinutes * 60_000;
}

export async function runSchedule(db: DatabaseSync, dbPath: string, id: number, nowMs = Date.now()): Promise<ScheduleRun> {
  ensureTables(db);
  const schedRow = db.prepare('SELECT tenant FROM hunt_schedules WHERE id = ?').get(id) as { tenant: string } | undefined;
  if (!schedRow) throw new Error(`no schedule #${id}`);
  const before = getSchedule(db, schedRow.tenant, id);
  if (!before) throw new Error(`no schedule #${id}`);
  const at = new Date(nowMs).toISOString();
  const startedAtMs = Date.now();
  const activityName = `schedule #${id} (${before.hunt})`;
  const q = new URLSearchParams({ hunt: before.hunt });
  if (before.label) q.set('label', before.label);
  try {
    const payload = await huntPayload(db, dbPath, before.tenant, q);
    const { dataset, total, skipped } = countFindings(payload);
    const message = `${total} finding${total === 1 ? '' : 's'}${dataset ? ` in ${dataset}` : ''}`;
    // record the history row first so a poller that sees last_run_at never misses the run
    recordScheduleRun(db, id, before.tenant, at, 'ok', dataset || null, total, message);
    db.prepare("UPDATE hunt_schedules SET last_run_at = ?, last_status = 'ok', last_dataset = ?, last_total = ?, last_message = ? WHERE id = ?")
      .run(at, dataset || null, total, message, id);
    recordActivity(db, {
      tenant: before.tenant,
      kind: 'schedule',
      name: activityName,
      dataset: dataset || before.label || null,
      status: 'ok',
      startedAtMs,
      rows: total,
      skipped,
      message,
    });
    const after = getSchedule(db, before.tenant, id);
    if (!after) throw new Error(`no schedule #${id}`);
    return { ok: true, schedule: after };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    recordScheduleRun(db, id, before.tenant, at, 'error', null, null, error);
    db.prepare("UPDATE hunt_schedules SET last_run_at = ?, last_status = 'error', last_dataset = NULL, last_total = NULL, last_message = ? WHERE id = ?")
      .run(at, error, id);
    recordActivity(db, {
      tenant: before.tenant,
      kind: 'schedule',
      name: activityName,
      dataset: before.label || null,
      status: 'error',
      startedAtMs,
      error,
      message: error,
    });
    const after = getSchedule(db, before.tenant, id);
    if (!after) throw new Error(`no schedule #${id}`);
    return { ok: false, schedule: after, error };
  }
}

/** run every enabled schedule whose interval has elapsed; errors stay on the row */
export async function runDueSchedules(
  db: DatabaseSync,
  dbPath: string,
  opts: { nowMs?: number; tenant?: string } = {},
): Promise<ScheduleRun[]> {
  ensureTables(db);
  const nowMs = opts.nowMs ?? Date.now();
  const rows = opts.tenant
    ? asRows(db.prepare(`${SELECT} WHERE enabled = 1 AND tenant = ? ORDER BY id`).all(opts.tenant))
    : asRows(db.prepare(`${SELECT} WHERE enabled = 1 ORDER BY id`).all());
  const results: ScheduleRun[] = [];
  for (const row of rows) {
    const s = rowOf(row);
    if (!isScheduleDue(s, nowMs)) continue;
    results.push(await runSchedule(db, dbPath, s.id, nowMs));
  }
  return results;
}

/** enqueue one scheduled run as a background job; refuses while an active job exists for it */
export function enqueueScheduleJob(db: DatabaseSync, tenant: string, id: number, opts: { message?: string } = {}): Job {
  ensureTables(db);
  const schedule = getSchedule(db, tenant, id);
  if (!schedule) throw Object.assign(new Error(`no schedule #${id} for tenant '${tenant}'`), { statusCode: 404 });
  const active = activeJobForRef(db, 'schedule', id);
  if (active) throw Object.assign(new Error(`schedule #${id} already has an active job #${active.id}`), { statusCode: 409 });
  return enqueueJob(db, {
    tenant,
    kind: 'schedule',
    refId: id,
    payload: { scheduleId: id, tenant, hunt: schedule.hunt, label: schedule.label },
    message: opts.message ?? `schedule #${id}: ${schedule.hunt}`,
  });
}

/** catch-up policy: each due schedule gets at most one job per poll, however many intervals were missed */
export function enqueueDueSchedules(db: DatabaseSync, opts: { nowMs?: number; tenant?: string } = {}): Job[] {
  ensureTables(db);
  const nowMs = opts.nowMs ?? Date.now();
  const rows = opts.tenant
    ? asRows(db.prepare(`${SELECT} WHERE enabled = 1 AND tenant = ? ORDER BY id`).all(opts.tenant))
    : asRows(db.prepare(`${SELECT} WHERE enabled = 1 ORDER BY id`).all());
  const dueAt = (s: Schedule): number => {
    const last = s.lastRunAt ? Date.parse(s.lastRunAt) : NaN;
    return Number.isFinite(last) ? last + s.everyMinutes * 60_000 : 0;
  };
  const due = rows
    .map(rowOf)
    .filter((s) => isScheduleDue(s, nowMs) && !hasActiveJob(db, 'schedule', s.id))
    .sort((a, b) => dueAt(a) - dueAt(b) || a.id - b.id);
  const jobs: Job[] = [];
  for (const s of due) {
    if (jobs.length >= 50) break;
    const last = s.lastRunAt ? Date.parse(s.lastRunAt) : NaN;
    const missed = Number.isFinite(last) && nowMs - last >= 2 * s.everyMinutes * 60_000;
    const message = missed
      ? `catch-up: schedule #${s.id} (${s.hunt}) due since ${s.lastRunAt}`
      : `schedule #${s.id}: ${s.hunt}`;
    try {
      jobs.push(enqueueScheduleJob(db, s.tenant, s.id, { message }));
    } catch { /* one bad schedule must not block the rest; it is retried next tick */ }
  }
  return jobs;
}

/** exposed for CLI/API convenience: one schedule by id within a tenant */
export function findSchedule(db: DatabaseSync, tenant: string, id: number): Schedule | undefined {
  return getSchedule(db, tenant, id);
}
