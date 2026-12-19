// DB-backed background job queue: state, timestamps and honest failure reporting
// survive server restarts. Execution happens in a separate worker process.
import type { DatabaseSync } from 'node:sqlite';

export const JOB_KINDS = ['import', 'import_preview', 'ml_train', 'ml_lines_train', 'ml_proto_train', 'run_all', 'schedule'] as const;
export type JobKind = (typeof JOB_KINDS)[number];

export const JOB_STATUSES = ['queued', 'running', 'ok', 'error', 'cancelled', 'timeout'] as const;
export type JobStatus = (typeof JOB_STATUSES)[number];

/** per-kind caps so a stuck worker cannot stay in running forever */
export const JOB_TIMEOUTS: Record<JobKind, number> = {
  import: 30 * 60_000,
  import_preview: 10 * 60_000,
  ml_train: 15 * 60_000,
  ml_lines_train: 15 * 60_000,
  ml_proto_train: 15 * 60_000,
  run_all: 15 * 60_000,
  schedule: 15 * 60_000,
};

export type JobResult = Record<string, unknown>;

export interface Job {
  id: number;
  tenant: string;
  kind: JobKind;
  payload: Record<string, unknown>;
  status: JobStatus;
  progress: number;
  message: string;
  result: JobResult | null;
  error: string | null;
  attempts: number;
  timeoutMs: number;
  refId: number | null;
  workerPid: number | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  updatedAt: string;
}

export type JobSummary = Omit<Job, 'payload' | 'result'>;

interface Row {
  id: number;
  tenant: string;
  kind: string;
  payload: string;
  status: string;
  progress: number;
  message: string;
  result: string | null;
  error: string | null;
  attempts: number;
  timeout_ms: number;
  ref_id: number | null;
  worker_pid: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
}

function ensureTables(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    result TEXT,
    error TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    timeout_ms INTEGER NOT NULL,
    ref_id INTEGER,
    worker_pid INTEGER,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    updated_at TEXT NOT NULL
  )`);
  db.exec('CREATE INDEX IF NOT EXISTS idx_jobs_tenant_created ON jobs(tenant, id DESC)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, id)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_jobs_ref_active ON jobs(kind, ref_id, status)');
}

function parseObject(text: string | null): Record<string, unknown> {
  if (text == null) return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      // SAFETY: JSON.parse yields plain objects; the `typeof` + non-array check above guards the cast.
      return parsed as Record<string, unknown>;
    }
  } catch { /* corrupted payload falls back to empty */ }
  return {};
}

function parseResult(text: string | null): Record<string, unknown> | null {
  if (text == null) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      // SAFETY: job results are always plain JSON objects produced by executeJob; the guard rejects arrays/primitives.
      return parsed as Record<string, unknown>;
    }
  } catch { /* corrupted result reads as null */ }
  return null;
}

function rowToJob(r: Row): Job {
  return {
    id: r.id,
    tenant: r.tenant,
    kind: r.kind as JobKind,
    payload: parseObject(r.payload),
    status: r.status as JobStatus,
    progress: r.progress,
    message: r.message,
    result: parseResult(r.result),
    error: r.error,
    attempts: r.attempts,
    timeoutMs: r.timeout_ms,
    refId: r.ref_id,
    workerPid: r.worker_pid,
    createdAt: r.created_at,
    startedAt: r.started_at,
    finishedAt: r.finished_at,
    updatedAt: r.updated_at,
  };
}

function rowToSummary(r: Row): JobSummary {
  const { payload: _payload, result: _result, ...rest } = rowToJob(r);
  return rest;
}

function getRow(db: DatabaseSync, id: number): Row | undefined {
  ensureTables(db);
  // SAFETY: SELECT * on jobs returns exactly the columns declared on Row.
  return db.prepare('SELECT * FROM jobs WHERE id = ?').get(id) as Row | undefined;
}

export interface EnqueueInput {
  tenant: string;
  kind: JobKind;
  payload?: Record<string, unknown>;
  /** overrides the per-kind cap (tests use short values) */
  timeoutMs?: number;
  refId?: number | null;
  message?: string;
}

export function enqueueJob(db: DatabaseSync, input: EnqueueInput): Job {
  ensureTables(db);
  const tenant = input.tenant.trim();
  if (!tenant) throw new Error('tenant is required');
  if (!(JOB_KINDS as readonly string[]).includes(input.kind)) throw new Error(`unknown job kind '${input.kind}'`);
  const timeout = input.timeoutMs ?? JOB_TIMEOUTS[input.kind];
  if (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout <= 0) throw new Error('timeoutMs must be a positive number');
  const now = new Date().toISOString();
  const r = db.prepare(
    `INSERT INTO jobs (tenant, kind, payload, status, progress, message, timeout_ms, ref_id, created_at, updated_at)
     VALUES (?, ?, ?, 'queued', 0, ?, ?, ?, ?, ?)`,
  ).run(tenant, input.kind, JSON.stringify(input.payload ?? {}), input.message ?? 'queued', Math.trunc(timeout), input.refId ?? null, now, now);
  const id = Number(r.lastInsertRowid);
  const job = getJobById(db, id);
  if (!job) throw new Error('job enqueue failed');
  return job;
}

export function getJobById(db: DatabaseSync, id: number): Job | undefined {
  const row = getRow(db, id);
  return row ? rowToJob(row) : undefined;
}

export function getJob(db: DatabaseSync, tenant: string, id: number): Job | undefined {
  const job = getJobById(db, id);
  return job && job.tenant === tenant ? job : undefined;
}

export interface JobPage {
  rows: JobSummary[];
  total: number;
  limit: number;
  offset: number;
}

/** One bounded page of job history plus the tenant-wide total. */
export function listJobsPage(db: DatabaseSync, tenant: string, limit = 20, offset = 0): JobPage {
  ensureTables(db);
  const n = Math.min(100, Math.max(1, Math.trunc(limit) || 20));
  const off = Math.max(0, Math.trunc(offset) || 0);
  const count = db.prepare('SELECT COUNT(*) AS n FROM jobs WHERE tenant = ?').get(tenant) as { n?: number } | undefined;
  // SAFETY: SELECT * on jobs returns exactly the columns declared on Row.
  const rows = db.prepare('SELECT * FROM jobs WHERE tenant = ? ORDER BY id DESC LIMIT ? OFFSET ?').all(tenant, n, off) as unknown as Row[];
  return { rows: rows.map(rowToSummary), total: Number(count?.n ?? 0), limit: n, offset: off };
}

export function listJobs(db: DatabaseSync, tenant: string, limit = 20): JobSummary[] {
  return listJobsPage(db, tenant, limit).rows;
}

export function hasActiveJob(db: DatabaseSync, kind: JobKind, refId: number): boolean {
  ensureTables(db);
  const row = db.prepare("SELECT id FROM jobs WHERE kind = ? AND ref_id = ? AND status IN ('queued','running') LIMIT 1").get(kind, refId);
  return Boolean(row);
}

export function activeJobForRef(db: DatabaseSync, kind: JobKind, refId: number): Job | undefined {
  ensureTables(db);
  // SAFETY: SELECT * on jobs returns exactly the columns declared on Row.
  const row = db.prepare("SELECT * FROM jobs WHERE kind = ? AND ref_id = ? AND status IN ('queued','running') ORDER BY id DESC LIMIT 1").get(kind, refId) as Row | undefined;
  return row ? rowToJob(row) : undefined;
}

/** atomically move the oldest queued job to running; null when the queue is empty */
export function claimNextQueuedJob(db: DatabaseSync): Job | undefined {
  ensureTables(db);
  // SAFETY: SELECT * on jobs returns exactly the columns declared on Row.
  const row = db.prepare("SELECT * FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1").get() as Row | undefined;
  if (!row) return undefined;
  const now = new Date().toISOString();
  const res = db.prepare(
    "UPDATE jobs SET status = 'running', started_at = ?, updated_at = ?, attempts = attempts + 1, progress = 0, message = 'starting', error = NULL, result = NULL, finished_at = NULL, worker_pid = NULL WHERE id = ? AND status = 'queued'",
  ).run(now, now, row.id);
  if (Number(res.changes) !== 1) return undefined;
  return getJobById(db, row.id);
}

export function setJobWorkerPid(db: DatabaseSync, jobId: number, pid: number | null): void {
  db.prepare('UPDATE jobs SET worker_pid = ?, updated_at = ? WHERE id = ?').run(pid, new Date().toISOString(), jobId);
}

export function updateJobProgress(db: DatabaseSync, jobId: number, progress: number, message?: string): void {
  const p = Math.max(0, Math.min(100, Math.round(progress)));
  const now = new Date().toISOString();
  if (message === undefined) {
    db.prepare("UPDATE jobs SET progress = ?, updated_at = ? WHERE id = ? AND status = 'running'").run(p, now, jobId);
  } else {
    db.prepare("UPDATE jobs SET progress = ?, message = ?, updated_at = ? WHERE id = ? AND status = 'running'").run(p, message, now, jobId);
  }
}

/** worker-side completion: only settles a job that is still running (cancel/timeout wins) */
export function finishJob(db: DatabaseSync, jobId: number, status: 'ok' | 'error', opts: { result?: JobResult; error?: string; message?: string } = {}): boolean {
  const now = new Date().toISOString();
  const error = status === 'error' ? (opts.error ?? 'job failed') : null;
  const message = opts.message ?? (status === 'ok' ? 'done' : error ?? 'failed');
  const res = db.prepare(
    "UPDATE jobs SET status = ?, progress = ?, message = ?, result = ?, error = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'running'",
  ).run(
    status,
    status === 'ok' ? 100 : 0,
    message,
    status === 'ok' ? JSON.stringify(opts.result ?? null) : null,
    error,
    now,
    now,
    jobId,
  );
  return Number(res.changes) === 1;
}

/** parent-side failure for running jobs (timeout, cancel, worker crash, stop) */
export function failRunningJob(db: DatabaseSync, jobId: number, status: 'error' | 'timeout' | 'cancelled', message: string): boolean {
  const now = new Date().toISOString();
  const res = db.prepare(
    "UPDATE jobs SET status = ?, message = ?, error = ?, finished_at = ?, updated_at = ? WHERE id = ? AND status = 'running'",
  ).run(status, message, status === 'error' ? message : message, now, now, jobId);
  return Number(res.changes) === 1;
}

/** server startup: running jobs cannot be assumed alive; report them honestly and leave queued ones to resume */
export function recoverJobs(db: DatabaseSync): Job[] {
  ensureTables(db);
  // SAFETY: SELECT * on jobs returns exactly the columns declared on Row.
  const rows = db.prepare("SELECT * FROM jobs WHERE status = 'running' ORDER BY id").all() as unknown as Row[];
  const now = new Date().toISOString();
  const message = 'interrupted by server restart while running; retry when ready';
  for (const row of rows) {
    db.prepare("UPDATE jobs SET status = 'error', message = ?, error = ?, finished_at = ?, updated_at = ?, worker_pid = NULL WHERE id = ? AND status = 'running'")
      .run(message, message, now, now, row.id);
  }
  return rows.map((r) => rowToJob({ ...r, status: 'error', message, error: message, finished_at: now, updated_at: now, worker_pid: null }));
}

export function cancelJob(db: DatabaseSync, tenant: string, id: number): { job: Job; wasRunning: boolean } {
  const job = getJob(db, tenant, id);
  if (!job) throw Object.assign(new Error(`no job #${id} for tenant '${tenant}'`), { statusCode: 404 });
  if (job.status !== 'queued' && job.status !== 'running') {
    throw new Error(`job #${id} is ${job.status}, not queued or running`);
  }
  const now = new Date().toISOString();
  const res = db.prepare(
    "UPDATE jobs SET status = 'cancelled', message = 'cancelled', error = NULL, finished_at = ?, updated_at = ? WHERE id = ? AND status IN ('queued','running')",
  ).run(now, now, id);
  if (Number(res.changes) !== 1) {
    const latest = getJob(db, tenant, id);
    throw new Error(`job #${id} is now ${latest?.status ?? 'unknown'}, cannot cancel`);
  }
  return { job: getJobById(db, id) as Job, wasRunning: job.status === 'running' };
}

/** requeue a finished failure/cancellation; attempts are kept for the audit trail */
export function retryJob(db: DatabaseSync, tenant: string, id: number): Job {
  const job = getJob(db, tenant, id);
  if (!job) throw Object.assign(new Error(`no job #${id} for tenant '${tenant}'`), { statusCode: 404 });
  if (job.status === 'queued' || job.status === 'running' || job.status === 'ok') {
    throw new Error(`job #${id} is ${job.status}, only failed, timed-out or cancelled jobs can be retried`);
  }
  const now = new Date().toISOString();
  const res = db.prepare(
    "UPDATE jobs SET status = 'queued', progress = 0, message = 'queued for retry', result = NULL, error = NULL, started_at = NULL, finished_at = NULL, worker_pid = NULL, updated_at = ? WHERE id = ? AND status IN ('error','cancelled','timeout')",
  ).run(now, id);
  if (Number(res.changes) !== 1) throw new Error(`job #${id} could not be retried`);
  return getJobById(db, id) as Job;
}
