// Operational safety: database backup/restore, health doctor, and disk/model inventory.
import { copyFileSync, existsSync, mkdirSync, readdirSync, readlinkSync, renameSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA_VERSION, listTenants, type Row } from './store.js';
import { listModels, type ModelStatus } from './models.js';
import { STAGE_ROOT, stageUsage, type StageUsage } from './staging.js';

export interface BackupResult {
  backupPath: string;
  bytes: number;
  schemaVersion: number;
}

export interface RestoreResult {
  restoredFrom: string;
  targetPath: string;
  bytes: number;
  schemaVersion: number;
  datasets: number;
  events: number;
}

interface DbFileInfo {
  schemaVersion: number;
  integrity: string;
  integrityOk: boolean;
  datasets: number;
  events: number;
}

export interface DoctorModel extends ModelStatus {
  tenant: string;
}

export interface DoctorCounts {
  tenants: number;
  datasets: number;
  dnsDatasets: number;
  eventsDatasets: number;
  prefixesDatasets: number;
  hosts: number;
  events: number;
  assets: number;
  schedules: number;
  jobs: number;
}

export interface DoctorDiskUsage {
  databaseBytes: number;
  walBytes: number;
  shmBytes: number;
  modelsBytes: number;
  stagingBytes: number;
}

export interface DoctorReport {
  checkedAt: string;
  dbPath: string;
  schemaVersion: number;
  expectedSchemaVersion: number;
  integrity: string;
  integrityOk: boolean;
  counts: DoctorCounts;
  models: DoctorModel[];
  disk: DoctorDiskUsage;
  staging: StageUsage;
}

function fileSize(path: string): number {
  try { return statSync(path).size; } catch { return 0; }
}

function dirBytes(path: string): number {
  let total = 0;
  try {
    for (const e of readdirSync(path, { withFileTypes: true })) {
      const full = join(path, e.name);
      try {
        if (e.isDirectory()) total += dirBytes(full);
        else if (e.isFile()) total += statSync(full).size;
      } catch { /* disappeared or locked mid-scan */ }
    }
  } catch { /* missing or unreadable dir */ }
  return total;
}

function inspectDatabaseFile(path: string): DbFileInfo {
  let db: DatabaseSync | undefined;
  try {
    db = new DatabaseSync(path, { readOnly: true });
    const integrityRows = db.prepare('PRAGMA integrity_check').all() as Row[];
    const integrity = integrityRows.map((r) => String(Object.values(r)[0])).join('; ');
    if (integrity !== 'ok') throw new Error(`integrity check failed: ${integrity}`);
    const versionRow = db.prepare('PRAGMA user_version').get() as Record<string, unknown> | undefined;
    const schemaVersion = Number(versionRow?.user_version ?? 0);
    const tables = new Set(
      (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map((r) => r.name),
    );
    if (!tables.has('datasets') || !tables.has('events')) throw new Error('not a venatic database: missing datasets/events tables');
    if (!Number.isInteger(schemaVersion) || schemaVersion < 1 || schemaVersion > SCHEMA_VERSION) {
      throw new Error(`unsupported schema version ${schemaVersion} (expected 1..${SCHEMA_VERSION})`);
    }
    const datasets = Number((db.prepare('SELECT COUNT(*) AS n FROM datasets').get() as Row).n);
    const events = Number((db.prepare('SELECT COUNT(*) AS n FROM events').get() as Row).n);
    return { schemaVersion, integrity, integrityOk: true, datasets, events };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.startsWith('integrity check failed') || message.startsWith('not a venatic database') || message.startsWith('unsupported schema version')) {
      throw err;
    }
    throw new Error(`invalid database file: ${message}`);
  } finally {
    try { db?.close(); } catch { /* ignore close errors */ }
  }
}

function replaceVerifiedFile(staged: string, target: string, force: boolean): void {
  if (existsSync(target) && !force) {
    throw new Error(`target already exists: ${target} (use --force to overwrite)`);
  }
  const old = existsSync(target) ? `${target}.old-${process.pid}-${Date.now()}` : '';
  if (old) renameSync(target, old);
  try {
    rmSync(target + '-wal', { force: true });
    rmSync(target + '-shm', { force: true });
    renameSync(staged, target);
  } catch (err) {
    if (old && existsSync(old) && !existsSync(target)) {
      try { renameSync(old, target); } catch { /* keep old file for manual recovery */ }
    }
    throw err;
  }
  if (old) rmSync(old, { force: true });
}

/** Consistent online backup of the open database using VACUUM INTO, verified before replacing the target. */
export function backupDatabase(db: DatabaseSync, dbPath: string, targetPath: string, opts: { force?: boolean } = {}): BackupResult {
  if (targetPath.trim() === '') throw new Error('backup path is required');
  const source = resolve(dbPath);
  const target = resolve(targetPath);
  if (target === source) throw new Error('backup path must differ from the active database path');
  if (existsSync(target) && statSync(target).isDirectory()) throw new Error(`backup target is a directory: ${targetPath}`);
  if (existsSync(target) && !opts.force) throw new Error(`backup target already exists: ${targetPath} (use --force to overwrite)`);
  mkdirSync(dirname(target), { recursive: true });
  const staged = `${target}.backup-${process.pid}-${Date.now()}.tmp`;
  rmSync(staged, { force: true });
  try {
    db.exec(`VACUUM INTO '${staged.replace(/'/g, "''")}'`);
    const info = inspectDatabaseFile(staged);
    replaceVerifiedFile(staged, target, opts.force ?? false);
    return { backupPath: target, bytes: fileSize(target), schemaVersion: info.schemaVersion };
  } catch (err) {
    rmSync(staged, { force: true });
    throw err;
  }
}

function targetOpenHandle(target: string): boolean {
  if (!existsSync(target)) return false;
  if (process.platform === 'win32') {
    const probe = `${target}.inuse-${process.pid}-${Date.now()}.tmp`;
    try {
      renameSync(target, probe);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EBUSY' || code === 'EPERM' || code === 'EACCES') return true;
      throw err;
    }
    renameSync(probe, target);
    return false;
  }
  if (process.platform === 'linux') {
    const targetStat = statSync(target);
    let pids: string[];
    try { pids = readdirSync('/proc').filter((n) => /^\d+$/.test(n)); } catch { return false; }
    for (const pid of pids) {
      let fds: string[];
      try { fds = readdirSync(`/proc/${pid}/fd`); } catch { continue; }
      for (const fd of fds) {
        try {
          const link = readlinkSync(`/proc/${pid}/fd/${fd}`);
          if (!link.startsWith('/')) continue;
          const info = statSync(link);
          if (info.dev === targetStat.dev && info.ino === targetStat.ino) return true;
        } catch { /* fd vanished or unreadable */ }
      }
    }
  }
  return false;
}

/** Restore a validated database file over the target path; refuses overwrite without force. Stop the server first. */
export function restoreDatabase(backupPath: string, targetPath: string, opts: { force?: boolean } = {}): RestoreResult {
  if (backupPath.trim() === '') throw new Error('backup path is required');
  if (targetPath.trim() === '') throw new Error('restore target path is required');
  const backup = resolve(backupPath);
  const target = resolve(targetPath);
  if (backup === target) throw new Error('backup path and restore target must differ');
  if (!existsSync(backup) || !statSync(backup).isFile()) throw new Error(`backup file not found: ${backupPath}`);
  const info = inspectDatabaseFile(backup);
  if (existsSync(target) && statSync(target).isDirectory()) throw new Error(`restore target is a directory: ${targetPath}`);
  if (targetOpenHandle(target)) {
    throw new Error(`restore refused: target database is in use (${target}); stop the dashboard server and close all database connections before restoring`);
  }
  if (existsSync(target) && !opts.force) throw new Error(`restore target already exists: ${targetPath} (use --force to overwrite)`);
  mkdirSync(dirname(target), { recursive: true });
  const staged = `${target}.restore-${process.pid}-${Date.now()}.tmp`;
  rmSync(staged, { force: true });
  try {
    copyFileSync(backup, staged);
    inspectDatabaseFile(staged);
    replaceVerifiedFile(staged, target, opts.force ?? false);
    return {
      restoredFrom: backup,
      targetPath: target,
      bytes: fileSize(target),
      schemaVersion: info.schemaVersion,
      datasets: info.datasets,
      events: info.events,
    };
  } catch (err) {
    rmSync(staged, { force: true });
    throw err;
  }
}

function scalar(db: DatabaseSync, sql: string): number {
  return Number((db.prepare(sql).get() as Row).n);
}

function tableExists(db: DatabaseSync, table: string): boolean {
  return Boolean(db.prepare("SELECT 1 AS found FROM sqlite_master WHERE type = 'table' AND name = ?").get(table));
}

export function doctorReport(
  db: DatabaseSync,
  dbPath: string,
  opts: { stageRoot?: string; nowMs?: number } = {},
): DoctorReport {
  const nowMs = opts.nowMs ?? Date.now();
  const integrityRows = db.prepare('PRAGMA integrity_check').all() as Row[];
  const integrity = integrityRows.map((r) => String(Object.values(r)[0])).join('; ');
  const versionRow = db.prepare('PRAGMA user_version').get() as Record<string, unknown> | undefined;
  const schemaVersion = Number(versionRow?.user_version ?? 0);
  const kindRows = db.prepare('SELECT kind, COUNT(*) AS n FROM datasets GROUP BY kind').all() as { kind: string; n: number }[];
  const kindCount = (kind: string): number => Number(kindRows.find((r) => r.kind === kind)?.n ?? 0);
  const tenants = listTenants(db);
  const models: DoctorModel[] = tenants.flatMap((t) =>
    listModels(db, dbPath, t.tenant).map((m) => ({ tenant: t.tenant, ...m })),
  );
  const stageRoot = opts.stageRoot ?? STAGE_ROOT;
  const staging = stageUsage(stageRoot, 24 * 3600 * 1000, nowMs);
  return {
    checkedAt: new Date(nowMs).toISOString(),
    dbPath: resolve(dbPath),
    schemaVersion,
    expectedSchemaVersion: SCHEMA_VERSION,
    integrity,
    integrityOk: integrity === 'ok',
    counts: {
      tenants: tenants.length,
      datasets: scalar(db, 'SELECT COUNT(*) AS n FROM datasets'),
      dnsDatasets: kindCount('dns'),
      eventsDatasets: kindCount('events'),
      prefixesDatasets: kindCount('prefixes'),
      hosts: tableExists(db, 'hosts') ? scalar(db, 'SELECT COUNT(*) AS n FROM hosts') : 0,
      events: tableExists(db, 'events') ? scalar(db, 'SELECT COUNT(*) AS n FROM events') : 0,
      assets: tableExists(db, 'assets') ? scalar(db, 'SELECT COUNT(*) AS n FROM assets') : 0,
      schedules: tableExists(db, 'hunt_schedules') ? scalar(db, 'SELECT COUNT(*) AS n FROM hunt_schedules') : 0,
      jobs: tableExists(db, 'jobs') ? scalar(db, 'SELECT COUNT(*) AS n FROM jobs') : 0,
    },
    models,
    disk: {
      databaseBytes: fileSize(dbPath),
      walBytes: fileSize(dbPath + '-wal'),
      shmBytes: fileSize(dbPath + '-shm'),
      modelsBytes: dirBytes(join(dirname(dbPath), 'models')),
      stagingBytes: staging.bytes,
    },
    staging,
  };
}
