import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createDataset, openDb, SCHEMA_VERSION } from '../store.js';
import { backupDatabase, restoreDatabase, doctorReport } from '../operability.js';
import { cleanupStage, stageUsage } from '../staging.js';
import { startServe } from '../web/server.js';

function cleanupDir(dir: string): void {
  try { rmSync(dir, { recursive: true, force: true }); } catch { /* windows may hold sqlite briefly */ }
}

function datasetLabels(path: string): string[] {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return (db.prepare('SELECT label FROM datasets ORDER BY label').all() as { label: string }[]).map((r) => r.label);
  } finally {
    db.close();
  }
}

test('backupDatabase writes a verified copy, refuses overwrite without force, and replaces with force', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-ops-backup-'));
  const dbPath = join(dir, 'venatic.db');
  const db = openDb(dbPath);
  t.after(() => { db.close(); cleanupDir(dir); });
  createDataset(db, 'acme', 'week1', 'dns');
  const target = join(dir, 'nested', 'snap.db');

  const first = backupDatabase(db, dbPath, target);
  assert.equal(first.backupPath, target);
  assert.ok(first.bytes > 0);
  assert.equal(first.schemaVersion, SCHEMA_VERSION);
  assert.deepEqual(datasetLabels(target), ['week1']);

  createDataset(db, 'acme', 'week2', 'dns');
  assert.throws(() => backupDatabase(db, dbPath, target), /already exists.*--force/);
  assert.deepEqual(datasetLabels(target), ['week1']);

  const forced = backupDatabase(db, dbPath, target, { force: true });
  assert.ok(forced.bytes > 0);
  assert.deepEqual(datasetLabels(target), ['week1', 'week2']);
  assert.throws(() => backupDatabase(db, dbPath, dbPath, { force: true }), /must differ/);
  assert.deepEqual(readdirSync(join(dir, 'nested')).filter((n) => n.includes('.backup-')), []);
});

test('restoreDatabase validates backups, refuses overwrite without force, and restores with smoke-checkable data', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-ops-restore-'));
  t.after(() => cleanupDir(dir));
  const dbPath = join(dir, 'venatic.db');
  const backupPath = join(dir, 'snap.db');
  const db = openDb(dbPath);
  createDataset(db, 'acme', 'week1', 'dns');
  createDataset(db, 'acme', 'week2', 'dns');
  backupDatabase(db, dbPath, backupPath);
  db.close();

  const live = openDb(dbPath);
  createDataset(live, 'acme', 'week3', 'dns');
  live.close();

  assert.throws(() => restoreDatabase(backupPath, dbPath), /already exists.*--force/);
  assert.deepEqual(datasetLabels(dbPath), ['week1', 'week2', 'week3']);

  const restored = restoreDatabase(backupPath, dbPath, { force: true });
  assert.equal(restored.restoredFrom, backupPath);
  assert.equal(restored.targetPath, dbPath);
  assert.equal(restored.schemaVersion, SCHEMA_VERSION);
  assert.equal(restored.datasets, 2);
  assert.equal(restored.events, 0);
  assert.ok(restored.bytes > 0);
  assert.deepEqual(datasetLabels(dbPath), ['week1', 'week2']);

  const freshTarget = join(dir, 'fresh', 'restored.db');
  restoreDatabase(backupPath, freshTarget);
  assert.deepEqual(datasetLabels(freshTarget), ['week1', 'week2']);

  const junk = join(dir, 'junk.db');
  writeFileSync(junk, 'this is not sqlite');
  assert.throws(() => restoreDatabase(junk, join(dir, 'nope.db')), /invalid database file/);
  assert.equal(existsSync(join(dir, 'nope.db')), false);

  const emptySqlite = join(dir, 'empty.db');
  const other = new DatabaseSync(emptySqlite);
  other.exec('CREATE TABLE unrelated (id INTEGER)');
  other.close();
  assert.throws(() => restoreDatabase(emptySqlite, join(dir, 'nope2.db')), /not a venatic database/);

  assert.throws(() => restoreDatabase(join(dir, 'missing.db'), join(dir, 'nope3.db')), /not found/);
  assert.throws(() => restoreDatabase(backupPath, backupPath, { force: true }), /must differ/);
  assert.deepEqual(readdirSync(dir).filter((n) => n.includes('.restore-') || n.includes('.old-')), []);
});

test('restoreDatabase refuses an open database and succeeds after it is closed', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-ops-busy-'));
  t.after(() => cleanupDir(dir));
  const dbPath = join(dir, 'live.db');
  const backupPath = join(dir, 'snap.db');
  const db = openDb(dbPath);
  try {
    createDataset(db, 'acme', 'week1', 'dns');
    backupDatabase(db, dbPath, backupPath);
    assert.throws(() => restoreDatabase(backupPath, dbPath, { force: true }), /in use.*stop the dashboard server/);
    assert.deepEqual(datasetLabels(dbPath), ['week1']);
  } finally { db.close(); }
  const restored = restoreDatabase(backupPath, dbPath, { force: true });
  assert.equal(restored.datasets, 1);
  assert.deepEqual(datasetLabels(dbPath), ['week1']);
});

test('doctorReport reports schema, integrity, counts, models, disk and staging', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-ops-doctor-'));
  const dbPath = join(dir, 'venatic.db');
  const db = openDb(dbPath);
  t.after(() => { db.close(); cleanupDir(dir); });
  createDataset(db, 'acme', 'ev1', 'events');
  mkdirSync(join(dir, 'models'), { recursive: true });
  writeFileSync(join(dir, 'models', 'acme.json'), JSON.stringify({
    meta: { featureNames: ['conns'], hosts: 40, epochs: 60, trainedOn: 'ev1', savedAt: new Date(Date.now() + 3600_000).toISOString() },
  }));

  const stageRoot = join(dir, 'stage');
  const oldDir = join(stageRoot, 'upload-old');
  const freshDir = join(stageRoot, 'upload-fresh');
  mkdirSync(oldDir, { recursive: true });
  mkdirSync(freshDir, { recursive: true });
  writeFileSync(join(oldDir, 'old.bin'), 'x'.repeat(120));
  writeFileSync(join(freshDir, 'fresh.bin'), 'y'.repeat(30));
  const now = Date.now();
  const oldTime = new Date(now - 25 * 3600 * 1000);
  utimesSync(oldDir, oldTime, oldTime);

  const report = doctorReport(db, dbPath, { stageRoot, nowMs: now });
  assert.equal(report.dbPath, dbPath);
  assert.equal(report.schemaVersion, SCHEMA_VERSION);
  assert.equal(report.expectedSchemaVersion, SCHEMA_VERSION);
  assert.equal(report.integrity, 'ok');
  assert.equal(report.integrityOk, true);
  assert.equal(report.checkedAt, new Date(now).toISOString());
  assert.deepEqual(report.counts, {
    tenants: 1, datasets: 1, dnsDatasets: 0, eventsDatasets: 1, prefixesDatasets: 0,
    hosts: 0, events: 0, assets: 0, schedules: 0, jobs: 0,
  });
  assert.equal(report.models.length, 3);
  const host = report.models[0];
  assert.equal(host.tenant, 'acme');
  assert.equal(host.kind, 'host');
  assert.equal(host.exists, true);
  assert.equal(host.valid, true);
  assert.equal(host.stale, false);
  assert.equal(report.models[1].exists, false);
  assert.ok(report.disk.databaseBytes > 0);
  assert.ok(report.disk.modelsBytes > 0);
  assert.equal(report.staging.uploads, 2);
  assert.equal(report.staging.staleUploads, 1);
  assert.equal(report.staging.bytes, 150);
  assert.equal(report.staging.staleBytes, 120);
  assert.equal(report.disk.stagingBytes, 150);
});

test('stageUsage and cleanupStage report, dry-run and remove only old upload dirs', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-ops-stage-'));
  t.after(() => cleanupDir(dir));
  const root = join(dir, 'stage');
  mkdirSync(root, { recursive: true });
  const oldDir = join(root, 'upload-old');
  const freshDir = join(root, 'upload-fresh');
  mkdirSync(oldDir);
  mkdirSync(freshDir);
  mkdirSync(join(root, 'keep-me'));
  writeFileSync(join(oldDir, 'a.bin'), 'a'.repeat(80));
  writeFileSync(join(freshDir, 'b.bin'), 'b'.repeat(20));
  const now = Date.now();
  const oldTime = new Date(now - 2 * 3600 * 1000);
  utimesSync(oldDir, oldTime, oldTime);
  const maxAge = 3600 * 1000;

  const usage = stageUsage(root, maxAge, now);
  assert.deepEqual(usage, { root, uploads: 2, bytes: 100, staleUploads: 1, staleBytes: 80 });

  const dry = cleanupStage(root, maxAge, { nowMs: now, dryRun: true });
  assert.deepEqual(dry, { removed: [oldDir], freedBytes: 80 });
  assert.equal(existsSync(oldDir), true);

  const real = cleanupStage(root, maxAge, { nowMs: now });
  assert.deepEqual(real, { removed: [oldDir], freedBytes: 80 });
  assert.equal(existsSync(oldDir), false);
  assert.equal(existsSync(freshDir), true);
  assert.equal(existsSync(join(root, 'keep-me')), true);

  assert.deepEqual(stageUsage(join(dir, 'missing'), maxAge, now), {
    root: join(dir, 'missing'), uploads: 0, bytes: 0, staleUploads: 0, staleBytes: 0,
  });
});

test('GET /api/diagnostics serves the doctor report', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-ops-api-'));
  t.after(() => cleanupDir(dir));
  const dbPath = join(dir, 'venatic.db');
  const db = openDb(dbPath);
  createDataset(db, 'acme', 'ev1', 'events');
  db.close();

  const srv = await startServe({ db: dbPath, port: 0, schedulerMs: 0 });
  t.after(() => srv.close());
  const res = await fetch(`${srv.url}/api/diagnostics`);
  assert.equal(res.status, 200);
  const body = await res.json() as {
    schemaVersion: number; integrity: string; integrityOk: boolean; counts: { datasets: number };
    models: unknown[]; disk: { databaseBytes: number }; staging: { root: string };
  };
  assert.equal(body.schemaVersion, SCHEMA_VERSION);
  assert.equal(body.integrity, 'ok');
  assert.equal(body.integrityOk, true);
  assert.equal(body.counts.datasets, 1);
  assert.equal(body.models.length, 3);
  assert.ok(body.disk.databaseBytes > 0);
  assert.ok(typeof body.staging.root === 'string');
});
