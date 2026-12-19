import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import { recordActivity, listActivityPage } from '../activity.js';
import { ingestCsvDataset } from '../ingest.js';
import { ingestPrefixDataset } from '../prefixes.js';
import { huntPayload } from '../huntpayload.js';
import { handleImport } from '../jobops.js';
import { saveSchedule, runSchedule, recordScheduleFailure } from '../schedules.js';
import { startServe } from '../web/server.js';

const root = join(import.meta.dirname, '..', '..');

function makeFixture(prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const dbPath = join(dir, 'activity.db');
  const db = openDb(dbPath);
  return { dir, dbPath, db };
}

function cleanup(dir: string, db?: ReturnType<typeof openDb>) {
  try { db?.close(); } catch { /* already closed */ }
  rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
}

function seedEvents(db: ReturnType<typeof openDb>, tenant: string, label: string): void {
  const ds = createDataset(db, tenant, label, 'events');
  const ew = new EventWriter(db, ds.id);
  const start = Date.parse('2026-10-31T10:00:00Z');
  for (let i = 0; i < 45; i++) {
    ew.add({ ts: start + i * 60000, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
  }
  ew.flush();
  refreshRowCount(db, ds.id);
}

test('activity journal records, filters, pages and trims per tenant', () => {
  const { dir, db } = makeFixture('th-activity-');
  try {
    for (let i = 0; i < 5; i++) {
      recordActivity(db, { tenant: 'acme', kind: 'import', name: `import-${i}`, status: 'ok', startedAtMs: Date.now(), durationMs: 10 + i, rows: i, skipped: i % 2 });
    }
    recordActivity(db, { tenant: 'beta', kind: 'schedule', name: 'schedule #1 (beaconing)', status: 'error', startedAtMs: Date.now(), error: 'timed out' });
    const acme = listActivityPage(db, { tenant: 'acme', limit: 2, offset: 2 });
    assert.equal(acme.total, 5);
    assert.equal(acme.limit, 2);
    assert.equal(acme.offset, 2);
    assert.deepEqual(acme.items.map((i) => i.name), ['import-2', 'import-1']);
    assert.equal(acme.items[0].rows, 2);
    assert.equal(acme.items[0].skipped, 0);
    assert.equal(acme.items[1].skipped, 1);
    const beta = listActivityPage(db, { tenant: 'beta', kind: 'schedule' });
    assert.equal(beta.total, 1);
    assert.equal(beta.items[0].status, 'error');
    assert.equal(beta.items[0].error, 'timed out');
    assert.equal(beta.items[0].message, 'timed out');
    assert.equal(listActivityPage(db, { tenant: 'nobody' }).total, 0);
    assert.equal(listActivityPage(db, { tenant: 'acme', limit: 9999 }).limit, 100);
    assert.throws(() => listActivityPage(db, { kind: 'bogus' }), /kind must be one of/);
    // empty tenant is not recorded
    recordActivity(db, { tenant: '', kind: 'import', name: 'ignored', status: 'ok', startedAtMs: Date.now() });
    assert.equal(listActivityPage(db, {}).total, 6);
    // per-tenant retention keeps the newest 1000 rows
    for (let i = 0; i < 1001; i++) {
      recordActivity(db, { tenant: 'trim', kind: 'hunt', name: `n-${i}`, status: 'ok', startedAtMs: Date.now(), durationMs: 1 });
    }
    const trimmed = listActivityPage(db, { tenant: 'trim', limit: 1 });
    assert.equal(trimmed.total, 1000);
    assert.equal(trimmed.items[0].name, 'n-1000');
  } finally {
    cleanup(dir, db);
  }
});

test('imports expose skipped row counts (CSV empty host and invalid prefix)', async () => {
  const { dir, db } = makeFixture('th-activity-skip-');
  try {
    const csv = join(dir, 'hosts.csv');
    writeFileSync(csv, 'hostname,count\n,1\nalpha.test,2\n');
    const hosts = await ingestCsvDataset(db, { target: csv, tenant: 'acme', label: 'hosts-act' });
    assert.equal(hosts.rows, 1);
    assert.equal(hosts.skipped, 1);
    const prefixes = join(dir, 'prefixes.csv');
    writeFileSync(prefixes, 'prefix,label\nnot-a-prefix,dns\n00112233445566778899aabbccddeeff,dns\n');
    const pref = await ingestPrefixDataset(db, { target: prefixes, tenant: 'acme', label: 'pref-act' });
    assert.equal(pref.rows, 1);
    assert.equal(pref.skipped, 1);
  } finally {
    cleanup(dir, db);
  }
});

test('huntPayload records hunt duration, row count, dataset and failures', async () => {
  const { dir, dbPath, db } = makeFixture('th-activity-hunt-');
  try {
    seedEvents(db, 'acme', 'events-act');
    const q = new URLSearchParams({ hunt: 'beaconing', label: 'events-act', limit: '10' });
    const payload = await huntPayload(db, dbPath, 'acme', q);
    assert.ok(payload && typeof payload === 'object');
    const okRows = listActivityPage(db, { tenant: 'acme', kind: 'hunt' }).items;
    assert.equal(okRows.length, 1);
    assert.equal(okRows[0].name, 'beaconing');
    assert.equal(okRows[0].dataset, 'events-act');
    assert.equal(okRows[0].status, 'ok');
    assert.ok(okRows[0].durationMs >= 0);
    assert.notEqual(okRows[0].rows, null);
    await assert.rejects(huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'nope' })), /unknown hunt/);
    const failed = listActivityPage(db, { tenant: 'acme', kind: 'hunt' }).items[0];
    assert.equal(failed.status, 'error');
    assert.equal(failed.name, 'nope');
    assert.match(failed.error ?? '', /unknown hunt 'nope'/);
  } finally {
    cleanup(dir, db);
  }
});

test('handleImport records successful imports and failed paths', async () => {
  const { dir, db } = makeFixture('th-activity-import-');
  try {
    const csv = join(dir, 'hosts.csv');
    writeFileSync(csv, 'hostname,count\n,1\nalpha.test,2\n');
    const ok = await handleImport(db, { tenant: 'acme', path: csv, label: 'handled-csv' });
    assert.equal(ok.ok, true);
    const okRow = listActivityPage(db, { tenant: 'acme', kind: 'import' }).items[0];
    assert.equal(okRow.name, 'dns-csv');
    assert.equal(okRow.dataset, 'handled-csv');
    assert.equal(okRow.status, 'ok');
    assert.equal(okRow.rows, 1);
    assert.equal(okRow.skipped, 1);
    assert.match(okRow.message, /imported 1 unique hostnames/);
    await assert.rejects(handleImport(db, { tenant: 'acme', path: join(dir, 'missing.csv') }), /path not found/);
    const failRow = listActivityPage(db, { tenant: 'acme', kind: 'import' }).items[0];
    assert.equal(failRow.status, 'error');
    assert.match(failRow.error ?? '', /path not found/);
  } finally {
    cleanup(dir, db);
  }
});

test('schedule runs and externally failed schedules record outcomes', async () => {
  const { dir, dbPath, db } = makeFixture('th-activity-sched-');
  try {
    seedEvents(db, 'acme', 'events-act');
    const s = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'events-act', everyMinutes: 60 });
    const ok = await runSchedule(db, dbPath, s.id, 1_700_000_000_000);
    assert.equal(ok.ok, true);
    const okRow = listActivityPage(db, { tenant: 'acme', kind: 'schedule' }).items[0];
    assert.equal(okRow.name, `schedule #${s.id} (beaconing)`);
    assert.equal(okRow.status, 'ok');
    assert.equal(okRow.dataset, 'events-act');
    assert.equal(okRow.rows, ok.schedule.lastTotal);
    const bad = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'missing-label', everyMinutes: 60 });
    const failed = await runSchedule(db, dbPath, bad.id, 1_700_000_000_000);
    assert.equal(failed.ok, false);
    const badRow = listActivityPage(db, { tenant: 'acme', kind: 'schedule' }).items[0];
    assert.equal(badRow.status, 'error');
    assert.match(badRow.error ?? '', /no dataset 'missing-label'/);
    assert.equal(recordScheduleFailure(db, 'acme', bad.id, new Date(1_700_000_060_000).toISOString(), 'cancelled by operator'), true);
    const cancelRow = listActivityPage(db, { tenant: 'acme', kind: 'schedule' }).items[0];
    assert.equal(cancelRow.status, 'error');
    assert.match(cancelRow.error ?? '', /cancelled by operator/);
    assert.equal(cancelRow.rows, null);
  } finally {
    cleanup(dir, db);
  }
});

test('GET /api/activity serves the local journal and validates paging', async () => {
  const { dir, dbPath, db } = makeFixture('th-activity-api-');
  recordActivity(db, { tenant: 'acme', kind: 'import', name: 'dns-csv', dataset: 'hosts', status: 'ok', startedAtMs: Date.now(), rows: 3, skipped: 1, message: 'imported' });
  recordActivity(db, { tenant: 'beta', kind: 'hunt', name: 'beaconing', status: 'ok', startedAtMs: Date.now(), rows: 0 });
  db.close();
  const srv = await startServe({ db: dbPath, port: 0, open: false });
  try {
    const res = await fetch(`${srv.url}/api/activity?tenant=acme&limit=5`);
    assert.equal(res.status, 200);
    const body = await res.json() as { total: number; limit: number; offset: number; items: Array<{ name: string; rows: number; skipped: number }> };
    assert.equal(body.total, 1);
    assert.equal(body.limit, 5);
    assert.equal(body.offset, 0);
    assert.equal(body.items[0].name, 'dns-csv');
    assert.equal(body.items[0].rows, 3);
    assert.equal(body.items[0].skipped, 1);
    const filtered = await (await fetch(`${srv.url}/api/activity?kind=hunt`)).json() as { total: number; items: Array<{ tenant: string }> };
    assert.equal(filtered.total, 1);
    assert.equal(filtered.items[0].tenant, 'beta');
    const bad = await fetch(`${srv.url}/api/activity?tenant=acme&offset=-1`);
    assert.equal(bad.status, 400);
    const badBody = await bad.json() as { error?: string };
    assert.match(badBody.error ?? '', /offset must be a non-negative integer/);
    const badKind = await fetch(`${srv.url}/api/activity?kind=nope`);
    assert.equal(badKind.status, 400);
  } finally {
    srv.close();
    cleanup(dir);
  }
});

test('CLI import and hunt record local activity', () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-activity-cli-'));
  const dbPath = join(dir, 'cli.db');
  const dirDb = openDb(dbPath);
  try {
    seedEvents(dirDb, 'acme', 'events-act');
  } finally {
    dirDb.close();
  }
  try {
    const csv = join(dir, 'hosts.csv');
    writeFileSync(csv, 'hostname,count\n,1\nalpha.test,2\n');
    execFileSync(process.execPath, ['--import', 'tsx', join(root, 'src', 'index.ts'), 'import', csv, '-t', 'acme', '--db', dbPath], { cwd: root, encoding: 'utf8' });
    execFileSync(process.execPath, ['--import', 'tsx', join(root, 'src', 'index.ts'), 'hunt', 'beaconing', '-t', 'acme', '-l', 'events-act', '--json', '--db', dbPath], { cwd: root, encoding: 'utf8' });
    const db = openDb(dbPath);
    try {
      const imports = listActivityPage(db, { tenant: 'acme', kind: 'import' });
      assert.equal(imports.total, 1);
      assert.equal(imports.items[0].name, 'dns-csv');
      assert.equal(imports.items[0].status, 'ok');
      assert.equal(imports.items[0].skipped, 1);
      const hunts = listActivityPage(db, { tenant: 'acme', kind: 'hunt' });
      assert.equal(hunts.total, 1);
      assert.equal(hunts.items[0].name, 'beaconing');
      assert.equal(hunts.items[0].status, 'ok');
    } finally {
      db.close();
    }
  } finally {
    cleanup(dir);
  }
});
