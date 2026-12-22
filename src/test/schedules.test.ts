import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import {
  listSchedules,
  saveSchedule,
  removeSchedule,
  isScheduleDue,
  runSchedule,
  runDueSchedules,
  enqueueDueSchedules,
  listScheduleRuns,
} from '../schedules.js';
import { startServe } from '../web/server.js';

function makeFixture() {
  const dir = mkdtempSync(join(tmpdir(), 'th-sched-'));
  const dbPath = join(dir, 'sched.db');
  const db = openDb(dbPath);
  const ds = createDataset(db, 'acme', 'zeek-test', 'events');
  const ew = new EventWriter(db, ds.id);
  const start = Date.parse('2026-10-31T10:00:00Z');
  for (let i = 0; i < 45; i++) {
    ew.add({ ts: start + i * 60000 + (i % 2) * 500, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
  }
  ew.flush();
  refreshRowCount(db, ds.id);
  return { dir, dbPath, db };
}

function cleanup(dir: string, db: ReturnType<typeof openDb>) {
  try { db.close(); } catch { /* already closed by server */ }
  rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
}

test('schedules: save validates, upserts and stays tenant-scoped', () => {
  const { dir, db } = makeFixture();
  try {
    const s = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'zeek-test', everyMinutes: 60 });
    assert.equal(s.hunt, 'beaconing');
    assert.equal(s.label, 'zeek-test');
    assert.equal(s.everyMinutes, 60);
    assert.equal(s.enabled, true);
    assert.equal(s.lastRunAt, null);
    assert.ok(s.id > 0);
    assert.ok(s.createdAt);

    const upd = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'zeek-test', everyMinutes: 15 });
    assert.equal(upd.id, s.id);
    assert.equal(upd.everyMinutes, 15);
    assert.equal(listSchedules(db, 'acme').length, 1);
    assert.deepEqual(listSchedules(db, 'other'), []);

    assert.throws(() => saveSchedule(db, '   ', { hunt: 'beaconing', everyMinutes: 60 }), /tenant is required/);
    assert.throws(() => saveSchedule(db, 'acme', { hunt: 'nope', everyMinutes: 60 }), /unknown hunt/);
    assert.throws(() => saveSchedule(db, 'acme', { hunt: 'beaconing', everyMinutes: 0 }), /between 1 and 10080/);
    assert.throws(() => saveSchedule(db, 'acme', { hunt: 'beaconing', everyMinutes: 10081 }), /between 1 and 10080/);
    assert.throws(() => saveSchedule(db, 'acme', { hunt: 'beaconing', everyMinutes: 1.5 }), /whole number/);
    assert.throws(() => saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'x'.repeat(101), everyMinutes: 60 }), /at most 100 characters/);

    assert.equal(removeSchedule(db, 'other', s.id), false);
    assert.equal(removeSchedule(db, 'acme', s.id), true);
    assert.equal(removeSchedule(db, 'acme', s.id), false);
  } finally { cleanup(dir, db); }
});

test('isScheduleDue honors cadence, last run and enabled flag', () => {
  const { dir, db } = makeFixture();
  try {
    const s = saveSchedule(db, 'acme', { hunt: 'beaconing', everyMinutes: 30 });
    assert.equal(isScheduleDue(s, Date.now()), true);
    assert.equal(isScheduleDue({ ...s, lastRunAt: new Date(1000).toISOString() }, 1000 + 30 * 60000 - 1), false);
    assert.equal(isScheduleDue({ ...s, lastRunAt: new Date(1000).toISOString() }, 1000 + 30 * 60000), true);
    assert.equal(isScheduleDue({ ...s, enabled: false }, 1e15), false);
  } finally { cleanup(dir, db); }
});

test('runSchedule runs the hunt, records result and stores failures on the row', async () => {
  const { dir, dbPath, db } = makeFixture();
  try {
    const ok = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'zeek-test', everyMinutes: 60 });
    const res = await runSchedule(db, dbPath, ok.id, 1_700_000_000_000);
    assert.equal(res.ok, true);
    assert.equal(res.schedule.lastStatus, 'ok');
    assert.equal(res.schedule.lastDataset, 'zeek-test');
    assert.ok((res.schedule.lastTotal ?? 0) > 0);
    assert.match(res.schedule.lastMessage ?? '', /finding/);
    assert.equal(res.schedule.lastRunAt, new Date(1_700_000_000_000).toISOString());

    const okRuns = listScheduleRuns(db, 'acme', ok.id);
    assert.equal(okRuns.length, 1);
    assert.equal(okRuns[0].scheduleId, ok.id);
    assert.equal(okRuns[0].status, 'ok');
    assert.equal(okRuns[0].dataset, 'zeek-test');
    assert.equal(okRuns[0].total, res.schedule.lastTotal);
    assert.equal(okRuns[0].runAt, res.schedule.lastRunAt);
    assert.match(okRuns[0].message, /finding/);
    assert.deepEqual(listScheduleRuns(db, 'other', ok.id), []);

    const bad = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'missing-label', everyMinutes: 60 });
    const fail = await runSchedule(db, dbPath, bad.id, 1_700_000_000_000);
    assert.equal(fail.ok, false);
    assert.equal(fail.schedule.lastStatus, 'error');
    assert.match(fail.schedule.lastMessage ?? '', /no dataset 'missing-label'/);
    assert.equal(fail.schedule.lastTotal, null);
    const badRuns = listScheduleRuns(db, 'acme', bad.id);
    assert.equal(badRuns.length, 1);
    assert.equal(badRuns[0].status, 'error');
    assert.equal(badRuns[0].total, null);
    assert.match(badRuns[0].message, /no dataset 'missing-label'/);

    const due = saveSchedule(db, 'acme', { hunt: 'beaconing', label: '', everyMinutes: 60 });
    const first = await runDueSchedules(db, dbPath, { tenant: 'acme', nowMs: 1_700_000_000_000 });
    assert.ok(first.some((r) => r.schedule.id === due.id));
    assert.ok(!first.some((r) => r.schedule.id === ok.id), 'already run inside its interval');
    assert.ok(!first.some((r) => r.schedule.id === bad.id), 'failed run also counts as last run');

    const later = 1_700_000_000_000 + 60 * 60_000 + 1;
    const dueNow = await runDueSchedules(db, dbPath, { tenant: 'acme', nowMs: later });
    const again = dueNow.find((r) => r.schedule.id === due.id);
    assert.ok(again && again.schedule.lastRunAt === new Date(later).toISOString());
    const dueRuns = listScheduleRuns(db, 'acme', due.id);
    assert.equal(dueRuns.length, 2);
    assert.equal(dueRuns[0].runAt, new Date(later).toISOString());
    assert.equal(listScheduleRuns(db, 'acme', due.id, 1).length, 1);

    const otherTenant = await runDueSchedules(db, dbPath, { tenant: 'other', nowMs: later + 120_000 });
    assert.deepEqual(otherTenant, []);

    assert.equal(removeSchedule(db, 'acme', ok.id), true);
    assert.deepEqual(listScheduleRuns(db, 'acme', ok.id), []);
  } finally { cleanup(dir, db); }
});

test('schedule API routes create, list, run and remove; timer runs due schedules', async () => {
  const { dir, dbPath, db } = makeFixture();
  let server: Awaited<ReturnType<typeof startServe>> | undefined;
  let timerServer: Awaited<ReturnType<typeof startServe>> | undefined;
  try {
    server = await startServe({ db: dbPath, port: 0, open: false, schedulerMs: 0 });
    const base = `http://127.0.0.1:${server.port}`;
    const post = async (path: string, body: unknown) => {
      const res = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      return { status: res.status, body: await res.json() as any };
    };
    assert.equal((await post('/api/schedules', { hunt: 'beaconing', everyMinutes: 60 })).status, 400);
    assert.equal((await post('/api/schedules', { tenant: 'acme', hunt: 'nope', everyMinutes: 60 })).status, 400);
    const created = await post('/api/schedules', { tenant: 'acme', hunt: 'beaconing', label: 'zeek-test', everyMinutes: 60 });
    assert.equal(created.status, 200);
    assert.equal(created.body.ok, true);
    const id = created.body.schedule.id as number;

    const listed = await (await fetch(`${base}/api/schedules?tenant=acme`)).json() as any;
    assert.equal(listed.length, 1);
    assert.equal(listed[0].id, id);

    const ran = await post('/api/schedules/run', { tenant: 'acme', id });
    assert.equal(ran.status, 202);
    assert.equal(ran.body.ok, true);
    const runJob = ran.body.job;
    assert.equal(runJob.kind, 'schedule');
    let finished: any = runJob;
    const runDeadline = Date.now() + 30000;
    while (finished.status === 'queued' || finished.status === 'running') {
      if (Date.now() > runDeadline) throw new Error('schedule job timed out');
      await new Promise((r) => setTimeout(r, 40));
      finished = await (await fetch(`${base}/api/job?tenant=acme&id=${runJob.id}`)).json() as any;
    }
    assert.equal(finished.status, 'ok', finished.error);

    const historyRes = await fetch(`${base}/api/schedule-runs?tenant=acme&scheduleId=${id}`);
    assert.equal(historyRes.status, 200);
    const page = await historyRes.json() as any;
    const history = page.rows as any[];
    assert.equal(history.length, 1);
    assert.equal(history[0].scheduleId, id);
    assert.equal(history[0].status, 'ok');
    assert.equal(history[0].dataset, 'zeek-test');
    assert.ok(history[0].total > 0);
    assert.equal(page.total, 1);
    assert.equal(page.limit, 20);
    assert.equal(page.offset, 0);
    const secondPage = await (await fetch(`${base}/api/schedule-runs?tenant=acme&scheduleId=${id}&limit=1&offset=1`)).json() as any;
    assert.equal(secondPage.total, 1);
    assert.equal(secondPage.offset, 1);
    assert.deepEqual(secondPage.rows, []);
    assert.equal((await fetch(`${base}/api/schedule-runs`)).status, 400);
    assert.equal((await fetch(`${base}/api/schedule-runs?tenant=acme&scheduleId=abc`)).status, 400);
    assert.equal((await fetch(`${base}/api/schedule-runs?tenant=acme&limit=nope`)).status, 400);
    assert.equal((await fetch(`${base}/api/schedule-runs?tenant=acme&offset=abc`)).status, 400);
    assert.equal((await fetch(`${base}/api/schedule-runs?tenant=acme&offset=-1`)).status, 400);
    assert.deepEqual(await (await fetch(`${base}/api/schedule-runs?tenant=acme&scheduleId=99999`)).json(), { rows: [], total: 0, limit: 20, offset: 0 });
    assert.deepEqual(await (await fetch(`${base}/api/schedule-runs?tenant=other`)).json(), { rows: [], total: 0, limit: 20, offset: 0 });

    const del = await post('/api/schedules/delete', { tenant: 'acme', id });
    assert.equal(del.status, 200);
    const after = await (await fetch(`${base}/api/schedules?tenant=acme`)).json() as any[];
    assert.ok(!after.some((r) => r.id === id));
    assert.deepEqual(await (await fetch(`${base}/api/schedule-runs?tenant=acme&scheduleId=${id}`)).json(), { rows: [], total: 0, limit: 20, offset: 0 });
    assert.equal((await post('/api/schedules/delete', { tenant: 'acme', id })).status, 400);
    assert.equal((await post('/api/schedules/run', { tenant: 'acme', id })).status, 400);

    // timer runs on its own server so it cannot race the manual-run history assertions above
    server.close();
    server = undefined;
    timerServer = await startServe({ db: dbPath, port: 0, open: false, schedulerMs: 40 });
    const timerBase = `http://127.0.0.1:${timerServer.port}`;
    const second = await (await fetch(`${timerBase}/api/schedules`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tenant: 'acme', hunt: 'beaconing', label: '', everyMinutes: 60 }),
    })).json() as any;
    const secondId = second.schedule.id as number;
    const deadline = Date.now() + 10000;
    let auto: any = null;
    while (Date.now() < deadline) {
      const rows = await (await fetch(`${timerBase}/api/schedules?tenant=acme`)).json() as any[];
      auto = rows.find((r) => r.id === secondId);
      if (auto?.lastRunAt) break;
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.ok(auto?.lastRunAt, 'timer should run the due schedule');
    assert.equal(auto.lastStatus, 'ok');
    const secondRuns = await (await fetch(`${timerBase}/api/schedule-runs?tenant=acme&scheduleId=${secondId}`)).json() as any;
    assert.equal(secondRuns.rows.length, 1);
    assert.equal(secondRuns.rows[0].status, 'ok');
  } finally {
    server?.close();
    timerServer?.close();
    cleanup(dir, db);
  }
});

test('enqueueDueSchedules catches up all due schedules, orders by next due, and isolates failures', () => {
  const { dir, db } = makeFixture();
  try {
    const now = Date.parse('2026-12-01T12:00:00Z');
    saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'warmup', everyMinutes: 60 });
    assert.equal(enqueueDueSchedules(db, { nowMs: now }).length, 1); // creates the jobs table and parks the warmup schedule
    const first = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'zeek-test', everyMinutes: 60 });
    const second = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'zeek-test-2', everyMinutes: 60 });
    db.prepare('UPDATE hunt_schedules SET last_run_at = ? WHERE id = ?').run(new Date(now - 90 * 60_000).toISOString(), first.id);
    db.prepare('UPDATE hunt_schedules SET last_run_at = ? WHERE id = ?').run(new Date(now - 120 * 60_000).toISOString(), second.id);
    db.exec(`CREATE TRIGGER fail_first_schedule BEFORE INSERT ON jobs WHEN NEW.kind = 'schedule' AND NEW.ref_id = ${first.id} BEGIN SELECT RAISE(ABORT, 'boom'); END`);

    const jobs = enqueueDueSchedules(db, { nowMs: now });
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].refId, second.id);
    db.exec('DROP TRIGGER fail_first_schedule');

    const retry = enqueueDueSchedules(db, { nowMs: now });
    assert.equal(retry.length, 1);
    assert.equal(retry[0].refId, first.id);
    assert.equal(enqueueDueSchedules(db, { nowMs: now }).length, 0);
  } finally { cleanup(dir, db); }
});

test('enqueueDueSchedules caps one tick at 50 jobs and preserves due order', () => {
  const { dir, db } = makeFixture();
  try {
    const now = Date.parse('2026-12-01T12:00:00Z');
    const made: { id: number; due: number }[] = [];
    for (let i = 0; i < 52; i++) {
      const s = saveSchedule(db, 'acme', { hunt: 'beaconing', label: `zeek-test-${i}`, everyMinutes: 60 });
      const due = now - (i + 1) * 60_000;
      db.prepare('UPDATE hunt_schedules SET last_run_at = ? WHERE id = ?').run(new Date(due - 60 * 60_000).toISOString(), s.id);
      made.push({ id: s.id, due });
    }
    const jobs = enqueueDueSchedules(db, { nowMs: now });
    assert.equal(jobs.length, 50);
    assert.deepEqual(jobs.slice(0, 3).map((j) => j.refId), [made[51].id, made[50].id, made[49].id]);
    const next = enqueueDueSchedules(db, { nowMs: now });
    assert.equal(next.length, 2);
    assert.deepEqual(next.map((j) => j.refId), [made[1].id, made[0].id]);
  } finally { cleanup(dir, db); }
});

test('schedule run history is pruned to the most recent 50 runs per schedule', async () => {
  const { dir, dbPath, db } = makeFixture();
  try {
    const s = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'missing-label', everyMinutes: 60 });
    for (let i = 0; i < 55; i++) await runSchedule(db, dbPath, s.id, 1_700_000_000_000 + i);
    const runs = listScheduleRuns(db, 'acme', s.id, 100);
    assert.equal(runs.length, 50);
    assert.equal(runs[0].runAt, new Date(1_700_000_000_000 + 54).toISOString());
    assert.equal(runs[49].runAt, new Date(1_700_000_000_000 + 5).toISOString());
  } finally { cleanup(dir, db); }
});
