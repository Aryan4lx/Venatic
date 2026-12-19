import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import {
  enqueueJob, getJob, getJobById, listJobs, cancelJob, retryJob, recoverJobs, claimNextQueuedJob,
} from '../jobs.js';
import { saveSchedule, enqueueDueSchedules } from '../schedules.js';
import { createJobManager } from '../jobmanager.js';
import { executeJob } from '../jobops.js';
import { startServe } from '../web/server.js';

function makeFixture(hosts = 64) {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-jobs-'));
  const dbPath = join(dir, 'jobs.db');
  const db = openDb(dbPath);
  const ds = createDataset(db, 'acme', 'zeek-test', 'events');
  const ew = new EventWriter(db, ds.id);
  const start = Date.parse('2026-10-31T10:00:00Z');
  for (let h = 1; h <= hosts; h++) {
    for (let i = 0; i < 5; i++) {
      ew.add({
        ts: start + h * 1000 + i * 1000,
        src_ip: `10.0.0.${h}`,
        dst_ip: '203.0.113.66',
        dst_port: 443,
        proto: 'tcp',
        duration_ms: 100 + h + i * 3,
        bytes_sent: 500 + h * 7 + i,
        bytes_recv: 5000 + h * 11 + i * 5,
      });
    }
  }
  ew.flush();
  refreshRowCount(db, ds.id);
  return { dir, dbPath, db };
}

function cleanup(dir: string, db?: ReturnType<typeof openDb>) {
  try { db?.close(); } catch { /* already closed by server */ }
  rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
}

async function waitJob(url: string, tenant: string, id: number, terminal = true, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await fetch(`${url}/api/job?tenant=${encodeURIComponent(tenant)}&id=${id}`);
    assert.equal(res.status, 200);
    const job = await res.json() as any;
    if (!terminal || (job.status !== 'queued' && job.status !== 'running')) return job;
    if (Date.now() > deadline) throw new Error(`job #${id} timed out waiting for ${terminal ? 'completion' : 'active state'}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

test('jobs store: queue summary, cancel, retry and recovery transitions', () => {
  const { dir, db } = makeFixture(4);
  try {
    const queued = enqueueJob(db, { tenant: 'acme', kind: 'import', payload: { path: 'missing' }, message: 'queued import' });
    assert.equal(queued.status, 'queued');
    assert.equal(queued.progress, 0);
    assert.equal(queued.attempts, 0);
    const summaries = listJobs(db, 'acme');
    assert.equal(summaries.length, 1);
    assert.equal('payload' in summaries[0], false);
    assert.equal('result' in summaries[0], false);
    assert.deepEqual(listJobs(db, 'other'), []);

    assert.throws(() => cancelJob(db, 'other', queued.id), /no job/);
    const cancelled = cancelJob(db, 'acme', queued.id);
    assert.equal(cancelled.wasRunning, false);
    assert.equal(cancelled.job.status, 'cancelled');
    assert.throws(() => cancelJob(db, 'acme', queued.id), /not queued or running/);

    const retried = retryJob(db, 'acme', queued.id);
    assert.equal(retried.status, 'queued');
    assert.equal(retried.attempts, 0);

    const claimed = claimNextQueuedJob(db);
    assert.equal(claimed?.id, queued.id);
    assert.equal(claimed?.status, 'running');
    assert.equal(claimed?.attempts, 1);
    assert.throws(() => retryJob(db, 'acme', queued.id), /only failed, timed-out or cancelled/);

    const second = enqueueJob(db, { tenant: 'acme', kind: 'import', payload: { path: 'missing' }, message: 'second' });
    const interrupted = recoverJobs(db);
    assert.deepEqual(interrupted.map((j) => j.id), [queued.id]);
    const recovered = getJobById(db, queued.id);
    assert.equal(recovered?.status, 'error');
    assert.match(recovered?.message ?? '', /interrupted by server restart/);
    assert.equal(getJobById(db, second.id)?.status, 'queued', 'queued work survives restart');
    assert.equal(getJob(db, 'other', queued.id), undefined);
  } finally { cleanup(dir, db); }
});

test('job manager: timeout settles honestly and start recovers interrupted jobs', async () => {
  const { dir, dbPath, db } = makeFixture(40);
  const manager = createJobManager(db, dbPath);
  try {
    const slow = enqueueJob(db, {
      tenant: 'acme', kind: 'ml_train', payload: { tenant: 'acme', label: 'zeek-test', epochs: 500 }, timeoutMs: 80,
    });
    assert.throws(() => enqueueJob(db, { tenant: 'acme', kind: 'ml_train', timeoutMs: 0 }), /timeoutMs/);
    manager.start();
    const deadline = Date.now() + 10000;
    let timedOut: any;
    for (;;) {
      timedOut = getJobById(db, slow.id);
      if (timedOut && timedOut.status !== 'queued' && timedOut.status !== 'running') break;
      assert.ok(Date.now() < deadline, `job #${slow.id} did not settle; status=${timedOut?.status}`);
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(timedOut.status, 'timeout');
    assert.match(timedOut.error ?? '', /timed out after/);

    manager.stop();
    const interrupted = enqueueJob(db, { tenant: 'acme', kind: 'import', payload: { tenant: 'acme', path: 'missing' } });
    claimNextQueuedJob(db);
    const resumed = enqueueJob(db, { tenant: 'acme', kind: 'import', payload: { tenant: 'acme', path: join(dir, 'does-not-exist.log') } });
    const second = createJobManager(db, dbPath);
    try {
      const recovered = second.start();
      assert.ok(recovered.some((j) => j.id === interrupted.id));
      const row = getJobById(db, interrupted.id);
      assert.equal(row?.status, 'error');
      assert.match(row?.message ?? '', /interrupted by server restart/);
      const resumedStatus = getJobById(db, resumed.id)?.status;
      assert.ok(resumedStatus === 'queued' || resumedStatus === 'running', `resumed job was ${resumedStatus}`);
    } finally { second.stop(); }
  } finally {
    manager.stop();
    cleanup(dir, db);
  }
});

test('job execution reports epoch progress through the progress callback', async () => {
  const { dir, dbPath, db } = makeFixture(32);
  try {
    const queued = enqueueJob(db, {
      tenant: 'acme', kind: 'ml_train', payload: { tenant: 'acme', label: 'zeek-test', epochs: 2 },
    });
    const job = getJobById(db, queued.id);
    assert.ok(job);
    const seen: Array<{ progress: number; message?: string }> = [];
    const result = await executeJob(db, dbPath, job, (progress, message) => seen.push({ progress, message }));
    assert.ok((result.hosts as number) >= 30);
    assert.ok(seen.some((s) => /epoch [12]\/2/.test(s.message ?? '')), 'training reports epoch progress');
    assert.ok(seen.some((s) => s.progress > 5 && s.progress <= 100), 'progress advances past the starting value');
  } finally { cleanup(dir, db); }
});

test('schedules: missed cadence catches up once through the job queue', () => {
  const { dir, db } = makeFixture(4);
  try {
    const s = saveSchedule(db, 'acme', { hunt: 'beaconing', label: 'zeek-test', everyMinutes: 5 });
    const now = Date.now();
    db.prepare('UPDATE hunt_schedules SET last_run_at = ? WHERE id = ?').run(new Date(now - 60 * 60000).toISOString(), s.id);
    const first = enqueueDueSchedules(db, { tenant: 'acme', nowMs: now });
    assert.equal(first.length, 1);
    assert.equal(first[0].kind, 'schedule');
    assert.equal(first[0].refId, s.id);
    assert.match(first[0].message, /^catch-up: schedule #/);
    assert.match(first[0].message, /due since/);
    assert.deepEqual(enqueueDueSchedules(db, { tenant: 'acme', nowMs: now + 1000 }), [], 'active job suppresses duplicate catch-up');
    assert.deepEqual(enqueueDueSchedules(db, { tenant: 'other', nowMs: now + 1000 }), []);
  } finally { cleanup(dir, db); }
});

test('HTTP jobs: long training does not block requests, can be cancelled and retried', async () => {
  const { dir, dbPath, db } = makeFixture(64);
  db.close();
  const srv = await startServe({ db: dbPath, port: 0, open: false, schedulerMs: 0 });
  try {
    const post = (path: string, body: unknown) => fetch(`${srv.url}${path}`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
    const submitted = await post('/api/ml-train', { tenant: 'acme', label: 'zeek-test', epochs: 500 });
    assert.equal(submitted.status, 202);
    const job = (await submitted.json() as any).job;
    assert.equal(job.kind, 'ml_train');

    const started = Date.now();
    const quick = await fetch(`${srv.url}/api/tenants`);
    assert.equal(quick.status, 200);
    assert.ok(Date.now() - started < 1000, 'HTTP stays responsive while the worker trains');

    const active = await waitJob(srv.url, 'acme', job.id, false);
    assert.ok(active.status === 'queued' || active.status === 'running');
    assert.ok(active.progress >= 0 && active.progress <= 100);
    const cancelRes = await post('/api/jobs/cancel', { tenant: 'acme', id: job.id });
    assert.equal(cancelRes.status, 200);
    const cancelled = await waitJob(srv.url, 'acme', job.id);
    assert.equal(cancelled.status, 'cancelled');
    assert.equal(cancelled.error, null);

    const retryRes = await post('/api/jobs/retry', { tenant: 'acme', id: job.id });
    assert.equal(retryRes.status, 200);
    assert.equal((await retryRes.json() as any).job.status, 'queued');
    const again = await waitJob(srv.url, 'acme', job.id, false);
    assert.ok(again.status === 'queued' || again.status === 'running');
    await post('/api/jobs/cancel', { tenant: 'acme', id: job.id });
    assert.equal((await waitJob(srv.url, 'acme', job.id)).status, 'cancelled');

    const bad = await post('/api/import', { tenant: 'acme', path: join(dir, 'nope.log') });
    assert.equal(bad.status, 202);
    const badJob = (await bad.json() as any).job;
    const failed = await waitJob(srv.url, 'acme', badJob.id);
    assert.equal(failed.status, 'error');
    assert.match(failed.error, /path not found/);
    assert.equal(failed.attempts, 1);
    const retryBad = await post('/api/jobs/retry', { tenant: 'acme', id: failed.id });
    assert.equal(retryBad.status, 200);
    const failedAgain = await waitJob(srv.url, 'acme', failed.id);
    assert.equal(failedAgain.status, 'error');
    assert.equal(failedAgain.attempts, 2);

    const page = await (await fetch(`${srv.url}/api/jobs?tenant=acme`)).json() as any;
    const list = page.rows as any[];
    assert.ok(list.some((j) => j.id === failed.id && j.status === 'error'));
    assert.equal('payload' in list[0], false);
    assert.equal(page.limit, 50);
    assert.equal(page.offset, 0);
    assert.ok(page.total >= list.length);
    const next = await (await fetch(`${srv.url}/api/jobs?tenant=acme&limit=1&offset=1`)).json() as any;
    assert.equal(next.total, page.total);
    assert.equal(next.limit, 1);
    assert.equal(next.offset, 1);
    assert.ok(next.rows.length <= 1);
    assert.equal((await fetch(`${srv.url}/api/jobs?tenant=acme&offset=abc`)).status, 400);
    assert.equal((await fetch(`${srv.url}/api/jobs?tenant=acme&offset=-1`)).status, 400);
    const missing = await fetch(`${srv.url}/api/job?tenant=acme&id=999999`);
    assert.equal(missing.status, 404);
  } finally {
    srv.close();
    cleanup(dir);
  }
});

test('server restart: interrupted jobs are reported honestly, queued jobs resume', async () => {
  const { dir, dbPath, db } = makeFixture(4);
  const interrupted = enqueueJob(db, {
    tenant: 'acme', kind: 'ml_train', payload: { tenant: 'acme', label: 'zeek-test', epochs: 60 },
  });
  claimNextQueuedJob(db);
  const queued = enqueueJob(db, { tenant: 'acme', kind: 'run_all', payload: { tenant: 'acme', label: 'zeek-test' } });
  db.close();
  const srv = await startServe({ db: dbPath, port: 0, open: false, schedulerMs: 0 });
  try {
    const dead = await waitJob(srv.url, 'acme', interrupted.id);
    assert.equal(dead.status, 'error');
    assert.match(dead.message, /interrupted by server restart/);
    const resumed = await waitJob(srv.url, 'acme', queued.id);
    assert.equal(resumed.status, 'ok', resumed.error);
    assert.ok(resumed.result && resumed.result.byHunt && typeof resumed.result.byHunt === 'object');
    const retried = await fetch(`${srv.url}/api/jobs/retry`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tenant: 'acme', id: interrupted.id }),
    });
    assert.equal(retried.status, 200);
    assert.equal((await retried.json() as any).job.status, 'queued');
  } finally {
    srv.close();
    cleanup(dir);
  }
});
