// Server-side job dispatcher: picks queued jobs from the DB, spawns one worker
// child per job, enforces timeouts, and settles crashes/cancellations honestly.
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { DatabaseSync } from 'node:sqlite';
import {
  claimNextQueuedJob, failRunningJob, getJobById, recoverJobs, setJobWorkerPid, type Job,
} from './jobs.js';
import { recordScheduleFailure } from './schedules.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const POLL_MS = 100;
const MAX_ACTIVE = 1;

export interface JobManager {
  /** recover interrupted jobs, start polling and dispatch queued work; returns the jobs marked interrupted */
  start(): Job[];
  stop(): void;
  /** kill the active child for a job that was already marked cancelled in the DB */
  kill(jobId: number): boolean;
  activeIds(): number[];
}

function workerCommand(): { command: string; args: string[] } {
  const ts = join(HERE, 'jobworker.ts');
  if (existsSync(ts)) {
    let loader = 'tsx';
    try { loader = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href; } catch { /* fall back to package resolution */ }
    return { command: process.execPath, args: ['--import', loader, ts] };
  }
  return { command: process.execPath, args: [join(HERE, 'jobworker.js')] };
}

export function createJobManager(db: DatabaseSync, dbPath: string): JobManager {
  interface Active { child: ChildProcess; timer: NodeJS.Timeout; job: Job }
  const active = new Map<number, Active>();
  let pollTimer: NodeJS.Timeout | undefined;

  const scheduleFailure = (job: Job, message: string): void => {
    if (job.kind !== 'schedule') return;
    const scheduleId = Number(job.payload.scheduleId);
    if (!Number.isInteger(scheduleId) || scheduleId <= 0) return;
    try { recordScheduleFailure(db, job.tenant, scheduleId, new Date().toISOString(), message); } catch { /* best-effort bookkeeping */ }
  };

  const dispatch = (): void => {
    while (active.size < MAX_ACTIVE) {
      const job = claimNextQueuedJob(db);
      if (!job) return;
      spawnJob(job);
    }
  };

  const spawnJob = (job: Job): void => {
    const { command, args } = workerCommand();
    let child: ChildProcess;
    try {
      child = spawn(command, args, {
        env: { ...process.env, VENATIC_JOB_DB: dbPath, VENATIC_JOB_ID: String(job.id) },
        stdio: ['ignore', 'ignore', 'pipe'],
        windowsHide: true,
      });
    } catch (err) {
      const msg = `worker failed to start: ${err instanceof Error ? err.message : String(err)}`;
      if (failRunningJob(db, job.id, 'error', msg)) scheduleFailure(job, msg);
      return;
    }
    let stderr = '';
    child.stderr?.on('data', (d: Buffer | string) => { stderr = (stderr + String(d)).slice(-2000); });
    const timer = setTimeout(() => {
      if (!active.has(job.id)) return;
      const msg = `timed out after ${Math.round(job.timeoutMs / 1000)}s`;
      if (failRunningJob(db, job.id, 'timeout', msg)) scheduleFailure(job, msg);
      try { child.kill(); } catch { /* already gone */ }
    }, job.timeoutMs);
    timer.unref?.();
    active.set(job.id, { child, timer, job });
    if (child.pid) {
      try { setJobWorkerPid(db, job.id, child.pid); } catch { /* pid is diagnostic only */ }
    }
    child.on('error', (err) => {
      if (!active.has(job.id)) return;
      clearTimeout(timer);
      active.delete(job.id);
      const msg = `worker failed: ${err.message}`;
      if (failRunningJob(db, job.id, 'error', msg)) scheduleFailure(job, msg);
      try { dispatch(); } catch { /* next poll retries */ }
    });
    child.on('exit', (code, signal) => {
      if (!active.has(job.id)) return;
      clearTimeout(timer);
      active.delete(job.id);
      const latest = getJobById(db, job.id);
      if (latest?.status === 'running') {
        const detail = stderr.trim();
        const msg = `worker exited before reporting result (${signal ? `signal ${signal}` : `code ${code}`})${detail ? `: ${detail}` : ''}`;
        if (failRunningJob(db, job.id, 'error', msg)) scheduleFailure(job, msg);
      }
      try { dispatch(); } catch { /* next poll retries */ }
    });
  };

  return {
    start(): Job[] {
      const interrupted = recoverJobs(db);
      for (const job of interrupted) {
        scheduleFailure(job, 'interrupted by server restart while running; retry when ready');
      }
      try { dispatch(); } catch { /* next poll retries */ }
      pollTimer = setInterval(() => {
        try { dispatch(); } catch { /* transient DB errors must not kill the server */ }
      }, POLL_MS);
      pollTimer.unref?.();
      return interrupted;
    },
    stop(): void {
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = undefined;
      for (const [id, entry] of active) {
        clearTimeout(entry.timer);
        const msg = 'server stopped while job was running';
        try {
          if (failRunningJob(db, id, 'error', msg)) scheduleFailure(entry.job, msg);
        } catch { /* DB may already be closing */ }
        try { entry.child.kill(); } catch { /* already exited */ }
      }
      active.clear();
    },
    kill(jobId: number): boolean {
      const entry = active.get(jobId);
      if (!entry) return false;
      clearTimeout(entry.timer);
      try { entry.child.kill(); } catch { /* already exited */ }
      return true;
    },
    activeIds(): number[] {
      return [...active.keys()];
    },
  };
}
