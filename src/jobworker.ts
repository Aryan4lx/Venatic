// Background job child process: claims nothing, only executes the job id the
// server handed it and reports progress/completion back through the jobs table.
import { openDb } from './store.js';
import { finishJob, getJobById, updateJobProgress } from './jobs.js';
import { executeJob } from './jobops.js';

async function main(): Promise<void> {
  const dbPath = process.env.VENATIC_JOB_DB;
  const jobId = Number(process.env.VENATIC_JOB_ID);
  if (!dbPath || !Number.isInteger(jobId) || jobId <= 0) {
    console.error('jobworker requires VENATIC_JOB_DB and VENATIC_JOB_ID');
    process.exit(2);
  }
  const db = openDb(dbPath);
  try {
    const job = getJobById(db, jobId);
    if (!job || job.status !== 'running') {
      process.exit(0);
    }
    const progress = (p: number, message?: string): void => {
      try { updateJobProgress(db, jobId, p, message); } catch { /* progress is best-effort */ }
    };
    try {
      const result = await executeJob(db, dbPath, job, progress);
      finishJob(db, jobId, 'ok', { result });
      process.exit(0);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(message);
      finishJob(db, jobId, 'error', { error: message });
      process.exit(1);
    }
  } finally {
    try { db.close(); } catch { /* already closing */ }
  }
}

void main();
