import type { DatabaseSync } from 'node:sqlite';
import type { Row } from './store.js';

export interface DenySpikeFinding {
  hunt: 'deny-spike';
  subject: string;
  src_ip: string;
  denies: number;
  distinctDsts: number;
  distinctPorts: number;
  samplePorts: number[];
  firstTs: number;
  lastTs: number;
  score: number;
  detail: string;
}

export function huntDenySpike(
  db: DatabaseSync,
  datasetId: number,
  opts: { minDenies?: number; minPorts?: number; limit?: number } = {},
): DenySpikeFinding[] {
  const minDenies = Math.max(1, opts.minDenies ?? 20);
  const minPorts = Math.max(1, opts.minPorts ?? 8);
  const limit = Math.max(1, opts.limit ?? 25);
  const groups = db
    .prepare(
      `SELECT src_ip, COUNT(*) AS denies, COUNT(DISTINCT dst_ip) AS distinctDsts,
              COUNT(DISTINCT dst_port) AS distinctPorts, MIN(ts) AS firstTs, MAX(ts) AS lastTs
       FROM events
       WHERE dataset_id = ? AND ts IS NOT NULL AND src_ip IS NOT NULL
         AND LOWER(action) IN ('deny', 'drop', 'reject')
       GROUP BY src_ip
       HAVING COUNT(*) >= ? AND COUNT(DISTINCT dst_port) >= ?`,
    )
    .all(datasetId, minDenies, minPorts) as Row[];
  const portsStmt = db.prepare(
    `SELECT DISTINCT dst_port FROM events
     WHERE dataset_id = ? AND src_ip = ? AND ts IS NOT NULL
       AND LOWER(action) IN ('deny', 'drop', 'reject') AND dst_port IS NOT NULL
     ORDER BY dst_port LIMIT 5`,
  );
  const findings: DenySpikeFinding[] = [];
  for (const g of groups) {
    const src = String(g.src_ip);
    const denies = Number(g.denies);
    const distinctDsts = Number(g.distinctDsts);
    const distinctPorts = Number(g.distinctPorts);
    const samplePorts = (portsStmt.all(datasetId, src) as Row[]).map((r) => Number(r.dst_port));
    const score = Math.min(100, Math.round(50 + 20 * Math.log10(denies / 20 + 1) + 2 * Math.min(distinctPorts, 15)));
    findings.push({
      hunt: 'deny-spike',
      subject: src,
      src_ip: src,
      denies,
      distinctDsts,
      distinctPorts,
      samplePorts,
      firstTs: Number(g.firstTs),
      lastTs: Number(g.lastTs),
      score,
      detail: `${denies} denies to ${distinctDsts} dst(s) across ${distinctPorts} port(s) (${samplePorts.join(', ')})`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.denies - a.denies || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}
