import { isIP } from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import type { Row } from './store.js';
import { isPrivateV4 } from './ranges.js';
import { formatBytes } from './hunts.js';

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

export function isExternalIp(ip: string): boolean {
  if (!isIP(ip)) return false;
  if (ip.includes(':')) {
    const l = ip.toLowerCase();
    if (l === '::' || l === '::1') return false;
    if (l.startsWith('fe80:') || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('ff') || l.startsWith('::ffff:127.') || l.startsWith('::ffff:169.254.') || l.startsWith('::ffff:10.') || l.startsWith('::ffff:192.168.')) return false;
    return true;
  }
  if (isPrivateV4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  return a !== 0 && a !== 127 && !(a === 169 && b === 254);
}

export interface ExfilAppFinding {
  hunt: 'exfil-app';
  subject: string;
  src_ip: string;
  dst_ip: string;
  dst_host: string | null;
  app: string | null;
  sentBytes: number;
  recvBytes: number;
  ratio: number;
  flows: number;
  maxDurationMs: number | null;
  score: number;
  detail: string;
}

export function huntExfilApp(
  db: DatabaseSync,
  datasetId: number,
  opts: { minBytes?: number; ratio?: number; limit?: number } = {},
): ExfilAppFinding[] {
  const minBytes = Math.max(1, opts.minBytes ?? 10_000_000);
  const ratioMin = Math.max(1, opts.ratio ?? 3);
  const limit = Math.max(1, opts.limit ?? 25);
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_host, SUM(bytes_sent) AS sentBytes, SUM(COALESCE(bytes_recv, 0)) AS recvBytes,
              COUNT(*) AS flows, MAX(duration_ms) AS maxDurationMs, MAX(app) AS app
       FROM events
       WHERE dataset_id = ? AND LOWER(action) = 'allow'
         AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND bytes_sent IS NOT NULL
         AND bytes_sent >= ?
         AND (bytes_recv IS NULL OR bytes_sent >= ? * MAX(bytes_recv, 1))
         AND (LOWER(COALESCE(app, '')) IN ('ssl', 'https', 'web-browsing', 'http', 'dns')
              OR LOWER(COALESCE(app_category, '')) LIKE '%web%')
       GROUP BY src_ip, dst_ip, dst_host`,
    )
    .all(datasetId, minBytes, ratioMin) as Row[];
  const findings: ExfilAppFinding[] = [];
  for (const r of rows) {
    const src = String(r.src_ip);
    const dst = String(r.dst_ip);
    if (!isExternalIp(dst)) continue;
    const sent = Number(r.sentBytes);
    const recv = Number(r.recvBytes);
    const ratio = recv > 0 ? sent / recv : Number.POSITIVE_INFINITY;
    const maxDurationMs = r.maxDurationMs === null ? null : Number(r.maxDurationMs);
    const host = r.dst_host === null ? null : String(r.dst_host);
    const app = r.app === null ? null : String(r.app);
    const ratioTerm = Number.isFinite(ratio) ? 10 * Math.log10(ratio) : 60;
    const score = Math.min(100, Math.round(40 + 20 * Math.log10(sent / minBytes + 1) + ratioTerm));
    findings.push({
      hunt: 'exfil-app',
      subject: `${src} -> ${host ?? dst}`,
      src_ip: src,
      dst_ip: dst,
      dst_host: host,
      app,
      sentBytes: sent,
      recvBytes: recv,
      ratio: Number.isFinite(ratio) ? Math.round(ratio * 10) / 10 : Number.POSITIVE_INFINITY,
      flows: Number(r.flows),
      maxDurationMs,
      score,
      detail: `${app ?? 'unknown app'} sent ${formatBytes(sent)} vs ${formatBytes(recv)} back (${Number.isFinite(ratio) ? `${ratio.toFixed(1)}:1` : 'one-way'}) across ${Number(r.flows)} flow(s) via allowed egress (T1041)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.sentBytes - a.sentBytes || a.subject.localeCompare(b.subject));
  return findings.slice(0, limit);
}
