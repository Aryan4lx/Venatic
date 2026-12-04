// Visibility gaps: compare host presence across two events datasets of a tenant.
// A host that appears only in the newer window is a new endpoint (or restored visibility);
// one only in the older window went dark, was decommissioned, or the sensor lost it.
import type { DatabaseSync } from 'node:sqlite';
import { getDataset, type Dataset } from './store.js';

export interface GapFinding {
  ip: string;
  direction: 'new' | 'vanished';
  presentIn: string;
  absentIn: string;
  firstSeenMs: number | null;
  lastSeenMs: number | null;
  conns: number;
  score: number;
  detail: string;
}

export interface GapsOpts {
  fromLabel?: string;
  toLabel?: string;
  limit?: number;
}

export interface GapsResult {
  from: { id: number; label: string };
  to: { id: number; label: string };
  gaps: GapFinding[];
}

interface HostStat {
  conns: number;
  first: number | null;
  last: number | null;
}

function hostStats(db: DatabaseSync, datasetId: number): Map<string, HostStat> {
  const rows = db
    .prepare(
      `SELECT ip, COUNT(*) AS conns, MIN(ts) AS f, MAX(ts) AS l
       FROM (
         SELECT src_ip AS ip, ts FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL
         UNION ALL
         SELECT dst_ip AS ip, ts FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL
       )
       GROUP BY ip`,
    )
    .all(datasetId, datasetId) as { ip: string; conns: number; f: number | null; l: number | null }[];
  return new Map(rows.map((r) => [r.ip, { conns: r.conns, first: r.f, last: r.l }]));
}

export function huntGaps(db: DatabaseSync, tenant: string, opts: GapsOpts = {}): GapsResult | null {
  const ordered = db
    .prepare("SELECT id, label FROM datasets WHERE tenant = ? AND kind = 'events' ORDER BY imported_at DESC, id DESC")
    .all(tenant) as Pick<Dataset, 'id' | 'label'>[];
  if (ordered.length < 2 && !opts.fromLabel && !opts.toLabel) return null;

  const pick = (label: string | undefined, fallback: Pick<Dataset, 'id' | 'label'> | undefined): Pick<Dataset, 'id' | 'label'> => {
    if (label === undefined) {
      if (!fallback) throw new Error(`tenant '${tenant}' has no events datasets - import another window first`);
      return fallback;
    }
    const hit = getDataset(db, tenant, label);
    if (!hit || hit.kind !== 'events') throw new Error(`no events dataset '${label}' for tenant '${tenant}'`);
    return { id: hit.id, label: hit.label };
  };

  const from = pick(opts.fromLabel, ordered[1]);
  const to = pick(opts.toLabel, ordered[0]);
  if (from.id === to.id) throw new Error('from and to datasets must be different');

  const fromHosts = hostStats(db, from.id);
  const toHosts = hostStats(db, to.id);
  const gaps: GapFinding[] = [];
  for (const [ip, stat] of toHosts) {
    if (fromHosts.has(ip)) continue;
    gaps.push({
      ip,
      direction: 'new',
      presentIn: to.label,
      absentIn: from.label,
      firstSeenMs: stat.first,
      lastSeenMs: stat.last,
      conns: stat.conns,
      score: 40,
      detail: `appeared in ${to.label} - not seen in ${from.label} (${stat.conns} conns)`,
    });
  }
  for (const [ip, stat] of fromHosts) {
    if (toHosts.has(ip)) continue;
    gaps.push({
      ip,
      direction: 'vanished',
      presentIn: from.label,
      absentIn: to.label,
      firstSeenMs: stat.first,
      lastSeenMs: stat.last,
      conns: stat.conns,
      score: 40,
      detail: `last visible in ${from.label} - absent from ${to.label} (${stat.conns} conns while visible)`,
    });
  }
  gaps.sort((a, b) => b.conns - a.conns || a.ip.localeCompare(b.ip));
  return { from: { id: from.id, label: from.label }, to: { id: to.id, label: to.label }, gaps: gaps.slice(0, opts.limit ?? 100) };
}
