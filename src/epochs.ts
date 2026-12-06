import type { DatabaseSync } from 'node:sqlite';
import { foldDatasets } from './learn.js';
import { isPrivateV4 } from './ranges.js';

// Epochs: per-ISO-week snapshots of learned host activity (written by foldDatasets).
// Reports host lifecycle (a known host going silent) and week-over-week volume spikes.

export interface EpochsResult {
  note?: string;
  summary: { weeks: string[]; hosts: number; active: number; new: number; gone: number };
  findings: { kind: 'host-gone' | 'week-spike'; subject: string; score: number; detail: string }[];
}

const GONE_SCORE = 60;
const SPIKE_SCORE = 50;
const GONE_MIN_WEEKS = 2;
const SPIKE_MIN_WEEKS = 2;
const SPIKE_RATIO = 3;
const MAX_FINDINGS = 50;

const median = (xs: number[]): number => {
  const s = [...xs].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
};

export function tenantEpochs(db: DatabaseSync, tenant: string): EpochsResult {
  const newest = db.prepare(`SELECT label FROM datasets WHERE tenant = ? AND kind = 'events' ORDER BY id DESC LIMIT 1`).get(tenant) as { label: string } | undefined;
  if (!newest) {
    return { note: 'no events datasets for tenant - import network traffic first', summary: { weeks: [], hosts: 0, active: 0, new: 0, gone: 0 }, findings: [] };
  }
  foldDatasets(db, tenant);

  const weeks = new Map<string, Map<string, number>>(); // week -> (ip -> conns)
  for (const r of db.prepare(`SELECT week, key, stats FROM netbase_epochs WHERE tenant = ? AND kind = 'host'`).all(tenant) as { week: string; key: string; stats: string }[]) {
    let conns = 0;
    try {
      conns = Number((JSON.parse(r.stats) as { conns?: unknown }).conns ?? 0);
    } catch {
      // corrupted epoch row counts as zero
    }
    const m = weeks.get(r.week);
    if (m) m.set(r.key, conns);
    else weeks.set(r.week, new Map([[r.key, conns]]));
  }
  const sorted = [...weeks.keys()].sort((a, b) => a.localeCompare(b));
  const distinctHosts = new Set<string>();
  for (const m of weeks.values()) for (const ip of m.keys()) distinctHosts.add(ip);
  if (sorted.length < 2) {
    const latestKnown = sorted.length ? weeks.get(sorted[sorted.length - 1]) : undefined;
    return {
      note: `epoch comparison needs at least two weeks of learned data - import older datasets or let coverage accumulate ('${newest.label}' folded)`,
      summary: { weeks: sorted, hosts: distinctHosts.size, active: latestKnown ? latestKnown.size : 0, new: 0, gone: 0 },
      findings: [],
    };
  }

  const assets = new Map<string, { name: string | null; role: string | null; site: string | null }>();
  for (const r of db.prepare(`SELECT ip, name, role, site FROM assets WHERE tenant = ? AND kind = 'host' AND ip IS NOT NULL`).all(tenant) as { ip: string; name: string | null; role: string | null; site: string | null }[]) {
    assets.set(r.ip, r);
  }
  const ctxFor = (ip: string): string => {
    const a = assets.get(ip);
    if (!a) return 'not in declared inventory';
    const parts = [a.role, a.site].filter((p) => p !== null && p !== '') as string[];
    return parts.length > 0 ? `declared as ${a.name ?? ip} (${parts.join(', ')})` : `declared as ${a.name ?? ip}`;
  };

  const latest = sorted[sorted.length - 1];
  const prior = sorted.slice(0, -1);
  const latestHosts = weeks.get(latest) ?? new Map<string, number>();
  const anyPrior = new Set<string>();
  const priorPresence = new Map<string, string[]>(); // ip -> prior weeks it appeared in (asc)
  const priorTotals: number[] = [];
  for (const w of prior) {
    let total = 0;
    for (const [ip, conns] of weeks.get(w) ?? new Map<string, number>()) {
      anyPrior.add(ip);
      total += conns;
      const list = priorPresence.get(ip);
      if (list) list.push(w);
      else priorPresence.set(ip, [w]);
    }
    priorTotals.push(total);
  }

  const findings: EpochsResult['findings'] = [];
  let goneCount = 0;
  for (const [ip, present] of priorPresence) {
    if (latestHosts.has(ip) || !isPrivateV4(ip) || present.length < GONE_MIN_WEEKS) continue;
    goneCount += 1;
    findings.push({
      kind: 'host-gone',
      subject: ip,
      score: GONE_SCORE,
      detail: `active in ${present.join(', ')} but absent from latest week ${latest} (${present.length} prior weeks); ${ctxFor(ip)}`,
    });
  }
  const medTotal = median(priorTotals);
  const latestTotal = [...latestHosts.values()].reduce((a, b) => a + b, 0);
  if (prior.length >= SPIKE_MIN_WEEKS && medTotal > 0 && latestTotal > SPIKE_RATIO * medTotal) {
    findings.push({
      kind: 'week-spike',
      subject: latest,
      score: SPIKE_SCORE,
      detail: `${latestTotal} conns in ${latest} vs prior-week median ${Math.round(medTotal)} across ${prior.length} weeks (${SPIKE_RATIO.toFixed(1)}x gate)`,
    });
  }

  findings.sort((a, b) => b.score - a.score || a.subject.localeCompare(b.subject));
  return {
    summary: {
      weeks: sorted,
      hosts: distinctHosts.size,
      active: latestHosts.size,
      new: [...latestHosts.keys()].filter((ip) => !anyPrior.has(ip)).length,
      gone: goneCount,
    },
    findings: findings.slice(0, MAX_FINDINGS),
  };
}
