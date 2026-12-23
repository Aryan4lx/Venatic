import type { DatabaseSync } from 'node:sqlite';
import { foldDatasets, rebuildNetbase } from './learn.js';
import { isPrivateV4 } from './ranges.js';
import { latestDataset } from './store.js';

// Drift: score the newest events dataset against the learned netbase baseline
// (all older datasets, folded). Anomaly-vs-normal, annotated with declared
// inventory context so "new server rollout" reads differently from "unknown box".

export interface DriftFinding {
  kind: 'new-host' | 'new-pair' | 'new-name' | 'off-hours' | 'volume-spike' | 'fanout-spike' | 'hour-spike' | 'port-entropy' | 'new-pair-burst';
  subject: string;
  score: number;
  detail: string;
}

export interface DriftResult {
  note?: string;
  summary: { hosts: number; pairs: number; names: number; folded: string[]; subject: string };
  findings: DriftFinding[];
}

const SCORES = { 'new-host': 70, 'new-pair': 55, 'new-name': 45, 'off-hours': 60, 'volume-spike': 65, 'fanout-spike': 65, 'hour-spike': 60, 'port-entropy': 50, 'new-pair-burst': 60 } as const;
const VOLUME_RATIO = 3;
const FANOUT_RATIO = 3;
const VOLUME_MIN_BASE_CONNS = 10;
// a single big conn can dwarf a tiny learned bpc without being a behavior change (reviewer M4)
const VOLUME_MIN_SEEN_CONNS = 3;
const FANOUT_MIN_BASE_PEERS = 5;
const OFF_HOURS_SHARE = 0.01;
const HOUR_RATIO = 3;
const HOUR_MIN_BASE_DAYS = 3;
const HOUR_MIN_SEEN = 5;
const PORT_MIN_LEARNED_CONNS = 20;
const PORT_MIN_SEEN_CONNS = 10;
const PORT_ENTROPY_DELTA = 1; // bits of change vs learned distribution
const PORT_ENTROPY_MIN = 2; // bits; a learned or seen spread this broad makes a 1-bit shift meaningful
const BURST_RATIO = 3;
const BURST_MIN_NEW_PAIRS = 5;
const MAX_FINDINGS = 50;

type HostStats = { conns: number; bytesSum: number; hours?: Record<string, number>; weekdayHours?: Record<string, number>; weekendHours?: Record<string, number>; ports?: Record<string, number>; spanDays: number; weekdayDays: number; weekendDays: number };

const isWeekendDay = (day: string): boolean => {
  const dow = new Date(`${day}T00:00:00Z`).getUTCDay();
  return dow === 0 || dow === 6;
};

function distributionEntropy(counts: Record<string, number>): number {
  let total = 0;
  for (const n of Object.values(counts)) total += n;
  if (total <= 0) return 0;
  let h = 0;
  for (const n of Object.values(counts)) {
    if (n <= 0) continue;
    const p = n / total;
    h -= p * Math.log2(p);
  }
  return h;
}

function loadLearned(db: DatabaseSync, tenant: string): {
  hosts: Map<string, HostStats>;
  pairs: Set<string>;
  names: Set<string>;
  hourConns: Map<string, number>;
  hourTotal: number;
} {
  const hosts = new Map<string, HostStats>();
  for (const r of db.prepare(`SELECT key, stats, first_ts, last_ts FROM netbase WHERE tenant = ? AND kind = 'host'`).all(tenant) as { key: string; stats: string; first_ts: number | null; last_ts: number | null }[]) {
    try {
      const s = JSON.parse(r.stats) as { conns?: unknown; bytesSum?: unknown; hours?: Record<string, number>; weekdayHours?: Record<string, number>; weekendHours?: Record<string, number>; ports?: Record<string, number>; days?: unknown };
      // active UTC days baseline accrued over (distinct dates); legacy rows without
      // days fall back to the calendar span
      const spanMs = r.first_ts !== null && r.last_ts !== null ? Number(r.last_ts) - Number(r.first_ts) : 0;
      const days = Array.isArray(s.days) ? [...new Set(s.days.map(String))] : [];
      let weekdayDays = 0;
      let weekendDays = 0;
      for (const day of days) {
        if (isWeekendDay(day)) weekendDays++;
        else weekdayDays++;
      }
      const activeDays = days.length > 0 ? days.length : Math.max(1, Math.ceil(spanMs / 86_400_000));
      hosts.set(r.key, {
        conns: Number(s.conns ?? 0),
        bytesSum: Number(s.bytesSum ?? 0),
        hours: s.hours ?? {},
        ...(s.weekdayHours && s.weekendHours ? { weekdayHours: s.weekdayHours, weekendHours: s.weekendHours } : {}),
        ports: s.ports ?? {},
        spanDays: activeDays,
        weekdayDays,
        weekendDays,
      });
    } catch {
      // corrupted learned stats: treat host as unlearned
    }
  }
  const pairs = new Set<string>();
  const names = new Set<string>();
  const hourConns = new Map<string, number>();
  let hourTotal = 0;
  for (const r of db.prepare(`SELECT kind, key, stats FROM netbase WHERE tenant = ? AND kind IN ('pair','name','hour')`).all(tenant) as { kind: string; key: string; stats: string }[]) {
    let conns = 0;
    try {
      conns = Number((JSON.parse(r.stats) as { conns?: unknown }).conns ?? 0);
    } catch {
      // corrupted row counts as zero
    }
    if (r.kind === 'pair') pairs.add(r.key);
    else if (r.kind === 'name') names.add(r.key);
    else {
      hourConns.set(r.key, conns);
      hourTotal += conns;
    }
  }
  return { hosts, pairs, names, hourConns, hourTotal };
}

const emptySummary = (subject: string, folded: string[]): DriftResult['summary'] => ({
  hosts: 0,
  pairs: 0,
  names: 0,
  folded,
  subject,
});

export function tenantDrift(db: DatabaseSync, tenant: string): DriftResult {
  const newest = latestDataset(db, tenant, 'events');
  if (!newest) {
    return { note: 'no events datasets for tenant - import network traffic first', summary: emptySummary('', []), findings: [] };
  }
  // peers/epochs fold everything (state reports per plan), so the subject may already sit
  // in the baseline; rebuild without it so drift findings never depend on hunt order
  const subjectMarked = db.prepare('SELECT 1 FROM netbase_datasets WHERE tenant = ? AND dataset_id = ?').get(tenant, newest.id) !== undefined;
  if (subjectMarked) rebuildNetbase(db, tenant, newest.id);
  const fold = foldDatasets(db, tenant, newest.id);
  if (subjectMarked) {
    const marked = db.prepare('SELECT d.label AS label FROM netbase_datasets nd JOIN datasets d ON d.id = nd.dataset_id WHERE nd.tenant = ?').all(tenant) as { label: string }[];
    fold.datasets = marked.map((r) => r.label).sort((a, b) => a.localeCompare(b));
  }
  const learned = loadLearned(db, tenant);
  // gate on learned state, not fold count: after the first fold every later run folds 0
  const learnedEmpty = learned.hosts.size + learned.pairs.size + learned.names.size + learned.hourTotal === 0;
  if (learnedEmpty) {
    return {
      note: `no learned baseline yet - import at least two events datasets; the newest ('${newest.label}') is the drift subject, older ones are learned`,
      summary: emptySummary(newest.label, fold.datasets),
      findings: [],
    };
  }

  const assets = new Map<string, { name: string | null; role: string | null; site: string | null }>();
  for (const r of db.prepare(`SELECT ip, name, role, site FROM assets WHERE tenant = ? AND kind = 'host' AND ip IS NOT NULL`).all(tenant) as { ip: string; name: string | null; role: string | null; site: string | null }[]) {
    assets.set(r.ip, r);
  }
  const learnedPeers = new Map<string, number>();
  const learnedSrcPairs = new Map<string, number>();
  for (const key of learned.pairs) {
    const [a, b] = key.split('|');
    learnedPeers.set(a, (learnedPeers.get(a) ?? 0) + 1);
    learnedPeers.set(b, (learnedPeers.get(b) ?? 0) + 1);
    learnedSrcPairs.set(a, (learnedSrcPairs.get(a) ?? 0) + 1);
  }

  const ctxFor = (ip: string): string => {
    const a = assets.get(ip);
    if (!a) return 'not in declared inventory';
    const parts = [a.role, a.site].filter((p) => p !== null && p !== '') as string[];
    return parts.length > 0 ? `declared as ${a.name ?? ip} (${parts.join(', ')})` : `declared as ${a.name ?? ip}`;
  };

  // single pass over the subject dataset
  const seen = new Map<string, { conns: number; bytesSum: number; peers: Set<string>; ports: Record<string, number> }>();
  const seenPairs = new Set<string>();
  const seenNames = new Set<string>();
  const hourCounts = new Map<string, number>();
  const seenHourDay = new Map<string, number>(); // ip|hour|day -> conns
  const subjectDays = new Set<string>();
  const rows = db
    .prepare(`SELECT ts, src_ip, dst_ip, dst_port, dst_host, bytes_sent, bytes_recv FROM events WHERE dataset_id = ?`)
    .all(newest.id) as { ts: number | null; src_ip: string | null; dst_ip: string | null; dst_port: number | null; dst_host: string | null; bytes_sent: number | null; bytes_recv: number | null }[];
  for (const r of rows) {
    const bytes = (r.bytes_sent ?? 0) + (r.bytes_recv ?? 0);
    const hourKey = r.ts !== null ? String(new Date(r.ts).getUTCHours()) : null;
    const dayKey = r.ts !== null ? new Date(r.ts).toISOString().slice(0, 10) : null;
    if (dayKey !== null) subjectDays.add(dayKey);
    const touch = (ip: string): void => {
      let h = seen.get(ip);
      if (!h) {
        h = { conns: 0, bytesSum: 0, peers: new Set(), ports: {} };
        seen.set(ip, h);
      }
      h.conns += 1;
      h.bytesSum += bytes;
      if (r.dst_port !== null) {
        const port = String(r.dst_port);
        h.ports[port] = (h.ports[port] ?? 0) + 1;
      }
      if (hourKey !== null && dayKey !== null) {
        const key = `${ip}|${hourKey}|${dayKey}`;
        seenHourDay.set(key, (seenHourDay.get(key) ?? 0) + 1);
      }
    };
    if (r.src_ip) {
      touch(r.src_ip);
      if (r.dst_ip) {
        seen.get(r.src_ip)?.peers.add(r.dst_ip);
        seenPairs.add(r.src_ip + '|' + r.dst_ip);
      }
    }
    if (r.dst_ip) touch(r.dst_ip);
    if (r.dst_host) seenNames.add(r.dst_host.toLowerCase());
    if (r.ts !== null) {
      const hour = String(new Date(r.ts).getUTCHours());
      hourCounts.set(hour, (hourCounts.get(hour) ?? 0) + 1);
    }
  }

  const findings: DriftFinding[] = [];
  const push = (kind: DriftFinding['kind'], subject: string, detail: string): void => {
    if (!findings.some((f) => f.kind === kind && f.subject === subject)) {
      findings.push({ kind, subject, score: SCORES[kind], detail });
    }
  };

  for (const [ip, s] of seen) {
    if (!isPrivateV4(ip)) continue;
    if (!learned.hosts.has(ip)) {
      push('new-host', ip, `first seen in '${newest.label}' (${s.conns} conns); ${ctxFor(ip)}`);
    }
    const base = learned.hosts.get(ip);
    if (base && base.conns >= VOLUME_MIN_BASE_CONNS && s.conns >= VOLUME_MIN_SEEN_CONNS) {
      const learnedBpc = base.bytesSum / base.conns;
      const seenBpc = s.bytesSum / s.conns;
      if (learnedBpc > 0 && seenBpc > VOLUME_RATIO * learnedBpc) {
        push('volume-spike', ip, `bytes/conn ${Math.round(seenBpc)} vs learned ${Math.round(learnedBpc)} (${VOLUME_RATIO.toFixed(1)}x gate); ${ctxFor(ip)}`);
      }
    }
    const basePeers = learnedPeers.get(ip) ?? 0;
    if (basePeers >= FANOUT_MIN_BASE_PEERS && s.peers.size > FANOUT_RATIO * basePeers) {
      push('fanout-spike', ip, `talked to ${s.peers.size} hosts vs learned ${basePeers} (${FANOUT_RATIO.toFixed(1)}x gate); ${ctxFor(ip)}`);
    }
    const basePorts = base?.ports ?? {};
    const learnedPortConns = Object.values(basePorts).reduce((a, b) => a + b, 0);
    const seenPortConns = Object.values(s.ports).reduce((a, b) => a + b, 0);
    if (base && learnedPortConns >= PORT_MIN_LEARNED_CONNS && seenPortConns >= PORT_MIN_SEEN_CONNS) {
      const hLearned = distributionEntropy(basePorts);
      const hSeen = distributionEntropy(s.ports);
      const delta = hSeen - hLearned;
      if (Math.abs(delta) >= PORT_ENTROPY_DELTA && Math.max(hLearned, hSeen) >= PORT_ENTROPY_MIN) {
        const dir = delta < 0 ? 'concentrated' : 'diversified';
        push('port-entropy', ip, `destination-port entropy ${hSeen.toFixed(2)} vs learned ${hLearned.toFixed(2)} bits (${dir}); ${ctxFor(ip)}`);
      }
    }
  }
  for (const key of seenPairs) {
    const [src, dst] = key.split('|');
    if (src !== dst && isPrivateV4(src) && !learned.pairs.has(key)) {
      push('new-pair', key, `first pair in '${newest.label}'; ${ctxFor(src)}`);
    }
  }
  // first-seen richness: a host's count of never-seen peers vs its learned per-day rate,
  // so a burst surfaces as one finding above the individual pair rows
  const newPairsBySrc = new Map<string, number>();
  for (const key of seenPairs) {
    const [src, dst] = key.split('|');
    if (src !== dst && isPrivateV4(src) && !learned.pairs.has(key)) {
      newPairsBySrc.set(src, (newPairsBySrc.get(src) ?? 0) + 1);
    }
  }
  for (const [ip, newPairs] of newPairsBySrc) {
    if (!learned.hosts.has(ip) || newPairs < BURST_MIN_NEW_PAIRS) continue;
    if (findings.some((f) => f.kind === 'fanout-spike' && f.subject === ip)) continue;
    const base = learned.hosts.get(ip);
    if (!base) continue;
    const learnedPairs = learnedSrcPairs.get(ip) ?? 0;
    const days = Math.max(1, subjectDays.size);
    const expected = (learnedPairs / Math.max(1, base.spanDays)) * days;
    if (newPairs > BURST_RATIO * expected) {
      push('new-pair-burst', ip, `${newPairs} new peers in '${newest.label}' vs learned ${expected.toFixed(1)} expected over ${days} day(s) (${BURST_RATIO.toFixed(1)}x gate); ${ctxFor(ip)}`);
    }
  }
  for (const name of seenNames) {
    if (!learned.names.has(name)) {
      push('new-name', name, `first resolution in '${newest.label}'`);
    }
  }
  if (learned.hourTotal > 0) {
    for (const [hour, conns] of hourCounts) {
      const share = (learned.hourConns.get(hour) ?? 0) / learned.hourTotal;
      if (share < OFF_HOURS_SHARE) {
        push('off-hours', `${hour.padStart(2, '0')}:00 UTC`, `${conns} conns in '${newest.label}' at ${hour.padStart(2, '0')}:00 UTC (learned share ${(share * 100).toFixed(2)}%)`);
      }
    }
  }
  // same-hour-of-day baseline: a host's volume in one hour on one day vs its learned
  // per-day rate for that same UTC hour, split by day class (weekday vs weekend) so a
  // weekend routine is not judged against weekday volume and vice versa
  for (const [key, n] of seenHourDay) {
    const [ip, hour, day] = key.split('|');
    if (!isPrivateV4(ip)) continue;
    const base = learned.hosts.get(ip);
    if (!base || base.spanDays < HOUR_MIN_BASE_DAYS) continue;
    const weekend = isWeekendDay(day);
    const classLabel = weekend ? 'weekend' : 'weekday';
    let baseHour: number;
    let classDays: number;
    if (base.weekdayHours && base.weekendHours) {
      classDays = weekend ? base.weekendDays : base.weekdayDays;
      if (classDays === 0) {
        // never active on this day class in the learned baseline: any burst is new behavior
        if (n >= HOUR_MIN_SEEN) {
          push('hour-spike', ip, `${n} conns on ${day} at ${hour.padStart(2, '0')}:00 UTC; host never active on ${classLabel}s in learned baseline (${base.spanDays} learned days); ${ctxFor(ip)}`);
        }
        continue;
      }
      if (classDays < HOUR_MIN_BASE_DAYS) continue;
      baseHour = (weekend ? base.weekendHours : base.weekdayHours)[hour] ?? 0;
    } else {
      // legacy learned rows without the day-class split
      classDays = base.spanDays;
      baseHour = base.hours?.[hour] ?? 0;
    }
    if (baseHour <= 0) continue;
    const expectedPerDay = baseHour / classDays;
    if (n >= HOUR_MIN_SEEN && n > HOUR_RATIO * expectedPerDay) {
      const scope = base.weekdayHours && base.weekendHours ? `${classLabel} ` : '';
      push('hour-spike', ip, `${n} conns on ${day} at ${hour.padStart(2, '0')}:00 UTC vs learned ${expectedPerDay.toFixed(1)}/day (${HOUR_RATIO.toFixed(1)}x gate over ${classDays} ${scope}days); ${ctxFor(ip)}`);
    }
  }

  findings.sort((a, b) => b.score - a.score || a.subject.localeCompare(b.subject));
  return {
    summary: {
      hosts: learned.hosts.size,
      pairs: learned.pairs.size,
      names: learned.names.size,
      folded: fold.datasets,
      subject: newest.label,
    },
    findings: findings.slice(0, MAX_FINDINGS),
  };
}
