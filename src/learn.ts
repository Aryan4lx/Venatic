import type { DatabaseSync } from 'node:sqlite';

// Persistent per-tenant network baseline: additive folds of events datasets into
// the netbase table (host/pair/name/hour stats), tracked by fold markers so each
// dataset is folded exactly once. tenantDrift reads this to tell "learned normal"
// from "first time seen".

type HostStats = { conns: number; asSrc: number; asDst: number; ports: Record<string, number>; hours?: Record<string, number>; weekdayHours?: Record<string, number>; weekendHours?: Record<string, number>; days?: string[]; bytesSum: number };
type CountStats = { conns: number };
type AnyStats = HostStats | CountStats;

type ScanRow = {
  ts: number | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  dst_host: string | null;
  bytes_sent: number | null;
  bytes_recv: number | null;
};

const zeroStats = (kind: string): AnyStats =>
  kind === 'host' ? { conns: 0, asSrc: 0, asDst: 0, ports: {}, hours: {}, weekdayHours: {}, weekendHours: {}, bytesSum: 0 } : { conns: 0 };

function parseStats(kind: string, raw: string | undefined): AnyStats {
  if (raw !== undefined) {
    try {
      const parsed = JSON.parse(raw) as AnyStats;
      if (parsed && typeof parsed === 'object' && typeof parsed.conns === 'number') return parsed;
    } catch {
      // corrupted stats row: start from zero and re-add deltas
    }
  }
  return zeroStats(kind);
}

function addStats(kind: string, into: AnyStats, delta: AnyStats): void {
  if (kind === 'host') {
    const h = into as HostStats;
    const d = delta as HostStats;
    h.conns += d.conns;
    h.asSrc += d.asSrc ?? 0;
    h.asDst += d.asDst ?? 0;
    h.bytesSum += d.bytesSum ?? 0;
    h.ports = h.ports ?? {};
    for (const [port, n] of Object.entries(d.ports ?? {})) h.ports[port] = (h.ports[port] ?? 0) + n;
    h.hours = h.hours ?? {};
    for (const [hour, n] of Object.entries(d.hours ?? {})) h.hours[hour] = (h.hours[hour] ?? 0) + n;
    for (const key of ['weekdayHours', 'weekendHours'] as const) {
      const into = (h[key] = h[key] ?? {});
      for (const [hour, n] of Object.entries(d[key] ?? {})) into[hour] = (into[hour] ?? 0) + n;
    }
    if (d.days && d.days.length > 0) {
      const set = new Set(h.days ?? []);
      for (const day of d.days) set.add(day);
      h.days = [...set].sort((a, b) => a.localeCompare(b));
    }
  } else {
    (into as CountStats).conns += (delta as CountStats).conns;
  }
}

function bumpTs(bounds: Map<string, { first: number; last: number }>, kind: string, key: string, ts: number | null): void {
  if (ts === null) return;
  const b = bounds.get(kind + '|' + key);
  if (!b) {
    bounds.set(kind + '|' + key, { first: ts, last: ts });
  } else if (ts < b.first) {
    b.first = ts;
  } else if (ts > b.last) {
    b.last = ts;
  }
}

function mergeTs(a: number | null, b: number | null, pick: (x: number, y: number) => number): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return pick(a, b);
}
const mergeMin = (a: number | null, b: number | null): number | null => mergeTs(a, b, Math.min);
const mergeMax = (a: number | null, b: number | null): number | null => mergeTs(a, b, Math.max);

interface Scan {
  hosts: Map<string, HostStats>;
  hostDays: Map<string, Set<string>>;
  pairs: Map<string, CountStats>;
  names: Map<string, CountStats>;
  hours: Map<string, CountStats>;
  bounds: Map<string, { first: number; last: number }>;
}

function scanRows(rows: ScanRow[]): Scan {
  const scan: Scan = {
    hosts: new Map(),
    hostDays: new Map(),
    pairs: new Map(),
    names: new Map(),
    hours: new Map(),
    bounds: new Map(),
  };
  const host = (ip: string): HostStats => {
    let h = scan.hosts.get(ip);
    if (!h) {
      h = { conns: 0, asSrc: 0, asDst: 0, ports: {}, hours: {}, weekdayHours: {}, weekendHours: {}, bytesSum: 0 };
      scan.hosts.set(ip, h);
    }
    return h;
  };
  const count = (map: Map<string, CountStats>, key: string): void => {
    const s = map.get(key);
    if (s) s.conns += 1;
    else map.set(key, { conns: 1 });
  };
  for (const r of rows) {
    const bytes = (r.bytes_sent ?? 0) + (r.bytes_recv ?? 0);
    const touchHost = (ip: string, asSrc: boolean): void => {
      const h = host(ip);
      h.conns += 1;
      if (asSrc) h.asSrc += 1;
      else h.asDst += 1;
      if (r.dst_port !== null) {
        const p = String(r.dst_port);
        h.ports[p] = (h.ports[p] ?? 0) + 1;
      }
      if (r.ts !== null) {
        const d = new Date(r.ts);
        const hour = String(d.getUTCHours());
        const dow = d.getUTCDay();
        h.hours = h.hours ?? {};
        h.hours[hour] = (h.hours[hour] ?? 0) + 1;
        const bucket = dow === 0 || dow === 6 ? (h.weekendHours = h.weekendHours ?? {}) : (h.weekdayHours = h.weekdayHours ?? {});
        bucket[hour] = (bucket[hour] ?? 0) + 1;
        const day = d.toISOString().slice(0, 10);
        let daySet = scan.hostDays.get(ip);
        if (!daySet) {
          daySet = new Set();
          scan.hostDays.set(ip, daySet);
        }
        daySet.add(day);
      }
      h.bytesSum += bytes;
      bumpTs(scan.bounds, 'host', ip, r.ts);
    };
    if (r.src_ip) touchHost(r.src_ip, true);
    if (r.dst_ip) touchHost(r.dst_ip, false);
    if (r.src_ip && r.dst_ip && r.src_ip !== r.dst_ip) {
      const key = r.src_ip + '|' + r.dst_ip;
      count(scan.pairs, key);
      bumpTs(scan.bounds, 'pair', key, r.ts);
    }
    if (r.dst_host) {
      const key = r.dst_host.toLowerCase();
      count(scan.names, key);
      bumpTs(scan.bounds, 'name', key, r.ts);
    }
    if (r.ts !== null) {
      const key = String(new Date(r.ts).getUTCHours());
      count(scan.hours, key);
      bumpTs(scan.bounds, 'hour', key, r.ts);
    }
  }
  return scan;
}

interface FoldResult {
  folded: number;
  datasets: string[];
}

// ISO-8601 week label (UTC): 'YYYY-Www'. Epochs bucket folded data by its own
// timestamps so old imports land in their historical week, not the wall clock.
export function isoWeek(ts: number): string {
  const d = new Date(ts);
  const target = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const dayNum = (target.getUTCDay() + 6) % 7; // Mon = 0
  target.setUTCDate(target.getUTCDate() - dayNum + 3); // this week's Thursday
  const firstThursday = new Date(Date.UTC(target.getUTCFullYear(), 0, 4));
  const fDayNum = (firstThursday.getUTCDay() + 6) % 7;
  firstThursday.setUTCDate(firstThursday.getUTCDate() - fDayNum + 3);
  const week = 1 + Math.round((target.getTime() - firstThursday.getTime()) / (7 * 24 * 3600 * 1000));
  return `${target.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}

const UNFOLDED_SQL =
  "SELECT id, label FROM datasets WHERE tenant = ? AND kind = 'events' " +
  'AND id NOT IN (SELECT dataset_id FROM netbase_datasets WHERE tenant = ?) AND (? IS NULL OR id <> ?)';

const UNFOLDED_ROWS_SQL =
  `SELECT e.dataset_id, e.ts, e.src_ip, e.dst_ip, e.dst_port, e.dst_host, e.bytes_sent, e.bytes_recv
   FROM events e JOIN datasets d ON e.dataset_id = d.id
   WHERE d.tenant = ? AND d.kind = 'events'
   AND e.dataset_id NOT IN (SELECT dataset_id FROM netbase_datasets WHERE tenant = ?)
   AND (? IS NULL OR e.dataset_id <> ?)`;

export function foldDatasets(db: DatabaseSync, tenant: string, excludeDatasetId?: number): FoldResult {
  const ex = excludeDatasetId ?? null;
  const sets = db.prepare(UNFOLDED_SQL).all(tenant, tenant, ex, ex) as { id: number; label: string }[];
  if (sets.length === 0) return { folded: 0, datasets: [] };

  const rows = db.prepare(UNFOLDED_ROWS_SQL).all(tenant, tenant, ex, ex) as (ScanRow & { dataset_id: number })[];
  const scan = scanRows(rows);

  // per-dataset epoch buckets: week = ISO week of the dataset's own max row ts
  const byDataset = new Map<number, ScanRow[]>();
  for (const r of rows) {
    const list = byDataset.get(r.dataset_id);
    if (list) list.push(r);
    else byDataset.set(r.dataset_id, [r]);
  }
  const epochs: { week: string; scan: Scan }[] = []; // one entry per dataset; same-week entries merge on write
  for (const list of byDataset.values()) {
    const maxTs = list.reduce((m, r) => (r.ts !== null && r.ts > m ? r.ts : m), -1);
    if (maxTs < 0) continue; // dataset without ts rows: no epoch
    epochs.push({ week: isoWeek(maxTs), scan: scanRows(list) });
  }

  const merge = db.prepare('SELECT stats, first_ts, last_ts FROM netbase WHERE tenant = ? AND kind = ? AND key = ?');
  const upsert = db.prepare(
    `INSERT INTO netbase (tenant, kind, key, stats, first_ts, last_ts, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(tenant, kind, key) DO UPDATE SET
       stats = excluded.stats, first_ts = excluded.first_ts, last_ts = excluded.last_ts, updated_at = excluded.updated_at`,
  );
  const marker = db.prepare('INSERT OR IGNORE INTO netbase_datasets (tenant, dataset_id, folded_at) VALUES (?, ?, ?)');

  db.exec('SAVEPOINT netbase_fold');
  try {
    const write = (kind: string, map: Map<string, AnyStats>): void => {
      for (const [key, delta] of map) {
        const existing = merge.get(tenant, kind, key) as { stats: string; first_ts: number | null; last_ts: number | null } | undefined;
        const stats = parseStats(kind, existing?.stats);
        if (kind === 'host') {
          const daySet = scan.hostDays.get(key);
          if (daySet) (delta as HostStats).days = [...daySet];
        }
        addStats(kind, stats, delta);
        const b = scan.bounds.get(kind + '|' + key);
        const first = mergeMin(existing?.first_ts ?? null, b?.first ?? null);
        const last = mergeMax(existing?.last_ts ?? null, b?.last ?? null);
        upsert.run(tenant, kind, key, JSON.stringify(stats), first, last, new Date().toISOString());
      }
    };
    write('host', scan.hosts);
    write('pair', scan.pairs);
    write('name', scan.names);
    write('hour', scan.hours);
    const epochMerge = db.prepare('SELECT stats FROM netbase_epochs WHERE tenant = ? AND week = ? AND kind = ? AND key = ?');
    const epochUpsert = db.prepare(
      `INSERT INTO netbase_epochs (tenant, week, kind, key, stats) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(tenant, week, kind, key) DO UPDATE SET stats = excluded.stats`,
    );
    const writeEpoch = (week: string, s: Scan): void => {
      const writeKind = (kind: string, map: Map<string, AnyStats>): void => {
        for (const [key, delta] of map) {
          const existing = epochMerge.get(tenant, week, kind, key) as { stats: string } | undefined;
          const stats = parseStats(kind, existing?.stats);
          addStats(kind, stats, delta);
          epochUpsert.run(tenant, week, kind, key, JSON.stringify(stats));
        }
      };
      writeKind('host', s.hosts);
      writeKind('pair', s.pairs);
      writeKind('name', s.names);
      writeKind('hour', s.hours);
    };
    for (const { week, scan: s } of epochs) writeEpoch(week, s);
    const now = new Date().toISOString();
    for (const s of sets) marker.run(tenant, s.id, now);
    db.exec('RELEASE netbase_fold');
  } catch (e) {
    db.exec('ROLLBACK TO netbase_fold');
    db.exec('RELEASE netbase_fold');
    throw e;
  }
  return { folded: sets.length, datasets: sets.map((s) => s.label).sort((a, b) => a.localeCompare(b)) };
}

export function rebuildNetbase(db: DatabaseSync, tenant: string, excludeDatasetId?: number): void {
  db.exec('SAVEPOINT netbase_rebuild');
  try {
    db.prepare('DELETE FROM netbase WHERE tenant = ?').run(tenant);
    db.prepare('DELETE FROM netbase_datasets WHERE tenant = ?').run(tenant);
    db.prepare('DELETE FROM netbase_epochs WHERE tenant = ?').run(tenant);
    db.exec('RELEASE netbase_rebuild');
  } catch (e) {
    db.exec('ROLLBACK TO netbase_rebuild');
    db.exec('RELEASE netbase_rebuild');
    throw e;
  }
  // exclude the post-delete newest events dataset: it stays the drift subject (plan constraint)
  foldDatasets(db, tenant, excludeDatasetId);
}
