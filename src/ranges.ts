// Coverage matrix: per-range visibility of a tenant's event sources.
// Findings are capability-first (window-safe): a range is dns-dark when NO dataset
// of the tenant ever shows it DNS query data, regardless of which time window.
import type { DatabaseSync } from 'node:sqlite';

export function ip2long(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const oct = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (oct.some((n) => n > 255)) return null;
  return ((oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3]) >>> 0;
}

export function isPrivateV4(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a > 255 || b > 255) return false;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

export function v4Prefix(ip: string, bits: 16 | 24): string | null {
  const x = ip2long(ip);
  if (x === null) return null;
  const mask = bits === 24 ? 0xffffff00 : 0xffff0000;
  const n = (x & mask) >>> 0;
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}/${bits}`;
}

// Compile-time constant (SQL gate: no runtime interpolation reaches .prepare args).
const NOT_PRIVATE_DST =
  `dst_ip NOT LIKE '10.%' AND dst_ip NOT LIKE '192.168.%' AND ` +
  Array.from({ length: 16 }, (_, i) => `dst_ip NOT LIKE '172.${16 + i}.%'`).join(' AND ');

export interface CoverageFinding {
  kind: 'dns-dark' | 'narrow-coverage';
  range: string;
  score: number;
  detail: string;
}

export interface CoverageRow {
  range: string;
  origin: 'auto24' | 'auto16';
  capabilities: string[];
  hosts: number;
  conns: number;
  datasets: string[];
}

export interface TenantRanges {
  note?: string;
  matrix: CoverageRow[];
  capabilities: string[];
  datasets: { label: string; capabilities: string[] }[];
  findings: CoverageFinding[];
}

// conns are endpoint-touch sums: a row with both endpoints in the range counts once per endpoint.
interface RangeAgg {
  hosts: Set<string>;
  conns: number;
  caps: Set<string>;
  datasets: Set<string>;
}

const SRC_AGG_SQL =
  `SELECT src_ip AS ip, COUNT(*) AS conns,
          SUM(CASE WHEN dst_port IS NOT NULL THEN 1 ELSE 0 END) AS traffic,
          SUM(CASE WHEN qtype IS NOT NULL OR rcode IS NOT NULL THEN 1 ELSE 0 END) AS dns,
          SUM(CASE WHEN uri IS NOT NULL THEN 1 ELSE 0 END) AS http
   FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL GROUP BY src_ip`;

const DST_AGG_SQL =
  `SELECT dst_ip AS ip, COUNT(*) AS conns
   FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL GROUP BY dst_ip`;

const EXT_SQL =
  `SELECT src_ip AS ip, COUNT(*) AS ext
   FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND ${NOT_PRIVATE_DST}
   GROUP BY src_ip`;

const EGRESS_PROBE_SQL =
  `SELECT 1 FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL AND ${NOT_PRIVATE_DST} LIMIT 1`;

const CAP_PROBE_SQLS = {
  traffic: 'SELECT 1 FROM events WHERE dataset_id = ? AND dst_port IS NOT NULL LIMIT 1',
  dns: 'SELECT 1 FROM events WHERE dataset_id = ? AND (qtype IS NOT NULL OR rcode IS NOT NULL) LIMIT 1',
  http: 'SELECT 1 FROM events WHERE dataset_id = ? AND uri IS NOT NULL LIMIT 1',
} as const;

const hasRow = (db: DatabaseSync, sql: string, datasetId: number): boolean =>
  db.prepare(sql).get(datasetId) !== undefined;

const IP_CAPS: Record<string, string> = { traffic: 'traffic', dns: 'dns', http: 'http' };

function rollup16(by24: Map<string, RangeAgg>): Map<string, RangeAgg> {
  const by16 = new Map<string, string[]>();
  for (const key of by24.keys()) {
    const p16 = v4Prefix(key.split('/')[0], 16)!;
    (by16.get(p16) ?? by16.set(p16, []).get(p16)!).push(key);
  }
  const out = new Map<string, RangeAgg>();
  for (const [p16, keys] of by16) {
    if (keys.length < 8) {
      for (const k of keys) out.set(k, by24.get(k)!);
      continue;
    }
    const merged: RangeAgg = { hosts: new Set(), conns: 0, caps: new Set(), datasets: new Set() };
    for (const k of keys) {
      const a = by24.get(k)!;
      for (const h of a.hosts) merged.hosts.add(h);
      merged.conns += a.conns;
      for (const c of a.caps) merged.caps.add(c);
      for (const d of a.datasets) merged.datasets.add(d);
    }
    out.set(p16, merged);
  }
  return out;
}

const rangeOrder = (a: string, b: string): number => (ip2long(a.split('/')[0]) ?? 0) - (ip2long(b.split('/')[0]) ?? 0);

export function tenantRanges(db: DatabaseSync, tenant: string): TenantRanges {
  const dsRows = db
    .prepare("SELECT id, label FROM datasets WHERE tenant = ? AND kind = 'events' ORDER BY imported_at DESC, id DESC")
    .all(tenant) as { id: number; label: string }[];

  const payloadDatasets = dsRows.map((d) => {
    const caps: string[] = [];
    for (const [sql, name] of [
      [CAP_PROBE_SQLS.traffic, 'traffic'],
      [CAP_PROBE_SQLS.dns, 'dns'],
      [CAP_PROBE_SQLS.http, 'http'],
    ] as const) {
      if (hasRow(db, sql, d.id)) caps.push(name);
    }
    if (hasRow(db, EGRESS_PROBE_SQL, d.id)) caps.push('egress');
    return { label: d.label, capabilities: caps };
  });

  const allCaps = new Set<string>();
  for (const d of payloadDatasets) for (const c of d.capabilities) allCaps.add(c);

  if (dsRows.length === 0) {
    return {
      note: `tenant '${tenant}' has no events datasets - import traffic first`,
      matrix: [], capabilities: [], datasets: [], findings: [],
    };
  }

  const by24 = new Map<string, RangeAgg>();
  // per-range dataset attribution in import order (id ASC), independent of payload ordering
  const idOrder = [...dsRows].sort((a, b) => a.id - b.id);

  for (const ds of idOrder) {
    const touch = (ip: string, count: number, label: string): void => {
      if (!isPrivateV4(ip)) return;
      const key = v4Prefix(ip, 24)!;
      const agg = by24.get(key) ?? { hosts: new Set(), conns: 0, caps: new Set(), datasets: new Set() };
      agg.hosts.add(ip);
      agg.conns += count;
      agg.datasets.add(label);
      by24.set(key, agg);
    };

    for (const r of db.prepare(SRC_AGG_SQL).all(ds.id) as { ip: string; conns: number; traffic: number | null; dns: number | null; http: number | null }[]) {
      touch(r.ip, r.conns, ds.label);
      const key = v4Prefix(r.ip, 24);
      if (key === null || !isPrivateV4(r.ip)) continue;
      const agg = by24.get(key)!;
      for (const col of ['traffic', 'dns', 'http'] as const) {
        if ((r[col] ?? 0) > 0) agg.caps.add(IP_CAPS[col]);
      }
    }
    for (const r of db.prepare(DST_AGG_SQL).all(ds.id) as { ip: string; conns: number }[]) {
      touch(r.ip, r.conns, ds.label);
    }
    for (const r of db.prepare(EXT_SQL).all(ds.id) as { ip: string; ext: number }[]) {
      if (!isPrivateV4(r.ip) || r.ext <= 0) continue;
      const agg = by24.get(v4Prefix(r.ip, 24)!);
      if (agg) agg.caps.add('egress');
    }
  }

  if (by24.size === 0) {
    return {
      note: 'no internal IPv4 addresses observed - range matrix skipped',
      matrix: [], capabilities: [...allCaps].sort(), datasets: payloadDatasets, findings: [],
    };
  }

  const matrix: CoverageRow[] = [...rollup16(by24).entries()]
    .map(([range, agg]) => ({
      range,
      origin: range.endsWith('/16') ? ('auto16' as const) : ('auto24' as const),
      capabilities: [...agg.caps].sort(),
      hosts: agg.hosts.size,
      conns: agg.conns,
      datasets: idOrder.map((d) => d.label).filter((l) => agg.datasets.has(l)),
    }))
    .sort((a, b) => rangeOrder(a.range, b.range));

  const findings: CoverageFinding[] = [];
  for (const row of matrix) {
    const caps = new Set(row.capabilities);
    if (caps.has('traffic') && !caps.has('dns')) {
      findings.push({
        kind: 'dns-dark',
        range: row.range,
        score: 60,
        detail: `range is traffic-visible but no DNS query data from any source covers it - DNS blind spot`,
      });
    } else if (allCaps.size >= 2 && row.capabilities.length === 1) {
      const missing = [...allCaps].filter((c) => c !== row.capabilities[0]);
      findings.push({
        kind: 'narrow-coverage',
        range: row.range,
        score: 50,
        detail: `seen only via ${row.capabilities[0]} - no ${missing.join(' or ')} visibility for this range from any source`,
      });
    }
  }

  return { matrix, capabilities: [...allCaps].sort(), datasets: payloadDatasets, findings };
}
