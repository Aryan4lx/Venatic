// Chokepoint analysis: where does a range's external traffic concentrate, and what
// does that mean for visibility. Egress via an internal hop is reported as a likely
// path (a visibility dependency), never as a proven routing fact.
import type { DatabaseSync } from 'node:sqlite';
import { tenantRanges } from './ranges.js';
import { inferProxies } from './policy.js';

export interface HopInfo {
  ip: string;
  kind: 'proxy' | 'nat';
  clients: number;
  extTargets: number;
}

export interface ChokepointFinding {
  kind: 'range-funnel' | 'bypasser' | 'dark-hop';
  range?: string;
  ip?: string;
  score: number;
  detail: string;
}

export interface RangeEgress {
  range: string;
  extHosts: number;
  direct: number;
  viaHop: number;
  noEgressSeen: number;
  funnelHop: string | null;
  funnelRatio: number;
}

export interface ChokepointsResult {
  note?: string;
  ranges: RangeEgress[];
  hops: HopInfo[];
  resolverHops: string[];
  findings: ChokepointFinding[];
}

const SCOPE_SQL =
  "dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?))";

// Compile-time SQL constants (SQL gate: nothing runtime-built reaches prepare()).
const INTERNAL_LIKE = (col: string): string =>
  `(${col} LIKE '10.%' OR ${col} LIKE '192.168.%' OR ` +
  Array.from({ length: 16 }, (_, i) => `${col} LIKE '172.${16 + i}.%'`).join(' OR ') + ')';

const NOT_PRIVATE_DST =
  `dst_ip NOT LIKE '10.%' AND dst_ip NOT LIKE '192.168.%' AND ` +
  Array.from({ length: 16 }, (_, i) => `dst_ip NOT LIKE '172.${16 + i}.%'`).join(' AND ');

// NAT hop gate: >=5 distinct internal clients fan in to an INTERNAL candidate, then the
// hop fans out itself (checked in TS via EXT_STATS_SQL).
const NAT_CANDIDATES_SQL = `SELECT dst_ip AS hop, COUNT(DISTINCT src_ip) AS clients
  FROM events
  WHERE ${SCOPE_SQL} AND dst_ip IS NOT NULL AND src_ip <> dst_ip
    AND ${INTERNAL_LIKE('src_ip')} AND ${INTERNAL_LIKE('dst_ip')}
  GROUP BY dst_ip HAVING COUNT(DISTINCT src_ip) >= 5`;

const EXT_STATS_SQL = `SELECT COUNT(DISTINCT dst_ip) AS extIps, COUNT(DISTINCT dst_port) AS extPorts,
       COUNT(*) AS extConns, SUM(CASE WHEN dst_port = 53 THEN 1 ELSE 0 END) AS dnsConns
  FROM events
  WHERE ${SCOPE_SQL} AND src_ip = ? AND dst_ip IS NOT NULL AND ${NOT_PRIVATE_DST}`;

const DARK_HOP_SQL = `SELECT 1 FROM events e JOIN datasets d ON e.dataset_id = d.id
  WHERE d.tenant = ? AND d.kind = 'events' AND (e.qtype IS NOT NULL OR e.rcode IS NOT NULL)
    AND (e.src_ip = ? OR e.dst_ip = ?) LIMIT 1`;

const RANGE_HOSTS_SQL = `SELECT src_ip AS s FROM events
  WHERE ${SCOPE_SQL} AND src_ip GLOB ? GROUP BY src_ip`;

const RANGE_DIRECT_SQL = `SELECT src_ip AS s FROM events
  WHERE ${SCOPE_SQL} AND src_ip GLOB ? AND dst_ip IS NOT NULL AND ${NOT_PRIVATE_DST} GROUP BY src_ip`;

const RANGE_HOP_SQL = `SELECT DISTINCT src_ip AS s FROM events
  WHERE ${SCOPE_SQL} AND src_ip GLOB ? AND dst_ip = ?`;

const funnelGlob = (range: string): string => {
  const [net, bits] = range.split('/');
  const octets = Number(bits) === 24 ? 3 : 2;
  return `${net.split('.').slice(0, octets).join('.')}.*`;
};

const NAT_MIN_EXT_IPS = 8;
const NAT_MIN_EXT_PORTS = 3;
const FUNNEL_RATIO = 0.7;
const RESOLVER_SHARE = 0.8;
const MAX_BYPASSERS = 10;

interface ExtStats {
  extIps: number;
  extPorts: number;
  extConns: number;
  dnsConns: number | null;
}

export function tenantChokepoints(db: DatabaseSync, tenant: string): ChokepointsResult {
  const scopeParams: (string | null)[] = [tenant, null, null];
  const ranges = tenantRanges(db, tenant);
  if (ranges.matrix.length === 0) {
    return {
      note: ranges.note ?? 'no internal ranges observed',
      ranges: [], hops: [], resolverHops: [], findings: [],
    };
  }

  const hops: HopInfo[] = [];
  const seenHops = new Set<string>();

  // proxy hops: the proven inferProxies gate, reused as-is
  for (const p of inferProxies(db, tenant)) {
    hops.push({ ip: p.ip, kind: 'proxy', clients: p.clients, extTargets: p.extTargets.length });
    seenHops.add(p.ip);
  }

  // NAT hops: wide internal fan-in AND wide external fan-out on 3+ ports
  const resolverHops: string[] = [];
  const candidates = db.prepare(NAT_CANDIDATES_SQL).all(...scopeParams) as { hop: string; clients: number }[];
  for (const c of candidates) {
    if (seenHops.has(c.hop)) continue; // proxy wins
    // SAFETY: node:sqlite returns Record<string, SQLOutputValue>; the row shape is fixed by EXT_STATS_SQL above.
    const st = db.prepare(EXT_STATS_SQL).all(...scopeParams, c.hop)[0] as unknown as ExtStats;
    if (st.extConns > 0 && (st.dnsConns ?? 0) / st.extConns >= RESOLVER_SHARE) {
      resolverHops.push(c.hop); // DNS resolver, not an egress chokepoint - checked before the port gate
      continue;
    }
    if (st.extIps < NAT_MIN_EXT_IPS || st.extPorts < NAT_MIN_EXT_PORTS) continue;
    hops.push({ ip: c.hop, kind: 'nat', clients: c.clients, extTargets: st.extIps });
    seenHops.add(c.hop);
  }

  const findings: ChokepointFinding[] = [];

  // dark hop: the hop IP never appears in any DNS query data of the tenant
  for (const h of hops) {
    const visible = db.prepare(DARK_HOP_SQL).get(tenant, h.ip, h.ip) !== undefined;
    if (!visible) {
      findings.push({
        kind: 'dark-hop',
        ip: h.ip,
        score: 65,
        detail: `${h.ip} never appears in DNS query data from any source - its lookups (and its clients' paths) may be invisible`,
      });
    }
  }

  const out: RangeEgress[] = [];
  for (const row of ranges.matrix) {
    const glob = funnelGlob(row.range);
    const allHosts = new Set(
      (db.prepare(RANGE_HOSTS_SQL).all(...scopeParams, glob) as { s: string }[]).map((r) => r.s),
    );
    const directHosts = new Set(
      (db.prepare(RANGE_DIRECT_SQL).all(...scopeParams, glob) as { s: string }[]).map((r) => r.s),
    );
    // hosts touching any hop (few hops -> one small query per hop)
    const hopTouch = new Map<string, Set<string>>();
    for (const h of seenHops) {
      const rows = db.prepare(RANGE_HOP_SQL).all(...scopeParams, glob, h) as { s: string }[];
      for (const r of rows) {
        if (!hopTouch.has(r.s)) hopTouch.set(r.s, new Set());
        hopTouch.get(r.s)!.add(h);
      }
    }

    const extReach = new Set<string>([...directHosts, ...hopTouch.keys()]);
    // mediated per hop: hosts that touch the hop and never go direct
    const mediated = new Map<string, number>();
    for (const [host, hs] of hopTouch) {
      if (directHosts.has(host)) continue;
      for (const h of hs) mediated.set(h, (mediated.get(h) ?? 0) + 1);
    }

    let funnelHop: string | null = null;
    let funnelRatio = 0;
    if (extReach.size > 0 && mediated.size > 0) {
      const [best, count] = [...mediated.entries()].sort((a, b) => b[1] - a[1])[0];
      const ratio = count / extReach.size;
      if (ratio >= FUNNEL_RATIO) {
        funnelHop = best;
        funnelRatio = ratio;
        findings.push({
          kind: 'range-funnel',
          range: row.range,
          score: 70,
          detail: `${count} of ${extReach.size} external-reaching hosts in ${row.range} likely egress via ${best} - visibility depends on what sensors see at that hop`,
        });
        // bypassers: hosts in a funnel range that go direct AND use the hop
        const bypassers = [...directHosts].filter((s) => hopTouch.has(s)).slice(0, MAX_BYPASSERS);
        for (const b of bypassers) {
          findings.push({
            kind: 'bypasser',
            range: row.range,
            ip: b,
            score: 75,
            detail: `${b} goes direct to external while the rest of ${row.range} funnels via ${funnelHop} - policy bypass or NAT exception`,
          });
        }
      }
    }

    out.push({
      range: row.range,
      extHosts: extReach.size,
      direct: directHosts.size,
      viaHop: [...mediated.values()].reduce((a, b) => a + b, 0),
      noEgressSeen: Math.max(0, allHosts.size - extReach.size),
      funnelHop,
      funnelRatio,
    });
  }

  return { ranges: out, hops, resolverHops, findings };
}
