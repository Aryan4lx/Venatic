import type { DatabaseSync } from 'node:sqlite';
import { SERVICE_PORTS } from './netmap.js';

/** RFC1918 / loopback check. IPv6 and garbage are external (log-derived zones are the only authoritative internal marker). */
export function isInternalIp(ip: string | null | undefined): boolean {
  if (!ip) return false;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a > 255 || b > 255) return false;
  if (a === 127) return true; // loopback
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

/** Learned per-host behavior across every events dataset of a tenant (optionally excluding the window under review). */
export interface HostProfile {
  ip: string;
  /** distinct destinations this host has contacted */
  peers: number;
  peerIps: Set<string>;
  ports: Set<number>;
  /** distinct non-internal peers */
  extPeerCount: number;
  /** total events involving this host, inbound + outbound */
  conns: number;
  bytes: number;
  inboundServiceConns: number;
  inboundServicePeers: number;
  firstSeenMs: number | null;
  lastSeenMs: number | null;
  /** how many of the tenant's events datasets carry this host */
  datasetsSeen: number;
}

/**
 * Per-host behavior model over the tenant's history. Aggregate-first: grouped queries scoped by a
 * fully parameterized tenant subselect (no interpolated IN-lists), JS merges.
 */
export function tenantProfile(db: DatabaseSync, tenant: string, excludeDatasetId?: number): Map<string, HostProfile> {
  const profile = new Map<string, HostProfile>();
  const scopeParams: (string | number | null)[] = [tenant, excludeDatasetId ?? null, excludeDatasetId ?? null];
  const scoped = db
    .prepare("SELECT COUNT(*) AS n FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?)")
    .get(...scopeParams) as { n: number };
  if (Number(scoped.n) === 0) return profile;

  // outbound peer/port behavior: src host -> dst peers/ports (totals live in dsRows)
  const out = db
    .prepare(
      `SELECT DISTINCT src_ip AS ip, dst_ip AS peer, dst_port AS port
       FROM events
       WHERE dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?))
         AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
       GROUP BY src_ip, dst_ip, dst_port`,
    )
    .all(...scopeParams) as { ip: string; peer: string; port: number | null }[];

  // inbound service-port behavior: who reaches this host on its service surface?
  const inn = db
    .prepare(
      `SELECT dst_ip AS ip, src_ip AS peer, dst_port AS port, COUNT(*) AS n
       FROM events
       WHERE dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?))
         AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL
       GROUP BY dst_ip, src_ip, dst_port`,
    )
    .all(...scopeParams) as { ip: string; peer: string; port: number | null; n: number }[];

  // per-(ip,peer) rollup so peers/datasetsSeen stay distinct-accurate; dsRows carries the
  // bidirectional totals (a host's stamps/traffic must include events where it is the dst)
  const roll = new Map<string, { peers: Set<string>; extPeers: Set<string>; ds: Set<number>; conns: number; bytes: number; first: number | null; last: number | null }>();
  const dsRows = db
    .prepare(
      `SELECT ip, dataset_id AS ds, COUNT(*) AS n,
              SUM(COALESCE(bytes_sent, 0) + COALESCE(bytes_recv, 0)) AS b,
              MIN(ts) AS f, MAX(ts) AS l
       FROM (
         SELECT src_ip AS ip, dataset_id, ts, bytes_sent, bytes_recv FROM events
         WHERE dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?)) AND src_ip IS NOT NULL
         UNION ALL
         SELECT dst_ip AS ip, dataset_id, ts, bytes_sent, bytes_recv FROM events
         WHERE dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?)) AND dst_ip IS NOT NULL
       ) GROUP BY ip, dataset_id`,
    )
    .all(...scopeParams, ...scopeParams) as { ip: string; ds: number; n: number; b: number | null; f: number | null; l: number | null }[];
  for (const r of dsRows) {
    const e = roll.get(r.ip) ?? { peers: new Set<string>(), extPeers: new Set<string>(), ds: new Set<number>(), conns: 0, bytes: 0, first: null, last: null };
    e.ds.add(r.ds);
    e.conns += r.n;
    e.bytes += Number(r.b ?? 0);
    if (r.f !== null && (e.first === null || r.f < e.first)) e.first = r.f;
    if (r.l !== null && (e.last === null || r.l > e.last)) e.last = r.l;
    roll.set(r.ip, e);
  }

  const get = (ip: string): HostProfile => {
    let p = profile.get(ip);
    if (!p) {
      p = { ip, peers: 0, peerIps: new Set(), ports: new Set(), extPeerCount: 0, conns: 0, bytes: 0, inboundServiceConns: 0, inboundServicePeers: 0, firstSeenMs: null, lastSeenMs: null, datasetsSeen: 0 };
      profile.set(ip, p);
    }
    return p;
  };

  for (const r of out) {
    const p = get(r.ip);
    p.peerIps.add(r.peer);
    if (r.port !== null) p.ports.add(r.port);
    const e = roll.get(r.ip) ?? { peers: new Set<string>(), extPeers: new Set<string>(), ds: new Set<number>(), conns: 0, bytes: 0, first: null, last: null };
    e.peers.add(r.peer);
    if (!isInternalIp(r.peer)) e.extPeers.add(r.peer);
    roll.set(r.ip, e);
  }

  for (const r of inn) {
    if (!SERVICE_PORTS.has(Number(r.port))) continue;
    get(r.ip).inboundServiceConns += r.n;
  }
  // distinct inbound service peers: count per (ip, peer) then collapse per ip
  const inPeers = new Map<string, Set<string>>();
  for (const r of inn) {
    if (!SERVICE_PORTS.has(Number(r.port))) continue;
    const set = inPeers.get(r.ip) ?? new Set<string>();
    set.add(r.peer);
    inPeers.set(r.ip, set);
  }
  for (const [ip, set] of inPeers) get(ip).inboundServicePeers = set.size;

  for (const [ip, e] of roll) {
    const p = get(ip);
    p.peers = e.peers.size;
    p.extPeerCount = e.extPeers.size;
    p.datasetsSeen = e.ds.size;
    p.conns = e.conns;
    p.bytes = e.bytes;
    p.firstSeenMs = e.first;
    p.lastSeenMs = e.last;
  }

  return profile;
}
