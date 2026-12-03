import type { DatabaseSync } from 'node:sqlite';
import type { Row } from './store.js';

/** Heuristic host role: log-derived only, never invented. */
export type Role = 'server' | 'client' | 'unknown';

/** Ports that mark a receiving host as a likely server (enterprise service surface). */
const SERVICE_PORT_LIST = [22, 53, 80, 88, 135, 139, 389, 443, 445, 464, 636, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 8080];

export const SERVICE_PORTS: ReadonlySet<number> = new Set(SERVICE_PORT_LIST);

// static literal built once from the constant list - no runtime interpolation reaches prepare
const SERVERS_SQL = `SELECT DISTINCT dst_ip FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL AND dst_port IN (${SERVICE_PORT_LIST.join(',')})`;

/**
 * Role per host within one dataset window (host identity = ip per window).
 * server = appeared as dst_ip of an event whose dst_port is in SERVICE_PORTS;
 * client = never did; unknown = fewer than 2 events regardless of ports.
 */
export function hostRoles(db: DatabaseSync, datasetId: number): Map<string, Role> {
  const roles = new Map<string, Role>();
  const counts = db
    .prepare(
      `SELECT ip, SUM(n) AS n FROM (
         SELECT src_ip AS ip, COUNT(*) AS n FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL GROUP BY src_ip
         UNION ALL
         SELECT dst_ip AS ip, COUNT(*) AS n FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL GROUP BY dst_ip
       ) GROUP BY ip`,
    )
    .all(datasetId, datasetId) as Row[];
  for (const r of counts) roles.set(String(r.ip), Number(r.n) < 2 ? 'unknown' : 'client');
  const servers = db.prepare(SERVERS_SQL).all(datasetId) as Row[];
  for (const r of servers) {
    const ip = String(r.dst_ip);
    if (roles.get(ip) !== 'unknown') roles.set(ip, 'server');
  }
  return roles;
}

export interface HostRow {
  ip: string;
  role: Role;
  peers: number;
  conns: number;
  bytes: number;
  names: string[];
  firstSeenMs: number | null;
  lastSeenMs: number | null;
}

interface HostStats {
  peers: number;
  conns: number;
  bytes: number;
  names: Set<string>;
  first: number | null;
  last: number | null;
}

/** Per-host activity rollup for one dataset window, sorted by bytes desc. Aggregate-first: SQL groups, JS stays O(hosts). */
export function hostInventory(db: DatabaseSync, datasetId: number): HostRow[] {
  const roles = hostRoles(db, datasetId);
  const stats = new Map<string, HostStats>();
  const traffic = db
    .prepare(
      `SELECT ip, SUM(n) AS conns, SUM(b) AS bytes, MIN(f) AS first, MAX(l) AS last FROM (
         SELECT src_ip AS ip, COUNT(*) AS n, SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)) AS b, MIN(ts) AS f, MAX(ts) AS l
           FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL GROUP BY src_ip
         UNION ALL
         SELECT dst_ip AS ip, COUNT(*) AS n, SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)) AS b, MIN(ts) AS f, MAX(ts) AS l
           FROM events WHERE dataset_id = ? AND dst_ip IS NOT NULL GROUP BY dst_ip
       ) GROUP BY ip`,
    )
    .all(datasetId, datasetId) as Row[];
  for (const r of traffic) {
    stats.set(String(r.ip), {
      peers: 0,
      conns: Number(r.conns),
      bytes: Number(r.bytes),
      names: new Set(),
      first: r.first === null ? null : Number(r.first),
      last: r.last === null ? null : Number(r.last),
    });
  }
  const peerRows = db
    .prepare(
      `SELECT ip, SUM(peers) AS peers FROM (
         SELECT src_ip AS ip, COUNT(DISTINCT dst_ip) AS peers FROM events
          WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL GROUP BY src_ip
         UNION ALL
         SELECT dst_ip AS ip, COUNT(DISTINCT src_ip) AS peers FROM events
          WHERE dataset_id = ? AND dst_ip IS NOT NULL AND src_ip IS NOT NULL GROUP BY dst_ip
       ) GROUP BY ip`,
    )
    .all(datasetId, datasetId) as Row[];
  for (const r of peerRows) {
    const s = stats.get(String(r.ip));
    if (s) s.peers = Number(r.peers);
  }
  const nameRows = db
    .prepare(
      `SELECT ip, name FROM (
         SELECT src_ip AS ip, dst_host AS name FROM events
          WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_host IS NOT NULL GROUP BY src_ip, dst_host
         UNION ALL
         SELECT dst_ip AS ip, dst_host AS name FROM events
          WHERE dataset_id = ? AND dst_ip IS NOT NULL AND dst_host IS NOT NULL GROUP BY dst_ip, dst_host
       ) GROUP BY ip, name`,
    )
    .all(datasetId, datasetId) as Row[];
  for (const r of nameRows) stats.get(String(r.ip))?.names.add(String(r.name));
  const rows: HostRow[] = [];
  for (const [ip, s] of stats) {
    rows.push({
      ip,
      role: roles.get(ip) ?? 'unknown',
      peers: s.peers,
      conns: s.conns,
      bytes: s.bytes,
      names: [...s.names].sort(),
      firstSeenMs: s.first,
      lastSeenMs: s.last,
    });
  }
  rows.sort((a, b) => b.bytes - a.bytes || a.ip.localeCompare(b.ip));
  return rows;
}
