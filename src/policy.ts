// Policy hunt: judge the selected window against the tenant's own learned history.
// Answers "what should this network look like" violations - workstations acting as
// servers, clients bypassing their inferred proxy, first-ever contacts, silent hosts.
import type { DatabaseSync } from 'node:sqlite';
import { hostRoles } from './netmap.js';
import { isInternalIp, tenantProfile } from './profile.js';

export interface PolicyFinding {
  kind: 'client-as-server' | 'proxy-bypass' | 'first-contact' | 'silent-host';
  src_ip: string;
  dst_ip: string | null;
  dst_port: number | null;
  conns: number;
  score: number;
  detail: string;
}

export interface PolicyOpts {
  limit?: number;
}

// Module-level constants so no user input ever lands inside the SQL text.
const SERVICE_PORT_SQL = '22,53,80,88,135,139,389,443,445,464,636,1433,3306,3389,5432,5900,5985,5986,8080';
const PROXY_PORT_SQL = '1080,3128,8080,8888';
const WEB_PORT_SQL = '80,443';
const SCOPE_SQL =
  "dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?))";

// Full statements live at module level (port lists are compile-time constants) so no
// interpolation happens at any prepare() call site.
const CLIENT_AS_SERVER_SQL = `SELECT dst_ip AS ip, COUNT(*) AS conns, COUNT(DISTINCT src_ip) AS peers
  FROM events
  WHERE dataset_id = ? AND dst_port IN (${SERVICE_PORT_SQL}) AND dst_ip IS NOT NULL AND src_ip <> dst_ip
  GROUP BY dst_ip HAVING COUNT(DISTINCT src_ip) >= 2`;
const HIST_PAIRS_SQL = `SELECT src_ip AS s, dst_ip AS d, dst_port AS p FROM events
  WHERE ${SCOPE_SQL} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
  GROUP BY src_ip, dst_ip, dst_port`;
const PROXY_CANDIDATES_SQL = `SELECT dst_ip AS p, COUNT(DISTINCT src_ip) AS clients
  FROM events
  WHERE ${SCOPE_SQL} AND dst_port IN (${PROXY_PORT_SQL}) AND dst_ip IS NOT NULL AND src_ip <> dst_ip
  GROUP BY dst_ip HAVING COUNT(DISTINCT src_ip) >= 3`;
const PROXY_USERS_SQL = `SELECT DISTINCT src_ip AS u FROM events
  WHERE ${SCOPE_SQL} AND dst_ip = ? AND dst_port IN (${PROXY_PORT_SQL}) AND src_ip <> dst_ip`;
const PROXY_EXT_SQL = `SELECT DISTINCT dst_ip AS d FROM events
  WHERE ${SCOPE_SQL} AND src_ip = ? AND dst_port IN (${WEB_PORT_SQL}) AND dst_ip IS NOT NULL`;
const DIRECT_EGRESS_SQL = `SELECT src_ip AS s, dst_ip AS d, dst_port AS p, COUNT(*) AS n FROM events
  WHERE dataset_id = ? AND dst_port IN (${WEB_PORT_SQL}) AND dst_ip IS NOT NULL AND src_ip <> dst_ip
  GROUP BY src_ip, dst_ip, dst_port`;

/** A host the heuristic believes acts as a web proxy for its peers. Always presented as "inferred". */
export interface InferredProxy {
  ip: string;
  clients: number;
  /** distinct external web targets it fetched for its users */
  extTargets: string[];
  users: string[];
}

/**
 * Proxy inference from history: inbound proxy-port conns from >=3 distinct peers AND outbound
 * fan-out to >=8 distinct external web targets. Reused by huntPolicy and the profile summary.
 */
export function inferProxies(db: DatabaseSync, tenant: string, excludeDatasetId?: number): InferredProxy[] {
  const scopeParams: (string | number | null)[] = [tenant, excludeDatasetId ?? null, excludeDatasetId ?? null];
  const out: InferredProxy[] = [];
  const candidates = db.prepare(PROXY_CANDIDATES_SQL).all(...scopeParams) as { p: string; clients: number }[];
  for (const c of candidates) {
    const users = db.prepare(PROXY_USERS_SQL).all(...scopeParams, c.p) as { u: string }[];
    const ext = db.prepare(PROXY_EXT_SQL).all(...scopeParams, c.p) as { d: string }[];
    const extSet = new Set(ext.map((r) => r.d).filter((d) => !isInternalIp(d)));
    if (extSet.size < 8) continue;
    out.push({ ip: c.p, clients: c.clients, extTargets: [...extSet], users: [...new Set(users.map((r) => r.u))].sort() });
  }
  return out;
}

export function huntPolicy(db: DatabaseSync, tenant: string, datasetId: number, opts: PolicyOpts = {}): PolicyFinding[] {
  const limit = opts.limit ?? 25;
  const findings: PolicyFinding[] = [];

  const win = db
    .prepare('SELECT MIN(ts) AS lo, MAX(ts) AS hi FROM events WHERE dataset_id = ? AND ts IS NOT NULL')
    .get(datasetId) as { lo: number | null; hi: number | null };

  // -- window-only rules (no history needed) --

  // client-as-server: service-port fan-in arriving at hosts whose role is client
  const roles = hostRoles(db, datasetId);
  const inbound = db
    .prepare(CLIENT_AS_SERVER_SQL)
    .all(datasetId) as { ip: string; conns: number; peers: number }[];
  for (const r of inbound) {
    if (roles.get(r.ip) !== 'client') continue;
    findings.push({
      kind: 'client-as-server',
      src_ip: r.ip,
      dst_ip: null,
      dst_port: null,
      conns: r.conns,
      score: Math.min(90, 60 + (r.peers - 2) * 5),
      detail: `${r.peers} distinct peers sent service-port traffic to this client (workstation exposing services)`,
    });
  }

  // silent-host: busy in the first half, dark in the final quarter
  if (win.lo !== null && win.hi !== null && win.hi > win.lo) {
    const mid = win.lo + (win.hi - win.lo) * 0.5;
    const q3 = win.lo + (win.hi - win.lo) * 0.75;
    const silent = db
      .prepare(
        `SELECT ip, SUM(CASE WHEN ts < ? THEN 1 ELSE 0 END) AS early
         FROM (
           SELECT src_ip AS ip, ts FROM events WHERE dataset_id = ? AND ts IS NOT NULL AND src_ip IS NOT NULL
           UNION ALL
           SELECT dst_ip AS ip, ts FROM events WHERE dataset_id = ? AND ts IS NOT NULL AND dst_ip IS NOT NULL
         )
         GROUP BY ip
          HAVING SUM(CASE WHEN ts < ? THEN 1 ELSE 0 END) >= 6 AND SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) = 0
               AND COUNT(DISTINCT CASE WHEN ts < ? THEN ts / 60000 END) >= 6`,
      )
      .all(mid, datasetId, datasetId, mid, q3, mid) as { ip: string; early: number }[];
    for (const r of silent) {
      findings.push({
        kind: 'silent-host',
        src_ip: r.ip,
        dst_ip: null,
        dst_port: null,
        conns: r.early,
        score: 55,
        detail: `active across ${r.early} events in the first half, silent in the final quarter - endpoint went dark or visibility was lost`,
      });
    }
  }

  // -- history-aware rules (tenant profile minus the window under review) --

  const scopeParams: (string | number | null)[] = [tenant, datasetId, datasetId];
  const histCount = db
    .prepare(`SELECT COUNT(*) AS n FROM datasets WHERE tenant = ? AND kind = 'events' AND (? IS NULL OR id <> ?)`)
    .get(...scopeParams) as { n: number };
  if (Number(histCount.n) > 0) {
    // first-contact: (src, dst, port) triple never seen in tenant history
    const profile = tenantProfile(db, tenant, datasetId);
    const histPairs = db
      .prepare(HIST_PAIRS_SQL)
      .all(...scopeParams) as { s: string; d: string; p: number | null }[];
    const pairSet = new Set(histPairs.map((r) => `${r.s}|${r.d}|${r.p}`));
    const winPairs = db
      .prepare(
        `SELECT src_ip AS s, dst_ip AS d, dst_port AS p, COUNT(*) AS n FROM events
         WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND src_ip <> dst_ip
         GROUP BY src_ip, dst_ip, dst_port`,
      )
      .all(datasetId) as { s: string; d: string; p: number | null; n: number }[];
    for (const r of winPairs) {
      if (pairSet.has(`${r.s}|${r.d}|${r.p}`)) continue;
      const hp = profile.get(r.s);
      if (!hp || hp.peers < 5) continue; // unestablished hosts produce only noise here
      const external = !isInternalIp(r.d);
      const newPort = r.p !== null && !hp.ports.has(r.p);
      findings.push({
        kind: 'first-contact',
        src_ip: r.s,
        dst_ip: r.d,
        dst_port: r.p,
        conns: r.n,
        score: Math.min(85, 45 + (external ? 15 : 0) + (newPort ? 10 : 0)),
        detail: `first-ever contact: ${r.n} conns to a peer never seen in tenant history${external ? ' (external)' : ''}${newPort ? ` (new port ${r.p})` : ''}`,
      });
    }

    // proxy-bypass: inferred proxies from history, flag clients that used them going direct instead
    const proxies = inferProxies(db, tenant, datasetId);
    const proxyIps = new Set(proxies.map((p) => p.ip));
    for (const proxy of proxies) {
      const extSet = new Set(proxy.extTargets);
      const userSet = new Set(proxy.users);
      const direct = db
        .prepare(DIRECT_EGRESS_SQL)
        .all(datasetId) as { s: string; d: string; p: number | null; n: number }[];
      for (const r of direct) {
        // skip the proxy itself, other inferred proxies, external sources (scanners),
        // non-clients of this proxy, and internal targets
        if (proxyIps.has(r.s) || !userSet.has(r.s) || isInternalIp(r.d) || !isInternalIp(r.s)) continue;
        const sameTarget = extSet.has(r.d);
        findings.push({
          kind: 'proxy-bypass',
          src_ip: r.s,
          dst_ip: r.d,
          dst_port: r.p,
          conns: r.n,
          score: sameTarget ? 100 : 70,
          detail: sameTarget
            ? `direct :${r.p ?? '?'} to ${r.d} - a target historically reached via inferred proxy ${proxy.ip}`
            : `direct :${r.p ?? '?'} to ${r.d} - this client historically used inferred proxy ${proxy.ip}, not direct egress`,
        });
      }
    }
  }

  findings.sort((a, b) => b.score - a.score || b.conns - a.conns || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}
