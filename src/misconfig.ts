// Misconfiguration hunt: traffic shapes that are policy/config smells rather than
// attacker tradecraft - clients bypassing internal DNS, cleartext protocols leaving
// the network, risky services reachable from outside, guest zones crossing inside.
import type { DatabaseSync } from 'node:sqlite';
import { isInternalIp } from './profile.js';
import { v4Prefix } from './ranges.js';
import { c, formatBytes } from './hunts.js';

export type MisconfigKind = 'dns-bypass' | 'cleartext-egress' | 'exposed-service' | 'zone-crossing' | 'ip-visibility-gap' | 'zone-path-outlier';

export interface MisconfigFinding {
  kind: MisconfigKind;
  src_ip: string;
  dst_ip: string | null;
  dst_port: number | null;
  /** "guest -> lan" when the source carries firewall zones, else null */
  zones: string | null;
  /** distinct peers/sources behind the aggregate */
  peers: number;
  conns: number;
  bytes: number;
  score: number;
  detail: string;
}

export interface MisconfigOpts {
  limit?: number;
}

const CLEARTEXT_PORTS: Readonly<Record<number, string>> = {
  21: 'FTP', 23: 'Telnet', 69: 'TFTP', 161: 'SNMP', 389: 'LDAP', 445: 'SMB', 513: 'rlogin', 514: 'rsh',
};
const EXPOSED_PORTS: Readonly<Record<number, string>> = {
  23: 'Telnet', 135: 'MS-RPC', 139: 'NetBIOS', 161: 'SNMP', 389: 'LDAP', 445: 'SMB', 636: 'LDAPS',
  1433: 'MSSQL', 1434: 'MSSQL Browser', 1521: 'Oracle', 2049: 'NFS', 3306: 'MySQL', 5432: 'Postgres',
  6379: 'Redis', 9200: 'Elasticsearch', 9300: 'Elasticsearch', 11211: 'Memcached', 2375: 'Docker API', 27017: 'MongoDB',
};
const CLEARTEXT_BASE: Readonly<Record<number, number>> = { 21: 75, 23: 90, 69: 75, 161: 70, 389: 80, 445: 90, 513: 85, 514: 85 };
const EXPOSED_BASE: Readonly<Record<number, number>> = {
  23: 90, 135: 80, 139: 80, 161: 70, 389: 75, 636: 75, 445: 90, 1433: 85, 1434: 80, 1521: 85,
  2049: 80, 3306: 85, 5432: 85, 6379: 85, 9200: 85, 9300: 80, 11211: 80, 2375: 90, 27017: 85,
};

const GUEST_ZONE_RE = /guest|iot|byod|wifi|wireless|visitor|cafe/i;
const EXTERNAL_ZONE_RE = /wan|untrust|external|internet|outside/i;

// Port lists are module-level compile-time constants: no runtime string ever reaches prepare().
const CLEARTEXT_PORT_SQL = Object.keys(CLEARTEXT_PORTS).join(',');
const EXPOSED_PORT_SQL = Object.keys(EXPOSED_PORTS).join(',');

const DNS_BYPASS_SQL = `SELECT src_ip, dst_ip, COUNT(*) AS conns,
  COALESCE(SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)),0) AS bytes
  FROM events
  WHERE dataset_id = ? AND dst_port = 53 AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
  GROUP BY src_ip, dst_ip ORDER BY conns DESC, dst_ip`;

const CLEARTEXT_SQL = `SELECT src_ip, dst_ip, dst_port, COUNT(*) AS conns,
  COALESCE(SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)),0) AS bytes
  FROM events
  WHERE dataset_id = ? AND dst_port IN (${CLEARTEXT_PORT_SQL}) AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
  GROUP BY src_ip, dst_ip, dst_port ORDER BY conns DESC, dst_ip`;

const EXPOSED_SQL = `SELECT src_ip, dst_ip, dst_port, COUNT(*) AS conns,
  COALESCE(SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)),0) AS bytes
  FROM events
  WHERE dataset_id = ? AND dst_port IN (${EXPOSED_PORT_SQL}) AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
  GROUP BY src_ip, dst_ip, dst_port ORDER BY conns DESC, src_ip`;

const ZONE_SQL = `SELECT src_zone, dst_zone, COUNT(*) AS conns, COUNT(DISTINCT src_ip) AS srcs,
  COUNT(DISTINCT dst_ip) AS dsts, MIN(src_ip) AS sample_src, MIN(dst_ip) AS sample_dst,
  COALESCE(SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)),0) AS bytes
  FROM events
  WHERE dataset_id = ? AND src_zone IS NOT NULL AND dst_zone IS NOT NULL AND src_zone <> dst_zone
  GROUP BY src_zone, dst_zone ORDER BY conns DESC`;

const SRC_CAPS_SQL = `SELECT src_ip, COUNT(*) AS events,
  SUM(CASE WHEN dst_port IS NOT NULL OR bytes_sent IS NOT NULL OR bytes_recv IS NOT NULL THEN 1 ELSE 0 END) AS traffic,
  SUM(CASE WHEN dst_port = 53 OR qtype IS NOT NULL OR rcode IS NOT NULL THEN 1 ELSE 0 END) AS dns,
  COALESCE(SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)),0) AS bytes
  FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL GROUP BY src_ip`;

const RANGE_ZONE_SQL = `SELECT src_ip, src_zone, COUNT(*) AS conns,
  COALESCE(SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)),0) AS bytes
  FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL AND src_zone IS NOT NULL AND src_zone <> ''
  GROUP BY src_ip, src_zone`;

type LedgerRow = { src_ip: string; dst_ip: string; dst_port?: number | null; conns: number; bytes: number };
type SrcCapsRow = { src_ip: string; events: number; traffic: number; dns: number; bytes: number };
type RangeZoneRow = { src_ip: string; src_zone: string; conns: number; bytes: number };

export function huntMisconfig(db: DatabaseSync, datasetId: number, opts: MisconfigOpts = {}): MisconfigFinding[] {
  const limit = opts.limit ?? 50;
  const findings: MisconfigFinding[] = [];

  // dns-bypass: internal host querying an external resolver directly
  const dns = db.prepare(DNS_BYPASS_SQL).all(datasetId) as LedgerRow[];
  const dnsAcc = new Map<string, { resolvers: Map<string, number>; conns: number; bytes: number }>();
  for (const r of dns) {
    if (!isInternalIp(r.src_ip) || isInternalIp(r.dst_ip)) continue;
    const a = dnsAcc.get(r.src_ip) ?? { resolvers: new Map<string, number>(), conns: 0, bytes: 0 };
    a.resolvers.set(r.dst_ip, (a.resolvers.get(r.dst_ip) ?? 0) + Number(r.conns));
    a.conns += Number(r.conns);
    a.bytes += Number(r.bytes);
    dnsAcc.set(r.src_ip, a);
  }
  for (const [src, a] of dnsAcc) {
    const resolvers = [...a.resolvers.entries()].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]));
    const score = Math.min(85, 55 + Math.min(15, 5 * (a.resolvers.size - 1)) + (a.conns >= 10 ? 5 : 0) + (a.conns >= 100 ? 5 : 0));
    findings.push({
      kind: 'dns-bypass',
      src_ip: src,
      dst_ip: resolvers[0][0],
      dst_port: 53,
      zones: null,
      peers: a.resolvers.size,
      conns: a.conns,
      bytes: a.bytes,
      score,
      detail: `queried ${a.resolvers.size} external DNS resolver(s) directly (e.g. ${resolvers[0][0]}) across ${a.conns} query event(s) - bypasses internal resolvers and DNS filtering (check DHCP/DNS settings)`,
    });
  }

  // cleartext-egress: legacy plaintext protocol leaving the network
  const clear = db.prepare(CLEARTEXT_SQL).all(datasetId) as LedgerRow[];
  const clearAcc = new Map<string, { port: number; dsts: Map<string, number>; conns: number; bytes: number }>();
  for (const r of clear) {
    if (!isInternalIp(r.src_ip) || isInternalIp(r.dst_ip)) continue;
    const port = Number(r.dst_port);
    const key = `${r.src_ip}|${port}`;
    const a = clearAcc.get(key) ?? { port, dsts: new Map<string, number>(), conns: 0, bytes: 0 };
    a.dsts.set(r.dst_ip, (a.dsts.get(r.dst_ip) ?? 0) + Number(r.conns));
    a.conns += Number(r.conns);
    a.bytes += Number(r.bytes);
    clearAcc.set(key, a);
  }
  for (const [key, a] of clearAcc) {
    const src = key.split('|')[0];
    const dsts = [...a.dsts.entries()].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]));
    const protoName = CLEARTEXT_PORTS[a.port];
    const score = Math.min(95, CLEARTEXT_BASE[a.port] + (dsts.length > 1 ? 5 : 0));
    findings.push({
      kind: 'cleartext-egress',
      src_ip: src,
      dst_ip: dsts[0][0],
      dst_port: a.port,
      zones: null,
      peers: dsts.length,
      conns: a.conns,
      bytes: a.bytes,
      score,
      detail: `${protoName} (cleartext) egress to ${dsts.length} external host(s) on :${a.port} across ${a.conns} conn(s), ${formatBytes(a.bytes)} - legacy plaintext protocol crossing the perimeter`,
    });
  }

  // exposed-service: outside sources reaching internal hosts on risky non-remote-access service ports
  const exposed = db.prepare(EXPOSED_SQL).all(datasetId) as LedgerRow[];
  const expAcc = new Map<string, { dst: string; port: number; srcs: Map<string, number>; conns: number; bytes: number }>();
  for (const r of exposed) {
    if (isInternalIp(r.src_ip) || !isInternalIp(r.dst_ip)) continue;
    const port = Number(r.dst_port);
    const key = `${r.dst_ip}|${port}`;
    const a = expAcc.get(key) ?? { dst: r.dst_ip, port, srcs: new Map<string, number>(), conns: 0, bytes: 0 };
    a.srcs.set(r.src_ip, (a.srcs.get(r.src_ip) ?? 0) + Number(r.conns));
    a.conns += Number(r.conns);
    a.bytes += Number(r.bytes);
    expAcc.set(key, a);
  }
  for (const a of expAcc.values()) {
    const srcs = [...a.srcs.entries()].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]));
    const svcName = EXPOSED_PORTS[a.port];
    const score = Math.min(95, EXPOSED_BASE[a.port] + (srcs.length >= 3 ? 5 : 0));
    findings.push({
      kind: 'exposed-service',
      src_ip: srcs[0][0],
      dst_ip: a.dst,
      dst_port: a.port,
      zones: null,
      peers: srcs.length,
      conns: a.conns,
      bytes: a.bytes,
      score,
      detail: `internal host exposes ${svcName} :${a.port} to ${srcs.length} external source(s) (${a.conns} conn(s), ${formatBytes(a.bytes)}) - if this traffic is allowed, the service is internet-reachable; verify the firewall rule`,
    });
  }

  // zone-crossing: guest/wireless zone reaching non-guest, non-external zones
  const zones = db.prepare(ZONE_SQL).all(datasetId) as {
    src_zone: string; dst_zone: string; conns: number; srcs: number; dsts: number;
    sample_src: string | null; sample_dst: string | null; bytes: number;
  }[];
  for (const z of zones) {
    if (!GUEST_ZONE_RE.test(z.src_zone)) continue;
    if (GUEST_ZONE_RE.test(z.dst_zone) || EXTERNAL_ZONE_RE.test(z.dst_zone)) continue;
    const score = Math.min(85, 65 + (z.srcs >= 3 ? 5 : 0) + (z.srcs >= 10 ? 5 : 0));
    findings.push({
      kind: 'zone-crossing',
      src_ip: z.sample_src ?? '-',
      dst_ip: z.sample_dst,
      dst_port: null,
      zones: `${z.src_zone} -> ${z.dst_zone}`,
      peers: z.srcs,
      conns: Number(z.conns),
      bytes: Number(z.bytes),
      score,
      detail: `guest/wireless zone '${z.src_zone}' reached '${z.dst_zone}' (${z.srcs} source(s) -> ${z.dsts} host(s), ${Number(z.conns)} conn(s)) - check the firewall rule permitting this crossing`,
    });
  }

  // ip-visibility-gap: range sees DNS from several hosts, but an active host in
  // that range has traffic rows only - a per-IP visibility or filter gap, not proof of compromise.
  const srcCaps = db.prepare(SRC_CAPS_SQL).all(datasetId) as SrcCapsRow[];
  const capabilityRanges = new Map<string, { dnsHosts: Set<string>; activeHosts: number }>();
  for (const r of srcCaps) {
    if (!isInternalIp(r.src_ip)) continue;
    const range = v4Prefix(r.src_ip, 24);
    if (!range) continue;
    const a = capabilityRanges.get(range) ?? { dnsHosts: new Set<string>(), activeHosts: 0 };
    a.activeHosts++;
    if (Number(r.dns) > 0) a.dnsHosts.add(r.src_ip);
    capabilityRanges.set(range, a);
  }
  for (const r of srcCaps) {
    if (!isInternalIp(r.src_ip) || Number(r.dns) > 0 || Number(r.traffic) === 0 || Number(r.events) < 3) continue;
    const range = v4Prefix(r.src_ip, 24);
    if (!range) continue;
    const a = capabilityRanges.get(range);
    if (!a || a.dnsHosts.size < 2) continue;
    const conns = Number(r.events);
    const score = Math.min(75, 55 + (conns >= 10 ? 5 : 0) + (conns >= 100 ? 5 : 0));
    findings.push({
      kind: 'ip-visibility-gap',
      src_ip: r.src_ip,
      dst_ip: null,
      dst_port: null,
      zones: null,
      peers: a.dnsHosts.size,
      conns,
      bytes: Number(r.bytes),
      score,
      detail: `range ${range} has DNS records from ${a.dnsHosts.size} host(s) but this active host has ${conns} traffic event(s) and 0 DNS rows - check per-IP sensor/forwarder capture or DNS filter exclusions for this host`,
    });
  }

  // zone-path-outlier: a range's clients usually enter through one zone; two or
  // more hosts from that range appearing via another zone suggests a path/interface
  // misassignment (e.g. client traffic routed through a core switch zone).
  const rangeZoneRows = db.prepare(RANGE_ZONE_SQL).all(datasetId) as RangeZoneRow[];
  const rangeZones = new Map<string, Map<string, { hosts: Set<string>; conns: number; bytes: number }>>();
  for (const r of rangeZoneRows) {
    if (!isInternalIp(r.src_ip)) continue;
    const range = v4Prefix(r.src_ip, 24);
    if (!range) continue;
    const zonesForRange = rangeZones.get(range) ?? new Map<string, { hosts: Set<string>; conns: number; bytes: number }>();
    const z = zonesForRange.get(r.src_zone) ?? { hosts: new Set<string>(), conns: 0, bytes: 0 };
    z.hosts.add(r.src_ip);
    z.conns += Number(r.conns);
    z.bytes += Number(r.bytes);
    zonesForRange.set(r.src_zone, z);
    rangeZones.set(range, zonesForRange);
  }
  for (const [range, zmap] of rangeZones) {
    const ranked = [...zmap.entries()].sort((a, b) => b[1].hosts.size - a[1].hosts.size || a[0].localeCompare(b[0]));
    if (ranked.length < 2 || ranked[0][1].hosts.size < 2) continue;
    const [dominant, stats] = ranked[0];
    for (const [zone, z] of ranked.slice(1)) {
      if (z.hosts.size < 2) continue;
      const src = [...z.hosts].sort((a, b) => a.localeCompare(b))[0];
      const score = Math.min(85, 60 + (z.hosts.size >= 3 ? 5 : 0) + (z.hosts.size >= 10 ? 5 : 0));
      findings.push({
        kind: 'zone-path-outlier',
        src_ip: src,
        dst_ip: null,
        dst_port: null,
        zones: `${zone} (range usual: ${dominant})`,
        peers: z.hosts.size,
        conns: z.conns,
        bytes: z.bytes,
        score,
        detail: `${z.hosts.size} host(s) in ${range} appeared via zone '${zone}' while ${stats.hosts.size} range host(s) use '${dominant}' (${z.conns} conn(s), ${formatBytes(z.bytes)}) - clients should enter through their range's usual zone/switch; verify interface/zone assignment and routing (unexpected core-path traversal)`,
      });
    }
  }

  findings.sort((a, b) => b.score - a.score || b.conns - a.conns || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}

export function renderMisconfig(f: MisconfigFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`misconfiguration findings: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    const subj = x.kind === 'zone-crossing' ? (x.zones ?? 'zone crossing') : `${x.src_ip} -> ${x.dst_ip ?? '?'}${x.dst_port ? `:${x.dst_port}` : ''}`;
    console.log(`${sev}  ${x.kind.padEnd(16)} ${subj}  (${x.conns} conns)`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}
