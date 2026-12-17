// Declared-asset inventory: parse an enterprise asset sheet (name/ip/cidr/site/role/owner
// columns) and upsert it as tenant-scoped assets for later reconciliation against observed traffic.
import type { DatabaseSync } from 'node:sqlite';
import { ip2long, isPrivateV4 } from './ranges.js';
import { SERVICE_PORTS } from './netmap.js';

export interface AssetRow {
  kind: 'host' | 'range';
  name: string | null;
  ip: string | null;
  cidr: string | null;
  ipStart: number | null;
  ipEnd: number | null;
  site: string | null;
  role: string | null;
  owner: string | null;
}

export interface ParsedSheet {
  assets: AssetRow[];
  skipped: number;
}

export interface ImportSummary {
  added: number;
  updated: number;
  skipped: number;
  note?: string;
}

const HEADER_SYNONYMS: Record<keyof Omit<AssetRow, 'kind' | 'ipStart' | 'ipEnd'>, RegExp> = {
  name: /^(server ?name|hostname|host|device|name)$/i,
  ip: /^(ip ?address|ip-address|ip|address)$/i,
  cidr: /^(cidr|range|subnet|network|network range|network cidr)$/i,
  site: /^(site|location|zone|segment|office)$/i,
  role: /^(role|type|function|os|asset ?type|platform)$/i,
  owner: /^(owner|team|admin|administrator|managed by)$/i,
};

const CIDR_RE = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;

function maskOf(bits: number): number {
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

function rangeBounds(cidr: string): { start: number; end: number } | null {
  const m = CIDR_RE.exec(cidr.trim());
  if (!m) return null;
  const base = ip2long(m[1]);
  const bits = Number(m[2]);
  if (base === null || bits < 8 || bits > 32) return null;
  const mask = maskOf(bits);
  const start = (base & mask) >>> 0;
  const end = (start | (mask ^ 0xffffffff)) >>> 0;
  return { start, end };
}

const cell = (row: string[], idx: number | undefined): string | null => {
  if (idx === undefined || idx >= row.length) return null;
  const v = (row[idx] ?? '').trim();
  return v === '' ? null : v;
};

export function parseInventorySheet(rows: string[][]): ParsedSheet | { error: string } {
  const header = rows.find((r) => r.some((c) => (c ?? '').trim() !== '')) ?? [];
  const cols: Partial<Record<keyof Omit<AssetRow, 'kind' | 'ipStart' | 'ipEnd'>, number>> = {};
  header.forEach((h, i) => {
    const key = (h ?? '').trim();
    for (const [field, re] of Object.entries(HEADER_SYNONYMS) as [keyof typeof HEADER_SYNONYMS, RegExp][]) {
      if (cols[field] === undefined && re.test(key)) cols[field] = i;
    }
  });
  if (cols.name === undefined && cols.ip === undefined && cols.cidr === undefined) {
    return { error: `no recognizable columns - need at least one of name/ip/cidr headers (saw: ${header.filter((h) => (h ?? '').trim() !== '').join(', ') || 'empty sheet'})` };
  }

  const assets: AssetRow[] = [];
  let skipped = 0;
  for (const row of rows) {
    if (row.every((c) => (c ?? '').trim() === '')) continue; // fully empty row
    if (row === header) continue;
    const name = cell(row, cols.name);
    const ipRaw = cell(row, cols.ip);
    const cidrRaw = cell(row, cols.cidr);
    if (name === null && ipRaw === null && cidrRaw === null) {
      skipped++;
      continue;
    }
    // a specific ip makes the row a host asset (subnet column is context); a cidr with no ip is a range
    const isV4 = ipRaw !== null && ip2long(ipRaw) !== null && isPrivateV4(ipRaw);
    const isV6 = ipRaw !== null && /^[0-9a-f:]{2,45}$/i.test(ipRaw); // v6 kept as exact-match string
    const ip = isV4 || isV6 ? ipRaw : null;
    const bounds = ip === null && cidrRaw ? rangeBounds(cidrRaw) : null;
    if (bounds) {
      assets.push({
        kind: 'range', name, ip: null, cidr: cidrRaw,
        ipStart: bounds.start, ipEnd: bounds.end,
        site: cell(row, cols.site), role: cell(row, cols.role), owner: cell(row, cols.owner),
      });
      continue;
    }
    if (ip === null && name === null) {
      skipped++;
      continue;
    }
    assets.push({
      kind: 'host', name, ip, cidr: null, ipStart: null, ipEnd: null,
      site: cell(row, cols.site), role: cell(row, cols.role), owner: cell(row, cols.owner),
    });
  }
  return { assets, skipped };
}

const FIND_ASSET_SQL =
  'SELECT id FROM assets WHERE tenant = ? AND kind = ? AND cidr IS ? AND ip IS ? AND lower(COALESCE(name, \'\')) = lower(COALESCE(?, \'\'))';

const INSERT_ASSET_SQL =
  'INSERT INTO assets (tenant, kind, name, cidr, ip, ip_start, ip_end, site, role, owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)';

const UPDATE_ASSET_SQL =
  'UPDATE assets SET name = ?, cidr = ?, ip = ?, ip_start = ?, ip_end = ?, site = ?, role = ?, owner = ? WHERE id = ?';

export function upsertAsset(db: DatabaseSync, tenant: string, a: AssetRow): 'added' | 'updated' {
  const existing = db.prepare(FIND_ASSET_SQL).get(tenant, a.kind, a.cidr, a.ip, a.name) as { id: number } | undefined;
  if (existing) {
    db.prepare(UPDATE_ASSET_SQL).run(a.name, a.cidr, a.ip, a.ipStart, a.ipEnd, a.site, a.role, a.owner, existing.id);
    return 'updated';
  }
  db.prepare(INSERT_ASSET_SQL).run(tenant, a.kind, a.name, a.cidr, a.ip, a.ipStart, a.ipEnd, a.site, a.role, a.owner);
  return 'added';
}

export function clearAssets(db: DatabaseSync, tenant: string): void {
  db.prepare('DELETE FROM assets WHERE tenant = ?').run(tenant);
}

export function importInventory(db: DatabaseSync, tenant: string, rows: string[][], opts: { replace?: boolean }): ImportSummary {
  const parsed = parseInventorySheet(rows);
  if ('error' in parsed) throw new Error(parsed.error);
  if (opts.replace) clearAssets(db, tenant);
  let added = 0;
  let updated = 0;
  for (const a of parsed.assets) {
    if (upsertAsset(db, tenant, a) === 'added') added++;
    else updated++;
  }
  const nameOnly = parsed.assets.filter((a) => a.kind === 'host' && a.ip === null).length;
  return {
    added,
    updated,
    skipped: parsed.skipped,
    note: nameOnly > 0 ? `${nameOnly} name-only assets stored - they match observed traffic by hostname only (partial)` : undefined,
  };
}

// --- reconciliation: declared assets vs observed traffic ---

export interface InvFinding {
  kind: 'undeclared-ip' | 'declared-never-seen' | 'server-never-serving';
  subject: string;
  score: number;
  detail: string;
}

export interface InventoryReport {
  note?: string;
  summary: { hosts: number; ranges: number; nameOnly: number; observedIps: number; undeclared: number };
  findings: InvFinding[];
}

// resolves the missing-export RED: implemented to match the pinned tests
const TENANT_SCOPE_SQL = "dataset_id IN (SELECT id FROM datasets WHERE tenant = ? AND kind = 'events')";
const OBSERVED_IPS_SQL = `SELECT DISTINCT src_ip AS ip FROM events WHERE src_ip IS NOT NULL AND ${TENANT_SCOPE_SQL}
  UNION
  SELECT DISTINCT dst_ip AS ip FROM events WHERE dst_ip IS NOT NULL AND ${TENANT_SCOPE_SQL}`;
const OBSERVED_NAMES_SQL = `SELECT DISTINCT lower(dst_host) AS name FROM events WHERE dst_host IS NOT NULL AND ${TENANT_SCOPE_SQL}`;
const SERVER_SEEN_SQL = `SELECT DISTINCT dst_ip AS ip, dst_port AS port FROM events WHERE dst_ip IS NOT NULL AND dst_port IS NOT NULL AND ${TENANT_SCOPE_SQL}`;
const ZEEK_HOSTS_SQL = `SELECT h.ip AS ip, h.hostnames AS hostnames FROM zeek_hosts h JOIN datasets d ON d.id = h.dataset_id WHERE d.tenant = ?`;
const ZEEK_SERVICES_SQL = `SELECT DISTINCT s.ip AS ip, s.port AS port FROM zeek_services s JOIN datasets d ON d.id = s.dataset_id WHERE d.tenant = ?`;
const ZEEK_SOFTWARE_IPS_SQL = `SELECT DISTINCT w.ip AS ip FROM zeek_software w JOIN datasets d ON d.id = w.dataset_id WHERE d.tenant = ?`;

const SERVER_ROLE_RE = /serv|db|sql|app|web|file|dc|domain|nas|printer/i;

interface DisjointRange { start: number; end: number }

function mergeRanges(declared: { start: number; end: number }[]): DisjointRange[] {
  const sorted = [...declared].sort((a, b) => a.start - b.start || a.end - b.end);
  const out: DisjointRange[] = [];
  for (const r of sorted) {
    const last = out[out.length - 1];
    if (last && r.start <= last.end + 1) last.end = Math.max(last.end, r.end);
    else out.push({ start: r.start, end: r.end });
  }
  return out;
}

function inRanges(merged: DisjointRange[], ip: number): boolean {
  let lo = 0;
  let hi = merged.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const r = merged[mid];
    if (ip < r.start) hi = mid - 1;
    else if (ip > r.end) lo = mid + 1;
    else return true;
  }
  return false;
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function parseHostnameList(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String).map((v) => v.trim()).filter((v) => v !== '') : [];
  } catch {
    return [];
  }
}

interface ObservedInventory {
  ips: string[];
  names: Set<string>;
  servingIps: Set<string>;
  hasEvents: boolean;
  hasZeek: boolean;
}

function observeInventory(db: DatabaseSync, tenant: string): ObservedInventory {
  const zeekHosts = db.prepare(ZEEK_HOSTS_SQL).all(tenant) as { ip: string; hostnames: string }[];
  const zeekServices = db.prepare(ZEEK_SERVICES_SQL).all(tenant) as { ip: string; port: number }[];
  const zeekSoftwareIps = db.prepare(ZEEK_SOFTWARE_IPS_SQL).all(tenant) as { ip: string }[];
  const eventIps = db.prepare(OBSERVED_IPS_SQL).all(tenant, tenant) as { ip: string }[];
  const ips = [
    ...eventIps.map((r) => r.ip),
    ...zeekHosts.map((r) => r.ip),
    ...zeekServices.map((r) => r.ip),
    ...zeekSoftwareIps.map((r) => r.ip),
  ];
  const names = new Set((db.prepare(OBSERVED_NAMES_SQL).all(tenant) as { name: string }[]).map((r) => r.name));
  for (const h of zeekHosts) {
    for (const name of parseHostnameList(h.hostnames)) names.add(name.toLowerCase());
  }
  const servingIps = new Set<string>();
  for (const r of db.prepare(SERVER_SEEN_SQL).all(tenant) as { ip: string | null; port: number | null }[]) {
    if (r.ip !== null && r.port !== null && SERVICE_PORTS.has(Number(r.port))) servingIps.add(r.ip);
  }
  for (const r of zeekServices) {
    if (SERVICE_PORTS.has(Number(r.port))) servingIps.add(r.ip);
  }
  return {
    ips,
    names,
    servingIps,
    hasEvents: db.prepare(`SELECT 1 FROM datasets WHERE tenant = ? AND kind = 'events' LIMIT 1`).get(tenant) !== undefined,
    hasZeek: zeekHosts.length > 0 || zeekServices.length > 0 || zeekSoftwareIps.length > 0,
  };
}

export function tenantInventory(db: DatabaseSync, tenant: string): InventoryReport {
  const assets = db.prepare('SELECT kind, name, cidr, ip, ip_start, ip_end, role FROM assets WHERE tenant = ?').all(tenant) as {
    kind: string; name: string | null; cidr: string | null; ip: string | null;
    ip_start: number | null; ip_end: number | null; role: string | null;
  }[];
  const hosts = assets.filter((a) => a.kind === 'host');
  const ranges = assets.filter((a) => a.kind === 'range' && a.ip_start !== null && a.ip_end !== null);
  const merged = mergeRanges(ranges.map((a) => ({ start: a.ip_start!, end: a.ip_end! })));

  const obs = observeInventory(db, tenant);
  const observedV4 = new Set(obs.ips.filter((ip) => IPV4_RE.test(ip) && isPrivateV4(ip)));
  const observedAll = new Set(obs.ips);
  const observedNames = obs.names;
  const serverSeen = obs.servingIps;

  const summary = {
    hosts: hosts.length,
    ranges: ranges.length,
    nameOnly: hosts.filter((a) => a.ip === null).length,
    observedIps: observedV4.size,
    undeclared: 0,
  };

  if (!obs.hasEvents && !obs.hasZeek) {
    return {
      note: `tenant '${tenant}' has no events datasets or Zeek assets - import traffic or Zeek inventory first, then reconciliation compares the declared inventory against what was observed`,
      summary: { hosts: summary.hosts, ranges: summary.ranges, nameOnly: summary.nameOnly, observedIps: 0, undeclared: 0 },
      findings: [],
    };
  }

  const declaredHostIps = new Set(hosts.map((a) => a.ip).filter((ip): ip is string => ip !== null));
  const findings: InvFinding[] = [];

  for (const ip of observedV4) {
    const n = ip2long(ip);
    if (n !== null && !inRanges(merged, n) && !declaredHostIps.has(ip)) {
      findings.push({
        kind: 'undeclared-ip',
        subject: ip,
        score: 80,
        detail: 'internal host observed in traffic or Zeek asset logs is not covered by the declared inventory - unknown asset or stale sheet',
      });
    }
  }

  for (const a of hosts) {
    const seenByName = a.name !== null && observedNames.has(a.name.toLowerCase());
    const seen = seenByName || (a.ip !== null && observedAll.has(a.ip));
    if (seen && a.ip !== null && a.role !== null && SERVER_ROLE_RE.test(a.role) && !serverSeen.has(a.ip)) {
      findings.push({
        kind: 'server-never-serving',
        subject: a.ip,
        score: 35,
        detail: `declared as '${a.role}' but no observed inbound service-port traffic or Zeek known_services entry reaches this IP - asset offline, moved, or NAT in front`,
      });
    } else if (!seen) {
      findings.push({
        kind: 'declared-never-seen',
        subject: a.ip ?? a.name ?? '(unnamed)',
        score: 40,
        detail: `declared asset never observed in traffic or Zeek asset logs: ${a.name ?? '(no name)'}${a.ip !== null ? ` (${a.ip})` : ' (no IP declared)'}`,
      });
    }
  }

  summary.undeclared = findings.filter((f) => f.kind === 'undeclared-ip').length;
  findings.sort((a, b) => b.score - a.score);
  return { summary, findings };
}
