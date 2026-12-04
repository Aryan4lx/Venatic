// Declared-asset inventory: parse an enterprise asset sheet (name/ip/cidr/site/role/owner
// columns) and upsert it as tenant-scoped assets for later reconciliation against observed traffic.
import type { DatabaseSync } from 'node:sqlite';
import { ip2long, isPrivateV4 } from './ranges.js';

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
    const bounds = cidrRaw ? rangeBounds(cidrRaw) : null;
    if (bounds) {
      assets.push({
        kind: 'range', name, ip: null, cidr: cidrRaw,
        ipStart: bounds.start, ipEnd: bounds.end,
        site: cell(row, cols.site), role: cell(row, cols.role), owner: cell(row, cols.owner),
      });
      continue;
    }
    const ip = ipRaw !== null && ip2long(ipRaw) !== null && isPrivateV4(ipRaw) ? ipRaw : null;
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
