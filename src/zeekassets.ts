// Observed asset inventory from Zeek inventory logs (known_hosts,
// known_services, software). Rows hang off the importing dataset and cascade
// with it, so --replace/deleting a dataset never leaves stale inventory behind.
import type { DatabaseSync } from 'node:sqlite';
import type { ZeekAsset } from './zeek.js';

export interface ZeekHostAsset {
  ip: string;
  hostnames: string[];
  macs: string[];
}

export interface ZeekServiceAsset {
  ip: string;
  port: number;
  proto: string;
  service: string;
}

export interface ZeekSoftwareAsset {
  ip: string;
  name: string;
  version: string;
  softwareType: string;
}

export interface ZeekAssets {
  hosts: ZeekHostAsset[];
  services: ZeekServiceAsset[];
  software: ZeekSoftwareAsset[];
}

export interface ZeekAssetCounts {
  hosts: number;
  services: number;
  software: number;
  total: number;
}

/** Insert parsed inventory rows for one dataset. Input is aggregated first so duplicate log rows stay one row. */
export function upsertZeekAssets(db: DatabaseSync, datasetId: number, assets: ZeekAsset[]): ZeekAssetCounts {
  const hosts = new Map<string, { hostnames: Set<string>; macs: Set<string> }>();
  const services = new Map<string, ZeekServiceAsset>();
  const software = new Map<string, ZeekSoftwareAsset>();

  for (const a of assets) {
    if (a.kind === 'host') {
      const h = hosts.get(a.ip) ?? { hostnames: new Set<string>(), macs: new Set<string>() };
      for (const n of a.hostnames) if (n) h.hostnames.add(n);
      for (const m of a.macs) if (m) h.macs.add(m);
      hosts.set(a.ip, h);
    } else if (a.kind === 'service') {
      const key = `${a.ip}|${a.port}|${a.proto}|${a.service}`;
      if (!services.has(key)) services.set(key, { ip: a.ip, port: a.port, proto: a.proto, service: a.service });
    } else {
      const key = `${a.ip}|${a.name}|${a.version}|${a.softwareType}`;
      if (!software.has(key)) software.set(key, { ip: a.ip, name: a.name, version: a.version, softwareType: a.softwareType });
    }
  }

  const hostStmt = db.prepare(
    'INSERT INTO zeek_hosts (dataset_id, ip, hostnames, macs) VALUES (?, ?, ?, ?) ' +
      'ON CONFLICT(dataset_id, ip) DO UPDATE SET hostnames = excluded.hostnames, macs = excluded.macs',
  );
  for (const [ip, h] of hosts) {
    hostStmt.run(datasetId, ip, JSON.stringify([...h.hostnames].sort((a, b) => a.localeCompare(b))), JSON.stringify([...h.macs].sort((a, b) => a.localeCompare(b))));
  }
  const serviceStmt = db.prepare(
    'INSERT INTO zeek_services (dataset_id, ip, port, proto, service) VALUES (?, ?, ?, ?, ?) ' +
      'ON CONFLICT(dataset_id, ip, port, proto, service) DO NOTHING',
  );
  for (const s of services.values()) serviceStmt.run(datasetId, s.ip, s.port, s.proto, s.service);
  const softwareStmt = db.prepare(
    'INSERT INTO zeek_software (dataset_id, ip, name, version, software_type) VALUES (?, ?, ?, ?, ?) ' +
      'ON CONFLICT(dataset_id, ip, name, version, software_type) DO NOTHING',
  );
  for (const w of software.values()) softwareStmt.run(datasetId, w.ip, w.name, w.version, w.softwareType);

  return { hosts: hosts.size, services: services.size, software: software.size, total: hosts.size + services.size + software.size };
}

function parseList(v: string | null): string[] {
  try {
    const parsed: unknown = JSON.parse(v ?? '[]');
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

/** Tenant-wide observed inventory, de-duplicated across every Zeek dataset that imported it. */
export function listZeekAssets(db: DatabaseSync, tenant: string): ZeekAssets {
  const hosts = new Map<string, { hostnames: Set<string>; macs: Set<string> }>();
  for (const r of db
    .prepare(
      `SELECT h.ip, h.hostnames, h.macs FROM zeek_hosts h
       JOIN datasets d ON d.id = h.dataset_id WHERE d.tenant = ?`,
    )
    .all(tenant) as { ip: string; hostnames: string; macs: string }[]) {
    const h = hosts.get(r.ip) ?? { hostnames: new Set<string>(), macs: new Set<string>() };
    for (const n of parseList(r.hostnames)) h.hostnames.add(n);
    for (const m of parseList(r.macs)) h.macs.add(m);
    hosts.set(r.ip, h);
  }

  const services = new Map<string, ZeekServiceAsset>();
  for (const r of db
    .prepare(
      `SELECT s.ip, s.port, s.proto, s.service FROM zeek_services s
       JOIN datasets d ON d.id = s.dataset_id WHERE d.tenant = ?`,
    )
    .all(tenant) as { ip: string; port: number; proto: string; service: string }[]) {
    const key = `${r.ip}|${r.port}|${r.proto}|${r.service}`;
    if (!services.has(key)) services.set(key, { ip: r.ip, port: Number(r.port), proto: r.proto, service: r.service });
  }

  const software = new Map<string, ZeekSoftwareAsset>();
  for (const r of db
    .prepare(
      `SELECT w.ip, w.name, w.version, w.software_type FROM zeek_software w
       JOIN datasets d ON d.id = w.dataset_id WHERE d.tenant = ?`,
    )
    .all(tenant) as { ip: string; name: string; version: string; software_type: string }[]) {
    const key = `${r.ip}|${r.name}|${r.version}|${r.software_type}`;
    if (!software.has(key)) software.set(key, { ip: r.ip, name: r.name, version: r.version, softwareType: r.software_type });
  }

  return {
    hosts: [...hosts.entries()]
      .map(([ip, h]) => ({ ip, hostnames: [...h.hostnames].sort((a, b) => a.localeCompare(b)), macs: [...h.macs].sort((a, b) => a.localeCompare(b)) }))
      .sort((a, b) => a.ip.localeCompare(b.ip)),
    services: [...services.values()].sort((a, b) => a.ip.localeCompare(b.ip) || a.port - b.port || a.proto.localeCompare(b.proto) || a.service.localeCompare(b.service)),
    software: [...software.values()].sort((a, b) => a.ip.localeCompare(b.ip) || a.name.localeCompare(b.name) || a.version.localeCompare(b.version)),
  };
}

export function hostZeekAssets(db: DatabaseSync, tenant: string, ip: string): { hostnames: string[]; macs: string[]; services: ZeekServiceAsset[]; software: ZeekSoftwareAsset[] } {
  const all = listZeekAssets(db, tenant);
  const host = all.hosts.find((h) => h.ip === ip);
  return {
    hostnames: host?.hostnames ?? [],
    macs: host?.macs ?? [],
    services: all.services.filter((s) => s.ip === ip),
    software: all.software.filter((w) => w.ip === ip),
  };
}
