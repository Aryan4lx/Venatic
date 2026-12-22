import { existsSync, readdirSync, rmSync, statSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import { rebuildNetbase } from './learn.js';

export interface Dataset {
  id: number;
  tenant: string;
  label: string;
  imported_at: string;
  row_count: number;
  kind: string; // 'dns' (host baselines) or 'events' (network flows)
}

/** One normalized network event (flow, DNS query, or HTTP request). */
export interface EventRow {
  ts?: number | null; // epoch milliseconds
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  dst_host?: string | null; // dns query name / http Host header; null for plain ip flows
  proto?: string | null;
  duration_ms?: number | null;
  bytes_sent?: number | null;
  bytes_recv?: number | null;
  rcode?: string | null; // dns
  qtype?: string | null; // dns
  dns_answers?: string[] | null; // dns A/AAAA records from the zeek answers vector (CNAMEs dropped)
  method?: string | null; // http
  uri?: string | null; // http
  status?: number | null; // http
  user_agent?: string | null; // http
  tls_version?: string | null; // tls
  tls_cipher?: string | null; // tls
  tls_ja3?: string | null; // tls client fingerprint
  tls_cert_subject?: string | null; // tls server certificate
  tls_cert_issuer?: string | null; // tls server certificate
  src_zone?: string | null; // firewall interface name - log-carried, never invented
  dst_zone?: string | null;
  // network verdict, policy, flow, file, TLS and auth fields (schema v4)
  action?: string | null;
  rule_id?: string | null;
  rule_name?: string | null;
  app?: string | null;
  app_category?: string | null;
  src_zone_role?: string | null;
  dst_zone_role?: string | null;
  user_name?: string | null;
  session_id?: string | null;
  threat_name?: string | null;
  threat_type?: string | null;
  severity?: string | null;
  flow_uid?: string | null;
  community_id?: string | null;
  conn_state?: string | null;
  history?: string | null;
  src_pkts?: number | null;
  dst_pkts?: number | null;
  nat_src_ip?: string | null;
  nat_dst_ip?: string | null;
  nat_src_port?: number | null;
  nat_dst_port?: number | null;
  file_hash?: string | null;
  file_name?: string | null;
  mime_type?: string | null;
  tls_ja3s?: string | null;
  tls_validation?: string | null;
  tls_sni_match?: number | null;
  http_referrer?: string | null;
  http_status_msg?: string | null;
  dns_ttls?: number[] | null;
  dns_rejected?: number | null;
  auth_result?: string | null;
  error_msg?: string | null;
  raw_line?: string | null; // original SIEM log line when imported from a wrapper CSV
}

export interface HostCounts {
  hostname: string;
  count: number | null;
}

export interface CountChange {
  hostname: string;
  oldCount: number;
  newCount: number;
}

export interface DiffCounts {
  added: number;
  removed: number;
  changed: number;
  unchanged: number;
}

export type DiffKind = 'dns' | 'events';

export function diffKindOf(ds: Dataset): DiffKind {
  if (ds.kind === 'dns' || ds.kind === 'events') return ds.kind;
  throw new Error(`dataset '${ds.label}' is kind=${ds.kind} - only dns baselines and events datasets can be diffed`);
}

export const SCHEMA_VERSION = 4;

const BASE_SCHEMA = `
  CREATE TABLE IF NOT EXISTS datasets (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    label TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    row_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE(tenant, label)
  );
  CREATE TABLE IF NOT EXISTS hosts (
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    count INTEGER,
    PRIMARY KEY (dataset_id, hostname)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT,
    cidr TEXT,
    ip TEXT,
    ip_start INTEGER,
    ip_end INTEGER,
    site TEXT,
    role TEXT,
    owner TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_assets_tenant ON assets(tenant, kind);
  CREATE TABLE IF NOT EXISTS netbase (
    tenant TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
    stats TEXT NOT NULL, first_ts INTEGER, last_ts INTEGER, updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, kind, key)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS netbase_datasets (
    tenant TEXT NOT NULL, dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    folded_at TEXT NOT NULL, PRIMARY KEY (tenant, dataset_id)
  );
  CREATE TABLE IF NOT EXISTS netbase_epochs (
    tenant TEXT NOT NULL, week TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
    stats TEXT NOT NULL, PRIMARY KEY (tenant, week, kind, key)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    ts INTEGER,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    dst_host TEXT,
    proto TEXT,
    duration_ms INTEGER,
    bytes_sent INTEGER,
    bytes_recv INTEGER,
    rcode TEXT,
    qtype TEXT,
    dns_answers TEXT,
    method TEXT,
    uri TEXT,
    status INTEGER,
    user_agent TEXT,
    tls_version TEXT,
    tls_cipher TEXT,
    tls_ja3 TEXT,
    tls_cert_subject TEXT,
    tls_cert_issuer TEXT,
    src_zone TEXT,
    dst_zone TEXT,
    raw_line TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_events_pair ON events(dataset_id, src_ip, dst_ip);
  CREATE INDEX IF NOT EXISTS idx_events_host ON events(dataset_id, dst_host);
  CREATE INDEX IF NOT EXISTS idx_events_ts ON events(dataset_id, ts);
  CREATE TABLE IF NOT EXISTS prefix_samples (
    id INTEGER PRIMARY KEY,
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    ts INTEGER,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    prefix TEXT NOT NULL,
    label TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_prefix_samples_dataset ON prefix_samples(dataset_id);
  CREATE TABLE IF NOT EXISTS zeek_hosts (
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    ip TEXT NOT NULL, hostnames TEXT NOT NULL, macs TEXT NOT NULL,
    PRIMARY KEY (dataset_id, ip)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS zeek_services (
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    ip TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL, service TEXT NOT NULL,
    PRIMARY KEY (dataset_id, ip, port, proto, service)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS zeek_software (
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    ip TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, software_type TEXT NOT NULL,
    PRIMARY KEY (dataset_id, ip, name, version, software_type)
  ) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS idx_zeek_hosts_ip ON zeek_hosts(ip);
  CREATE INDEX IF NOT EXISTS idx_zeek_services_ip ON zeek_services(ip);
  CREATE INDEX IF NOT EXISTS idx_zeek_software_ip ON zeek_software(ip);
`;

// Schema v3 event search index - kept immutable for the v1/v2 -> v3 step.
const EVENT_SEARCH_V3_SCHEMA = `
  CREATE INDEX IF NOT EXISTS idx_events_src_ts ON events(dataset_id, src_ip, ts);
  CREATE INDEX IF NOT EXISTS idx_events_dst_ts ON events(dataset_id, dst_ip, ts);
  CREATE INDEX IF NOT EXISTS idx_events_port_ts ON events(dataset_id, dst_port, ts);
  CREATE INDEX IF NOT EXISTS idx_events_proto_lower_ts ON events(dataset_id, lower(proto), ts);
  CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line,
    content='events', content_rowid='id', tokenize='trigram'
  );
  CREATE TRIGGER IF NOT EXISTS events_fts_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line)
    VALUES (new.id, new.src_ip, new.dst_ip, new.dst_host, new.uri, new.user_agent, new.dns_answers, new.tls_ja3, new.tls_cert_subject, new.tls_cert_issuer, new.raw_line);
  END;
  CREATE TRIGGER IF NOT EXISTS events_fts_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line)
    VALUES ('delete', old.id, old.src_ip, old.dst_ip, old.dst_host, old.uri, old.user_agent, old.dns_answers, old.tls_ja3, old.tls_cert_subject, old.tls_cert_issuer, old.raw_line);
  END;
  CREATE TRIGGER IF NOT EXISTS events_fts_au AFTER UPDATE OF src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line)
    VALUES ('delete', old.id, old.src_ip, old.dst_ip, old.dst_host, old.uri, old.user_agent, old.dns_answers, old.tls_ja3, old.tls_cert_subject, old.tls_cert_issuer, old.raw_line);
    INSERT INTO events_fts(rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line)
    VALUES (new.id, new.src_ip, new.dst_ip, new.dst_host, new.uri, new.user_agent, new.dns_answers, new.tls_ja3, new.tls_cert_subject, new.tls_cert_issuer, new.raw_line);
  END;
`;

const NETWORK_COLUMNS: [string, string][] = [
  ['action', 'TEXT'], ['rule_id', 'TEXT'], ['rule_name', 'TEXT'], ['app', 'TEXT'], ['app_category', 'TEXT'],
  ['src_zone_role', 'TEXT'], ['dst_zone_role', 'TEXT'], ['user_name', 'TEXT'], ['session_id', 'TEXT'],
  ['threat_name', 'TEXT'], ['threat_type', 'TEXT'], ['severity', 'TEXT'],
  ['flow_uid', 'TEXT'], ['community_id', 'TEXT'], ['conn_state', 'TEXT'], ['history', 'TEXT'],
  ['src_pkts', 'INTEGER'], ['dst_pkts', 'INTEGER'],
  ['nat_src_ip', 'TEXT'], ['nat_dst_ip', 'TEXT'], ['nat_src_port', 'INTEGER'], ['nat_dst_port', 'INTEGER'],
  ['file_hash', 'TEXT'], ['file_name', 'TEXT'], ['mime_type', 'TEXT'],
  ['tls_ja3s', 'TEXT'], ['tls_validation', 'TEXT'], ['tls_sni_match', 'INTEGER'],
  ['http_referrer', 'TEXT'], ['http_status_msg', 'TEXT'],
  ['dns_ttls', 'TEXT'], ['dns_rejected', 'INTEGER'],
  ['auth_result', 'TEXT'], ['error_msg', 'TEXT'],
];

const EVENT_SEARCH_SCHEMA = `
  CREATE INDEX IF NOT EXISTS idx_events_action_ts ON events(dataset_id, action, ts);
  CREATE INDEX IF NOT EXISTS idx_events_app_ts ON events(dataset_id, app, ts);
  CREATE INDEX IF NOT EXISTS idx_events_rule_ts ON events(dataset_id, rule_id, ts);
  CREATE INDEX IF NOT EXISTS idx_events_file_hash ON events(dataset_id, file_hash);
  CREATE INDEX IF NOT EXISTS idx_events_user ON events(dataset_id, user_name);
  CREATE INDEX IF NOT EXISTS idx_events_flow_uid ON events(dataset_id, flow_uid);
  CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line,
    rule_name, threat_name, file_name, file_hash, user_name,
    content='events', content_rowid='id', tokenize='trigram'
  );
  CREATE TRIGGER IF NOT EXISTS events_fts_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line, rule_name, threat_name, file_name, file_hash, user_name)
    VALUES (new.id, new.src_ip, new.dst_ip, new.dst_host, new.uri, new.user_agent, new.dns_answers, new.tls_ja3, new.tls_cert_subject, new.tls_cert_issuer, new.raw_line, new.rule_name, new.threat_name, new.file_name, new.file_hash, new.user_name);
  END;
  CREATE TRIGGER IF NOT EXISTS events_fts_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line, rule_name, threat_name, file_name, file_hash, user_name)
    VALUES ('delete', old.id, old.src_ip, old.dst_ip, old.dst_host, old.uri, old.user_agent, old.dns_answers, old.tls_ja3, old.tls_cert_subject, old.tls_cert_issuer, old.raw_line, old.rule_name, old.threat_name, old.file_name, old.file_hash, old.user_name);
  END;
  CREATE TRIGGER IF NOT EXISTS events_fts_au AFTER UPDATE OF src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line, rule_name, threat_name, file_name, file_hash, user_name ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line, rule_name, threat_name, file_name, file_hash, user_name)
    VALUES ('delete', old.id, old.src_ip, old.dst_ip, old.dst_host, old.uri, old.user_agent, old.dns_answers, old.tls_ja3, old.tls_cert_subject, old.tls_cert_issuer, old.raw_line, old.rule_name, old.threat_name, old.file_name, old.file_hash, old.user_name);
    INSERT INTO events_fts(rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line, rule_name, threat_name, file_name, file_hash, user_name)
    VALUES (new.id, new.src_ip, new.dst_ip, new.dst_host, new.uri, new.user_agent, new.dns_answers, new.tls_ja3, new.tls_cert_subject, new.tls_cert_issuer, new.raw_line, new.rule_name, new.threat_name, new.file_name, new.file_hash, new.user_name);
  END;
`;

function migrateDb(db: DatabaseSync): void {
  const versionRow = db.prepare('PRAGMA user_version').get() as Row | undefined;
  let version = num(versionRow, 'user_version');
  if (version < 1) {
    db.exec('BEGIN');
    try {
      db.exec(BASE_SCHEMA);
      const cols = db.prepare('PRAGMA table_info(datasets)').all() as Row[];
      if (!cols.some((col) => col.name === 'kind')) {
        db.exec("ALTER TABLE datasets ADD COLUMN kind TEXT NOT NULL DEFAULT 'dns'");
      }
      const ecols = db.prepare('PRAGMA table_info(events)').all() as Row[];
      if (!ecols.some((col) => col.name === 'src_zone')) db.exec('ALTER TABLE events ADD COLUMN src_zone TEXT');
      if (!ecols.some((col) => col.name === 'dst_zone')) db.exec('ALTER TABLE events ADD COLUMN dst_zone TEXT');
      if (!ecols.some((col) => col.name === 'dns_answers')) db.exec('ALTER TABLE events ADD COLUMN dns_answers TEXT');
      if (!ecols.some((col) => col.name === 'raw_line')) db.exec('ALTER TABLE events ADD COLUMN raw_line TEXT');
      db.exec('PRAGMA user_version = 1');
      db.exec('COMMIT');
      version = 1;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
  if (version < 3) {
    db.exec('BEGIN');
    try {
      const ecols = db.prepare('PRAGMA table_info(events)').all() as Row[];
      for (const [name, type] of [
        ['tls_version', 'TEXT'], ['tls_cipher', 'TEXT'], ['tls_ja3', 'TEXT'],
        ['tls_cert_subject', 'TEXT'], ['tls_cert_issuer', 'TEXT'],
      ] as const) {
        if (!ecols.some((col) => col.name === name)) db.exec(`ALTER TABLE events ADD COLUMN ${name} ${type}`);
      }
      db.exec('DROP TRIGGER IF EXISTS events_fts_ai; DROP TRIGGER IF EXISTS events_fts_ad; DROP TRIGGER IF EXISTS events_fts_au; DROP TABLE IF EXISTS events_fts;');
      db.exec(EVENT_SEARCH_V3_SCHEMA);
      db.exec("INSERT INTO events_fts(events_fts) VALUES('rebuild')");
      db.exec('PRAGMA user_version = 3');
      db.exec('COMMIT');
      version = 3;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
  if (version < 4) {
    db.exec('BEGIN');
    try {
      const ecols = db.prepare('PRAGMA table_info(events)').all() as Row[];
      for (const [name, type] of NETWORK_COLUMNS) {
        if (!ecols.some((col) => col.name === name)) db.exec(`ALTER TABLE events ADD COLUMN ${name} ${type}`);
      }
      db.exec('DROP TRIGGER IF EXISTS events_fts_ai; DROP TRIGGER IF EXISTS events_fts_ad; DROP TRIGGER IF EXISTS events_fts_au; DROP TABLE IF EXISTS events_fts;');
      db.exec(EVENT_SEARCH_SCHEMA);
      db.exec("INSERT INTO events_fts(events_fts) VALUES('rebuild')");
      db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}

/** Remove all but the keep newest `<stem>.backup-v*` files in dir. */
export function pruneBackups(dir: string, stem: string, keep = 3): string[] {
  const prefix = `${stem}.backup-v`;
  let names: string[];
  try { names = readdirSync(dir).filter((n) => n.startsWith(prefix)); } catch { return []; }
  const files = names.map((name) => {
    const full = join(dir, name);
    let mtime = 0;
    try { mtime = statSync(full).mtimeMs; } catch { /* vanished mid-scan */ }
    return { full, name, mtime };
  }).sort((a, b) => b.mtime - a.mtime || b.name.localeCompare(a.name, undefined, { numeric: true }));
  const removed: string[] = [];
  for (const file of files.slice(keep)) {
    try { rmSync(file.full, { force: true }); removed.push(file.full); } catch { /* leave for next open */ }
  }
  return removed;
}

function preMigrationBackup(db: DatabaseSync, path: string, version: number): string {
  const dir = dirname(path);
  const stem = basename(path);
  const now = new Date();
  const stamp = now.toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
  const base = join(dir, `${stem}.backup-v${version}-${stamp}`);
  let target = base;
  for (let suffix = 2; existsSync(target); suffix++) target = `${base}-${suffix}`;
  try {
    // VACUUM INTO writes a full copy: keep ~2x the database size free before upgrading.
    db.exec(`VACUUM INTO '${target.replace(/'/g, "''")}'`);
  } catch (err) {
    throw new Error(`pre-migration backup failed for ${path}: ${err instanceof Error ? err.message : String(err)}`);
  }
  return target;
}

export function openDb(path: string): DatabaseSync {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout = 5000;');
    const versionRow = db.prepare('PRAGMA user_version').get() as Row | undefined;
    const version = num(versionRow, 'user_version');
    const migrating = version > 0 && version < SCHEMA_VERSION;
    if (migrating) preMigrationBackup(db, path, version);
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA foreign_keys = ON;');
    migrateDb(db);
    if (migrating) pruneBackups(dirname(path), basename(path), 3);
    return db;
  } catch (err) {
    try { db.close(); } catch { /* already closed */ }
    throw err;
  }
}

export type Row = Record<string, unknown>;

function toDataset(row: Row | undefined): Dataset | undefined {
  if (!row) return undefined;
  return {
    id: Number(row.id),
    tenant: String(row.tenant),
    label: String(row.label),
    imported_at: String(row.imported_at),
    row_count: Number(row.row_count),
    kind: String(row.kind ?? 'dns'),
  };
}

function num(row: Row | undefined, key: string): number {
  return Number((row ?? {})[key] ?? 0);
}

function datasetCols(): string {
  return 'id, tenant, label, imported_at, row_count, kind';
}

export function getDataset(db: DatabaseSync, tenant: string, label: string): Dataset | undefined {
  const row = db.prepare(`SELECT ${datasetCols()} FROM datasets WHERE tenant = ? AND label = ?`).get(tenant, label) as Row | undefined;
  return toDataset(row);
}

export function latestDataset(db: DatabaseSync, tenant: string, kind?: string): Dataset | undefined {
  const sql = `SELECT ${datasetCols()} FROM datasets WHERE tenant = ?${kind ? ' AND kind = ?' : ''} ORDER BY imported_at DESC, id DESC LIMIT 1`;
  const row = (kind ? db.prepare(sql).get(tenant, kind) : db.prepare(sql).get(tenant)) as Row | undefined;
  return toDataset(row);
}

export function createDataset(db: DatabaseSync, tenant: string, label: string, kind = 'dns'): Dataset {
  const at = new Date().toISOString();
  const res = db.prepare('INSERT INTO datasets (tenant, label, imported_at, row_count, kind) VALUES (?, ?, ?, 0, ?)').run(tenant, label, at, kind);
  return { id: Number(res.lastInsertRowid), tenant, label, imported_at: at, row_count: 0, kind };
}

export function deleteDataset(db: DatabaseSync, id: number): void {
  const gone = db.prepare('SELECT tenant, kind FROM datasets WHERE id = ?').get(id) as { tenant: string; kind: string } | undefined;
  db.prepare('DELETE FROM hosts WHERE dataset_id = ?').run(id);
  db.prepare('DELETE FROM events WHERE dataset_id = ?').run(id);
  db.prepare('DELETE FROM prefix_samples WHERE dataset_id = ?').run(id);
  db.prepare('DELETE FROM datasets WHERE id = ?').run(id);
  if (gone && gone.kind === 'events') {
    // dropped events data invalidates learned stats: rebuild from remaining datasets,
    // keeping the new newest dataset unfoldable so drift can still score it
    const keep = latestDataset(db, gone.tenant, 'events');
    rebuildNetbase(db, gone.tenant, keep?.id);
  }
}

export function refreshRowCount(db: DatabaseSync, id: number): number {
  const row = db.prepare('SELECT COUNT(*) AS n FROM hosts WHERE dataset_id = ?').get(id) as Row | undefined;
  const n = num(row, 'n');
  db.prepare('UPDATE datasets SET row_count = ? WHERE id = ?').run(n, id);
  return n;
}

export function listDatasets(db: DatabaseSync, tenant?: string): Dataset[] {
  const sql = `SELECT ${datasetCols()} FROM datasets${tenant ? ' WHERE tenant = ?' : ''} ORDER BY tenant, imported_at DESC, id DESC`;
  const rows = (tenant ? db.prepare(sql).all(tenant) : db.prepare(sql).all()) as Row[];
  return rows.map((r) => toDataset(r)!);
}

export interface CleanupDatasetsOptions {
  tenant?: string;
  olderThanDays: number;
  keepLatest?: number;
  now?: number;
  dryRun?: boolean;
}

export interface CleanupDatasetsResult {
  cutoff: string;
  deleted: Dataset[];
}

/** Deletes expired datasets while keeping the newest N per tenant/kind; dryRun reports what would go. */
export function cleanupDatasets(db: DatabaseSync, opts: CleanupDatasetsOptions): CleanupDatasetsResult {
  if (!Number.isFinite(opts.olderThanDays) || opts.olderThanDays < 0) throw new Error('olderThanDays must be a non-negative number');
  const keepLatest = opts.keepLatest ?? 1;
  if (!Number.isInteger(keepLatest) || keepLatest < 0) throw new Error('keepLatest must be a non-negative integer');
  const now = opts.now ?? Date.now();
  const cutoff = now - opts.olderThanDays * 86400000;
  const all = listDatasets(db, opts.tenant);
  const groups = new Map<string, Dataset[]>();
  for (const ds of all) {
    const key = `${ds.tenant}\u0000${ds.kind}`;
    const group = groups.get(key) ?? [];
    group.push(ds);
    groups.set(key, group);
  }
  const protectedIds = new Set<number>();
  for (const group of groups.values()) {
    group.sort((a, b) => Date.parse(b.imported_at) - Date.parse(a.imported_at) || b.id - a.id);
    for (const ds of group.slice(0, keepLatest)) protectedIds.add(ds.id);
  }
  const expired = all
    .filter((ds) => Date.parse(ds.imported_at) <= cutoff && !protectedIds.has(ds.id))
    .sort((a, b) => a.tenant.localeCompare(b.tenant) || Date.parse(a.imported_at) - Date.parse(b.imported_at) || a.id - b.id);
  if (!opts.dryRun) for (const ds of expired) deleteDataset(db, ds.id);
  return { cutoff: new Date(cutoff).toISOString(), deleted: expired };
}

export function listTenants(db: DatabaseSync): { tenant: string; datasets: number; hosts: number }[] {
  const tenants = db.prepare('SELECT tenant, COUNT(*) AS datasets FROM datasets GROUP BY tenant ORDER BY tenant').all() as Row[];
  const ips = db
    .prepare(
      `SELECT d.tenant AS tenant FROM datasets d
       JOIN (SELECT dataset_id, src_ip AS ip FROM events WHERE src_ip IS NOT NULL
             UNION SELECT dataset_id, dst_ip AS ip FROM events WHERE dst_ip IS NOT NULL) e
         ON e.dataset_id = d.id
       GROUP BY d.tenant, e.ip`,
    )
    .all() as { tenant: string }[];
  const counts = new Map<string, number>();
  for (const r of ips) counts.set(r.tenant, (counts.get(r.tenant) ?? 0) + 1);
  return tenants.map((r) => ({ tenant: String(r.tenant), datasets: num(r, 'datasets'), hosts: counts.get(String(r.tenant)) ?? 0 }));
}

/**
 * Buffered writer for one dataset. Batches inserts into transactions so even
 * multi-million row imports stay fast, and merges duplicate hostnames by
 * summing their counts.
 */
export class HostWriter {
  private stmt: StatementSync;
  private batch: [string, number | null][] = [];
  private seen = 0;

  constructor(private db: DatabaseSync, private datasetId: number) {
    this.stmt = db.prepare(
      'INSERT INTO hosts (dataset_id, hostname, count) VALUES (?, ?, ?) ' +
        'ON CONFLICT(dataset_id, hostname) DO UPDATE SET count = count + excluded.count',
    );
  }

  add(hostname: string, count: number | null): void {
    this.batch.push([hostname, count]);
    this.seen++;
    if (this.batch.length >= 5000) this.flush();
  }

  flush(): void {
    if (this.batch.length === 0) return;
    const rows = this.batch;
    this.batch = [];
    this.db.exec('BEGIN');
    try {
      for (const [hostname, count] of rows) this.stmt.run(this.datasetId, hostname, count);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  get rowsSeen(): number {
    return this.seen;
  }
}

const EVENT_WRITE_COLUMNS = [
  'dataset_id', 'ts', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'dst_host', 'proto', 'duration_ms',
  'bytes_sent', 'bytes_recv', 'rcode', 'qtype', 'dns_answers', 'method', 'uri', 'status', 'user_agent',
  'tls_version', 'tls_cipher', 'tls_ja3', 'tls_cert_subject', 'tls_cert_issuer', 'src_zone', 'dst_zone',
  ...NETWORK_COLUMNS.map(([name]) => name), 'raw_line',
] as const;

// Array order must match EVENT_WRITE_COLUMNS (avoids building a 65-key object and column-name lookup per row).
function eventWriteValues(datasetId: number, r: EventRow): (string | number | null)[] {
  return [
    datasetId, r.ts ?? null, r.src_ip ?? null, r.src_port ?? null,
    r.dst_ip ?? null, r.dst_port ?? null, r.dst_host ?? null, r.proto ?? null,
    r.duration_ms ?? null, r.bytes_sent ?? null, r.bytes_recv ?? null, r.rcode ?? null, r.qtype ?? null,
    r.dns_answers ? JSON.stringify(r.dns_answers) : null,
    r.method ?? null, r.uri ?? null, r.status ?? null, r.user_agent ?? null,
    r.tls_version ?? null, r.tls_cipher ?? null, r.tls_ja3 ?? null,
    r.tls_cert_subject ?? null, r.tls_cert_issuer ?? null,
    r.src_zone ?? null, r.dst_zone ?? null,
    r.action ?? null, r.rule_id ?? null, r.rule_name ?? null, r.app ?? null, r.app_category ?? null,
    r.src_zone_role ?? null, r.dst_zone_role ?? null, r.user_name ?? null, r.session_id ?? null,
    r.threat_name ?? null, r.threat_type ?? null, r.severity ?? null,
    r.flow_uid ?? null, r.community_id ?? null, r.conn_state ?? null, r.history ?? null,
    r.src_pkts ?? null, r.dst_pkts ?? null,
    r.nat_src_ip ?? null, r.nat_dst_ip ?? null, r.nat_src_port ?? null, r.nat_dst_port ?? null,
    r.file_hash ?? null, r.file_name ?? null, r.mime_type ?? null,
    r.tls_ja3s ?? null, r.tls_validation ?? null, r.tls_sni_match ?? null,
    r.http_referrer ?? null, r.http_status_msg ?? null,
    r.dns_ttls ? JSON.stringify(r.dns_ttls) : null, r.dns_rejected ?? null,
    r.auth_result ?? null, r.error_msg ?? null,
    r.raw_line ?? null,
  ];
}

/** Buffered writer for events datasets - same batching pattern as HostWriter. */
export class EventWriter {
  private stmt: StatementSync;
  private batch: EventRow[] = [];
  private seen = 0;

  constructor(private db: DatabaseSync, private datasetId: number) {
    this.stmt = db.prepare(
      `INSERT INTO events (${EVENT_WRITE_COLUMNS.join(', ')}) VALUES (${EVENT_WRITE_COLUMNS.map(() => '?').join(', ')})`,
    );
  }

  add(row: EventRow): void {
    this.batch.push(row);
    this.seen++;
    if (this.batch.length >= 50_000) this.flush();
  }

  flush(): void {
    if (this.batch.length === 0) return;
    const rows = this.batch;
    this.batch = [];
    this.db.exec('BEGIN');
    try {
      for (const r of rows) {
        this.stmt.run(...eventWriteValues(this.datasetId, r));
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  private ftsSuspended = false;
  private previousSynchronous: number | null = null;

  /** Bulk imports drop FTS triggers and rebuild once in resumeSearchIndex (much faster than per-row triggers). */
  suspendSearchIndex(): void {
    if (this.ftsSuspended) return;
    this.previousSynchronous = num(this.db.prepare('PRAGMA synchronous').get() as Row | undefined, 'synchronous');
    this.db.exec('PRAGMA synchronous = NORMAL');
    this.db.exec('DROP TRIGGER IF EXISTS events_fts_ai; DROP TRIGGER IF EXISTS events_fts_ad; DROP TRIGGER IF EXISTS events_fts_au;');
    this.ftsSuspended = true;
  }

  resumeSearchIndex(): void {
    if (!this.ftsSuspended) return;
    try {
      this.db.exec(EVENT_SEARCH_SCHEMA);
      this.db.exec("INSERT INTO events_fts(events_fts) VALUES('rebuild')");
    } finally {
      if (this.previousSynchronous !== null) this.db.exec(`PRAGMA synchronous = ${this.previousSynchronous}`);
      this.previousSynchronous = null;
      this.ftsSuspended = false;
    }
  }

  get rowsSeen(): number {
    return this.seen;
  }
}

const NOT_IN_OTHER = 'SELECT hostname, count FROM hosts a WHERE a.dataset_id = ? AND NOT EXISTS (SELECT 1 FROM hosts b WHERE b.dataset_id = ? AND b.hostname = a.hostname)';

// destination = hostname when the event carries one, else the destination IP
const EVENT_DEST = "COALESCE(NULLIF(TRIM(dst_host), ''), NULLIF(TRIM(dst_ip), ''))";
const EVENT_DIFF_CTES =
  `WITH base AS (SELECT ${EVENT_DEST} AS dest, COUNT(*) AS count FROM events WHERE dataset_id = ? AND ${EVENT_DEST} IS NOT NULL GROUP BY ${EVENT_DEST}), ` +
  `inc AS (SELECT ${EVENT_DEST} AS dest, COUNT(*) AS count FROM events WHERE dataset_id = ? AND ${EVENT_DEST} IS NOT NULL GROUP BY ${EVENT_DEST}) `;

const COUNT_QUERIES = {
  added: 'SELECT COUNT(*) AS n FROM hosts a WHERE a.dataset_id = ? AND NOT EXISTS (SELECT 1 FROM hosts b WHERE b.dataset_id = ? AND b.hostname = a.hostname)',
  changed:
    'SELECT COUNT(*) AS n FROM hosts a JOIN hosts b ON b.dataset_id = ? AND b.hostname = a.hostname ' +
    'WHERE a.dataset_id = ? AND a.count IS NOT NULL AND b.count IS NOT NULL AND a.count <> b.count',
} as const;

export function diffCounts(db: DatabaseSync, baselineId: number, incomingId: number, kind: DiffKind = 'dns'): DiffCounts {
  if (kind === 'events') {
    const row = db
      .prepare(
        EVENT_DIFF_CTES +
          'SELECT ' +
          '(SELECT COUNT(*) FROM inc i WHERE NOT EXISTS (SELECT 1 FROM base b WHERE b.dest = i.dest)) AS added, ' +
          '(SELECT COUNT(*) FROM base b WHERE NOT EXISTS (SELECT 1 FROM inc i WHERE i.dest = b.dest)) AS removed, ' +
          '(SELECT COUNT(*) FROM inc i JOIN base b ON b.dest = i.dest WHERE b.count <> i.count) AS changed, ' +
          '(SELECT COUNT(*) FROM inc) AS incomingTotal',
      )
      .get(baselineId, incomingId) as Row | undefined;
    const added = num(row, 'added');
    const removed = num(row, 'removed');
    const changed = num(row, 'changed');
    const incomingTotal = num(row, 'incomingTotal');
    return { added, removed, changed, unchanged: incomingTotal - added - changed };
  }
  const added = num(db.prepare(COUNT_QUERIES.added).get(incomingId, baselineId) as Row | undefined, 'n');
  const removed = num(db.prepare(COUNT_QUERIES.added).get(baselineId, incomingId) as Row | undefined, 'n');
  const changed = num(db.prepare(COUNT_QUERIES.changed).get(baselineId, incomingId) as Row | undefined, 'n');
  const incomingTotal = num(db.prepare('SELECT COUNT(*) AS n FROM hosts WHERE dataset_id = ?').get(incomingId) as Row | undefined, 'n');
  return { added, removed, changed, unchanged: incomingTotal - added - changed };
}

/** Hostnames in the incoming set but not in the baseline. */
export function iterAdded(db: DatabaseSync, baselineId: number, incomingId: number, kind: DiffKind = 'dns', page?: { limit: number; offset: number }): IterableIterator<HostCounts> {
  const tail = page ? ' ORDER BY {count} DESC, {name} ASC LIMIT ? OFFSET ?' : '';
  const args = page ? [page.limit, page.offset] : [];
  if (kind === 'events') {
    return db
      .prepare(`${EVENT_DIFF_CTES}SELECT i.dest AS hostname, i.count AS count FROM inc i WHERE NOT EXISTS (SELECT 1 FROM base b WHERE b.dest = i.dest)${tail.replace('{count}', 'i.count').replace('{name}', 'i.dest')}`)
      .iterate(baselineId, incomingId, ...args) as IterableIterator<HostCounts>;
  }
  return db.prepare(`${NOT_IN_OTHER}${tail.replace('{count}', 'a.count').replace('{name}', 'a.hostname')}`).iterate(incomingId, baselineId, ...args) as IterableIterator<HostCounts>;
}

/** Hostnames in the baseline but not in the incoming set. */
export function iterRemoved(db: DatabaseSync, baselineId: number, incomingId: number, kind: DiffKind = 'dns', page?: { limit: number; offset: number }): IterableIterator<HostCounts> {
  const tail = page ? ' ORDER BY {count} DESC, {name} ASC LIMIT ? OFFSET ?' : '';
  const args = page ? [page.limit, page.offset] : [];
  if (kind === 'events') {
    return db
      .prepare(`${EVENT_DIFF_CTES}SELECT b.dest AS hostname, b.count AS count FROM base b WHERE NOT EXISTS (SELECT 1 FROM inc i WHERE i.dest = b.dest)${tail.replace('{count}', 'b.count').replace('{name}', 'b.dest')}`)
      .iterate(baselineId, incomingId, ...args) as IterableIterator<HostCounts>;
  }
  return db.prepare(`${NOT_IN_OTHER}${tail.replace('{count}', 'a.count').replace('{name}', 'a.hostname')}`).iterate(baselineId, incomingId, ...args) as IterableIterator<HostCounts>;
}

/** Hostnames present in both sets whose counts differ. */
export function iterChanged(db: DatabaseSync, baselineId: number, incomingId: number, kind: DiffKind = 'dns', page?: { limit: number; offset: number }): IterableIterator<CountChange> {
  const args = page ? [page.limit, page.offset] : [];
  if (kind === 'events') {
    const tail = page ? ' ORDER BY ABS(i.count - b.count) DESC, i.dest ASC LIMIT ? OFFSET ?' : '';
    return db
      .prepare(`${EVENT_DIFF_CTES}SELECT i.dest AS hostname, b.count AS oldCount, i.count AS newCount FROM inc i JOIN base b ON b.dest = i.dest WHERE b.count <> i.count${tail}`)
      .iterate(baselineId, incomingId, ...args) as IterableIterator<CountChange>;
  }
  const tail = page ? ' ORDER BY ABS(a.count - b.count) DESC, a.hostname ASC LIMIT ? OFFSET ?' : '';
  return db
    .prepare(
      'SELECT a.hostname AS hostname, b.count AS oldCount, a.count AS newCount ' +
        'FROM hosts a JOIN hosts b ON b.dataset_id = ? AND b.hostname = a.hostname ' +
        `WHERE a.dataset_id = ? AND a.count IS NOT NULL AND b.count IS NOT NULL AND a.count <> b.count${tail}`,
    )
    .iterate(baselineId, incomingId, ...args) as IterableIterator<CountChange>;
}
