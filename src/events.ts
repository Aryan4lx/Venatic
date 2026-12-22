import type { DatabaseSync } from 'node:sqlite';
import { resolveEventsDataset } from './huntpayload.js';
import { csvCell } from './csvout.js';

export interface EventQueryOptions {
  label?: string | null;
  src?: string | null;
  dst?: string | null;
  port?: string | number | null;
  proto?: string | null;
  action?: string | null;
  app?: string | null;
  rule?: string | null;
  user?: string | null;
  fileHash?: string | null;
  q?: string | null;
  from?: string | null;
  to?: string | null;
  limit?: number;
  offset?: number;
}

export interface EventRow {
  id: number;
  dataset_id: number;
  ts: number | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  dst_host: string | null;
  proto: string | null;
  duration_ms: number | null;
  bytes_sent: number | null;
  bytes_recv: number | null;
  rcode: string | null;
  qtype: string | null;
  dns_answers: string | null;
  method: string | null;
  uri: string | null;
  status: number | null;
  user_agent: string | null;
  tls_version: string | null;
  tls_cipher: string | null;
  tls_ja3: string | null;
  tls_cert_subject: string | null;
  tls_cert_issuer: string | null;
  src_zone: string | null;
  dst_zone: string | null;
  action: string | null;
  rule_id: string | null;
  rule_name: string | null;
  app: string | null;
  app_category: string | null;
  src_zone_role: string | null;
  dst_zone_role: string | null;
  user_name: string | null;
  session_id: string | null;
  threat_name: string | null;
  threat_type: string | null;
  severity: string | null;
  flow_uid: string | null;
  community_id: string | null;
  conn_state: string | null;
  history: string | null;
  src_pkts: number | null;
  dst_pkts: number | null;
  nat_src_ip: string | null;
  nat_dst_ip: string | null;
  nat_src_port: number | null;
  nat_dst_port: number | null;
  file_hash: string | null;
  file_name: string | null;
  mime_type: string | null;
  tls_ja3s: string | null;
  tls_validation: string | null;
  tls_sni_match: number | null;
  http_referrer: string | null;
  http_status_msg: string | null;
  dns_ttls: string | null;
  dns_rejected: number | null;
  auth_result: string | null;
  error_msg: string | null;
  raw_line: string | null;
  [key: string]: unknown;
}

export interface EventQueryResult {
  dataset: { label: string; imported_at: string; row_count: number };
  events: EventRow[];
  total: number;
  limit: number;
  offset: number;
}

function parseWhen(raw: string, field: 'from' | 'to'): number {
  const text = raw.trim();
  const invalid = () => new Error(`invalid ${field} timestamp '${raw}' (use ISO 8601 with timezone, e.g. 2026-10-31T10:42:00Z)`);
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|[+-]\d{2}:?\d{2}))?$/.exec(text);
  if (!m) throw invalid();
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const check = new Date(0);
  check.setUTCFullYear(year, month - 1, day);
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) throw invalid();
  if (m[4] !== undefined) {
    const hour = Number(m[4]);
    const minute = Number(m[5]);
    const second = m[6] === undefined ? 0 : Number(m[6]);
    if (hour > 23 || minute > 59 || second > 59) throw invalid();
    const tz = m[7];
    if (tz !== 'Z') {
      const off = tz.slice(1).replace(':', '');
      if (Number(off.slice(0, 2)) > 23 || Number(off.slice(2, 4)) > 59) throw invalid();
    }
  }
  const ms = Date.parse(text.replace(' ', 'T'));
  if (!Number.isFinite(ms)) throw invalid();
  return ms;
}

export const EVENT_CSV_COLUMNS = [
  'time_utc', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'dst_host', 'proto', 'duration_ms',
  'bytes_sent', 'bytes_recv', 'rcode', 'qtype', 'dns_answers', 'method', 'uri', 'status',
  'user_agent', 'tls_version', 'tls_cipher', 'tls_ja3', 'tls_cert_subject', 'tls_cert_issuer', 'src_zone', 'dst_zone',
  'action', 'rule_id', 'rule_name', 'app', 'app_category', 'src_zone_role', 'dst_zone_role', 'user_name', 'session_id',
  'threat_name', 'threat_type', 'severity', 'flow_uid', 'community_id', 'conn_state', 'history', 'src_pkts', 'dst_pkts',
  'nat_src_ip', 'nat_src_port', 'nat_dst_ip', 'nat_dst_port', 'file_hash', 'file_name', 'mime_type', 'tls_ja3s',
  'tls_validation', 'tls_sni_match', 'http_referrer', 'http_status_msg', 'dns_ttls', 'dns_rejected', 'auth_result', 'error_msg',
  'raw_line',
] as const;

/** One CSV line for an event row; timestamps are UTC ISO strings and all event columns are included. */
export function eventCsvRow(e: EventRow): string {
  return EVENT_CSV_COLUMNS.map((col) => {
    if (col === 'time_utc') return csvCell(e.ts === null || e.ts === undefined ? null : new Date(e.ts).toISOString());
    return csvCell(e[col]);
  }).join(',');
}

/** CSV export of raw events; timestamps are UTC ISO strings, all event columns included. */
export function eventsCsv(events: readonly EventRow[]): string {
  const header = EVENT_CSV_COLUMNS.join(',');
  const lines = events.map(eventCsvRow);
  return `${[header, ...lines].join('\r\n')}\r\n`;
}

interface EventQueryShape {
  dataset: EventQueryResult['dataset'];
  sql: string;
  countSql: string;
  params: (string | number)[];
}

function buildEventQuery(db: DatabaseSync, tenant: string, o: EventQueryOptions): EventQueryShape {
  const ds = resolveEventsDataset(db, tenant, o.label ?? null);
  const proto = (o.proto ?? '').trim();
  if (proto && !/^[a-z0-9_-]{1,32}$/i.test(proto)) throw new Error(`invalid proto '${proto}'`);
  const action = (o.action ?? '').trim().toLowerCase();
  if (action && !/^[a-z0-9_.-]{1,48}$/i.test(action)) throw new Error(`invalid action '${action}'`);
  const app = (o.app ?? '').trim().toLowerCase();
  if (app && !/^[a-z0-9_.-]{1,48}$/i.test(app)) throw new Error(`invalid app '${app}'`);
  const rule = (o.rule ?? '').trim();
  if (rule.length > 128) throw new Error(`invalid rule '${rule.slice(0, 32)}...' (at most 128 characters)`);
  const user = (o.user ?? '').trim();
  if (user.length > 128) throw new Error(`invalid user '${user.slice(0, 32)}...' (at most 128 characters)`);
  const fileHashRaw = (o.fileHash ?? '').trim();
  if (fileHashRaw && !/^[a-f0-9]{32,64}$/i.test(fileHashRaw)) throw new Error(`invalid fileHash '${fileHashRaw}' (expected hex sha256/md5)`);
  const fileHash = fileHashRaw.toLowerCase();
  const q = (o.q ?? '').trim();
  if (q.length > 200) throw new Error('q must be at most 200 characters');
  let port: number | undefined;
  if (o.port !== null && o.port !== undefined && String(o.port).trim() !== '') {
    const rawPort = String(o.port).trim();
    if (!/^\d{1,5}$/.test(rawPort) || Number(rawPort) < 1 || Number(rawPort) > 65535) throw new Error(`invalid port '${rawPort}' (expected 1-65535)`);
    port = Number(rawPort);
  }
  const from = o.from && o.from.trim() ? parseWhen(o.from, 'from') : undefined;
  const to = o.to && o.to.trim() ? parseWhen(o.to, 'to') : undefined;
  if (from !== undefined && to !== undefined && from > to) throw new Error('from must not be after to');

  const useFts = q.length >= 3;
  let sql = 'SELECT events.* FROM ';
  const params: (string | number)[] = [];
  if (useFts) {
    sql += '(SELECT rowid AS event_id FROM events_fts WHERE events_fts MATCH ?) f CROSS JOIN events ON events.id = f.event_id';
    params.push(`"${q.replace(/"/g, '""')}"`);
  } else {
    sql += 'events';
  }
  sql += ' WHERE events.dataset_id = ?';
  params.push(ds.id);
  if (o.src !== null && o.src !== undefined) {
    sql += ' AND src_ip = ?';
    params.push(o.src);
  }
  if (o.dst !== null && o.dst !== undefined) {
    sql += ' AND dst_ip = ?';
    params.push(o.dst);
  }
  if (port !== undefined) {
    sql += ' AND dst_port = ?';
    params.push(port);
  }
  if (proto) {
    sql += ' AND lower(proto) = ?';
    params.push(proto.toLowerCase());
  }
  if (action) {
    sql += ' AND action = ?';
    params.push(action);
  }
  if (app) {
    sql += ' AND app = ?';
    params.push(app);
  }
  if (rule) {
    sql += ' AND (rule_id = ? OR rule_name = ?)';
    params.push(rule, rule);
  }
  if (user) {
    sql += ' AND user_name = ?';
    params.push(user);
  }
  if (fileHash) {
    sql += ' AND lower(file_hash) = ?';
    params.push(fileHash);
  }
  if (from !== undefined) {
    sql += ' AND ts >= ?';
    params.push(from);
  }
  if (to !== undefined) {
    sql += ' AND ts <= ?';
    params.push(to);
  }
  if (q && !useFts) {
    // escape LIKE metacharacters so a literal % or _ searches for itself; trigram FTS needs at least 3 chars
    const pattern = `%${q.replace(/[!%_]/g, '!$&')}%`;
    sql += " AND (src_ip LIKE ? ESCAPE '!' OR dst_ip LIKE ? ESCAPE '!' OR dst_host LIKE ? ESCAPE '!' OR uri LIKE ? ESCAPE '!' OR user_agent LIKE ? ESCAPE '!' OR dns_answers LIKE ? ESCAPE '!' OR tls_ja3 LIKE ? ESCAPE '!' OR tls_cert_subject LIKE ? ESCAPE '!' OR tls_cert_issuer LIKE ? ESCAPE '!' OR raw_line LIKE ? ESCAPE '!' OR rule_name LIKE ? ESCAPE '!' OR threat_name LIKE ? ESCAPE '!' OR file_name LIKE ? ESCAPE '!' OR file_hash LIKE ? ESCAPE '!' OR user_name LIKE ? ESCAPE '!')";
    params.push(pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern);
  }
  const countSql = sql.replace('SELECT events.* FROM', 'SELECT COUNT(*) AS n FROM');
  sql += ' ORDER BY ts DESC';
  return {
    dataset: { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count },
    sql,
    countSql,
    params,
  };
}

/** Query plan for the raw event search, used by tests and the benchmark fixture. */
export function eventQueryPlan(db: DatabaseSync, tenant: string, o: EventQueryOptions = {}): string[] {
  const q = buildEventQuery(db, tenant, o);
  const rows = db.prepare(`EXPLAIN QUERY PLAN ${q.sql}`).all(...q.params) as { detail?: unknown }[];
  return rows.map((r) => String(r.detail ?? ''));
}

/** Raw event search shared by `/api/events` and `th events`: exact filters, time window and safe substring search. */
export function queryEvents(db: DatabaseSync, tenant: string, o: EventQueryOptions = {}): EventQueryResult {
  const limit = o.limit ?? 50;
  const offset = o.offset ?? 0;
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('limit must be an integer between 1 and 200');
  if (!Number.isInteger(offset) || offset < 0) throw new Error('offset must be an integer >= 0');
  const q = buildEventQuery(db, tenant, o);
  const count = db.prepare(q.countSql).get(...q.params) as { n?: number } | undefined;
  // SAFETY: SELECT * FROM events returns the columns declared in EventRow (nullability mirrors the events schema).
  const events = db.prepare(`${q.sql} LIMIT ? OFFSET ?`).all(...q.params, limit, offset) as unknown as EventRow[];
  return { dataset: q.dataset, events, total: Number(count?.n ?? 0), limit, offset };
}

/** All rows matching the event filters, streamed oldest query order (newest first) for complete CSV exports. */
export function iterateEvents(db: DatabaseSync, tenant: string, o: EventQueryOptions = {}): { dataset: EventQueryResult['dataset']; rows: IterableIterator<EventRow> } {
  const q = buildEventQuery(db, tenant, o);
  // SAFETY: SELECT * FROM events returns the columns declared in EventRow (nullability mirrors the events schema).
  const rows = db.prepare(q.sql).iterate(...q.params) as unknown as IterableIterator<EventRow>;
  return { dataset: q.dataset, rows };
}
