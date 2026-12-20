import type { DatabaseSync } from 'node:sqlite';
import { resolveEventsDataset } from './huntpayload.js';
import { csvCell } from './csvout.js';

export interface EventQueryOptions {
  label?: string | null;
  src?: string | null;
  dst?: string | null;
  port?: string | number | null;
  proto?: string | null;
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
  'user_agent', 'tls_version', 'tls_cipher', 'tls_ja3', 'tls_cert_subject', 'tls_cert_issuer', 'src_zone', 'dst_zone', 'raw_line',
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
    sql += " AND (src_ip LIKE ? ESCAPE '!' OR dst_ip LIKE ? ESCAPE '!' OR dst_host LIKE ? ESCAPE '!' OR uri LIKE ? ESCAPE '!' OR user_agent LIKE ? ESCAPE '!' OR dns_answers LIKE ? ESCAPE '!' OR tls_ja3 LIKE ? ESCAPE '!' OR tls_cert_subject LIKE ? ESCAPE '!' OR tls_cert_issuer LIKE ? ESCAPE '!' OR raw_line LIKE ? ESCAPE '!')";
    params.push(pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern, pattern);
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
