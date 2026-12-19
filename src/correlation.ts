// Cross-detector correlation: group findings by explicit entity within one dataset and attach the entity's event timeline.
import type { DatabaseSync } from 'node:sqlite';
import { runEnsemble } from './ensemble.js';
import { resolveEventsDataset } from './huntpayload.js';
import { detectorVersionFor } from './contracts.js';

export type EntityKind = 'ip' | 'domain';

export interface EntityRef {
  kind: EntityKind;
  value: string;
}

export interface EntityVote {
  hunt: string;
  subject: string;
  score: number;
  detail: string;
  detectorVersion: string;
}

export interface TimelineBucket {
  start: string;
  count: number;
  bytesSent: number;
  bytesRecv: number;
}

export interface CorrelatedEntity {
  entity: EntityRef;
  detectors: string[];
  votes: EntityVote[];
  eventCount: number;
  firstSeen: string | null;
  lastSeen: string | null;
  bucketMs: number | null;
  timeline: TimelineBucket[];
}

export interface CorrelationReport {
  tenant: string;
  scope: 'dataset';
  dataset: { id: number; label: string; kind: string };
  minDetectors: number;
  totalEntities: number;
  entities: CorrelatedEntity[];
  notes: string[];
}

export interface CorrelationOptions {
  dataset?: string | null;
  minDetectors?: number;
  entity?: string | null;
  limit?: number;
}

// Findings from these hunts describe tenant-wide state rather than the selected dataset.
const TENANT_SCOPED_HUNTS = new Set(['coverage', 'chokepoints', 'inventory', 'drift', 'peers', 'epochs']);
const MAX_ENUMERATED_FINDINGS = 500;
const BUCKET_STEPS_MS = [
  60_000, 5 * 60_000, 15 * 60_000, 30 * 60_000, 3600_000,
  3 * 3600_000, 6 * 3600_000, 12 * 3600_000, 86400_000, 7 * 86400_000,
];
const MAX_BUCKETS = 48;

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const DOMAIN = /\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}\b/g;
// URI paths like /admin/login.php look like domains - reject path tokens and common file extensions.
const FILE_EXTENSIONS = new Set(['php', 'html', 'htm', 'js', 'css', 'json', 'txt', 'xml', 'aspx', 'jsp', 'svg', 'png', 'jpg', 'gif', 'ico', 'gz', 'zip', 'log', 'csv', 'pdf', 'exe', 'dll', 'py', 'sh']);

/** Extract explicit ip/domain entities from a finding subject (subject only, never free text). */
export function extractEntities(subject: string): EntityRef[] {
  const text = String(subject ?? '');
  const hits: { index: number; entity: EntityRef }[] = [];
  for (const m of text.matchAll(IPV4)) {
    if (m.index === undefined) continue;
    hits.push({ index: m.index, entity: { kind: 'ip', value: m[0] } });
  }
  for (const m of text.toLowerCase().matchAll(DOMAIN)) {
    if (m.index === undefined) continue;
    const value = m[0].replace(/\.$/, '');
    if (!value) continue;
    const before = text[m.index - 1];
    if (before === '/' || before === '\\') continue;
    const tld = value.slice(value.lastIndexOf('.') + 1);
    if (FILE_EXTENSIONS.has(tld)) continue;
    hits.push({ index: m.index, entity: { kind: 'domain', value } });
  }
  hits.sort((a, b) => a.index - b.index);
  const seen = new Set<string>();
  const out: EntityRef[] = [];
  for (const h of hits) {
    const key = `${h.entity.kind}:${h.entity.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(h.entity);
  }
  return out;
}

function parseEntityFilter(raw: string | null | undefined): EntityRef | null {
  if (!raw || !raw.trim()) return null;
  const text = raw.trim().toLowerCase();
  const prefixed = /^(ip|domain):(.+)$/.exec(text);
  const kind = prefixed ? (prefixed[1] as EntityKind) : (/^[\d.]+$/.test(text) ? 'ip' : 'domain');
  const value = prefixed ? prefixed[2].trim() : text;
  if (!value) return null;
  return { kind, value };
}

function pickBucketMs(spanMs: number): number {
  for (const step of BUCKET_STEPS_MS) {
    if (spanMs / step <= MAX_BUCKETS) return step;
  }
  return BUCKET_STEPS_MS[BUCKET_STEPS_MS.length - 1];
}

interface EntityEventScope {
  where: string;
  params: (string | number)[];
}

function entityEventScope(datasetId: number, entity: EntityRef): EntityEventScope {
  if (entity.kind === 'ip') {
    return {
      where: 'dataset_id = ? AND (src_ip = ? OR dst_ip = ?)',
      params: [datasetId, entity.value, entity.value],
    };
  }
  return {
    where: "dataset_id = ? AND (lower(dst_host) = ? OR lower(dst_host) LIKE ?)",
    params: [datasetId, entity.value, `%.${entity.value}`],
  };
}

function entityActivity(db: DatabaseSync, datasetId: number, entity: EntityRef): Pick<CorrelatedEntity, 'eventCount' | 'firstSeen' | 'lastSeen' | 'bucketMs' | 'timeline'> {
  const scope = entityEventScope(datasetId, entity);
  const bounds = db.prepare(`SELECT COUNT(*) AS n, MIN(ts) AS minTs, MAX(ts) AS maxTs FROM events WHERE ${scope.where}`).get(...scope.params) as
    | { n: number; minTs: number | null; maxTs: number | null }
    | undefined;
  const eventCount = Number(bounds?.n ?? 0);
  if (bounds?.minTs == null || bounds?.maxTs == null) {
    return { eventCount, firstSeen: null, lastSeen: null, bucketMs: null, timeline: [] };
  }
  const minTs = Number(bounds.minTs);
  const maxTs = Number(bounds.maxTs);
  const bucketMs = pickBucketMs(Math.max(0, maxTs - minTs));
  const rows = db
    .prepare(
      `SELECT CAST(ts / ? AS INTEGER) * ? AS bucket, COUNT(*) AS n,
              COALESCE(SUM(bytes_sent), 0) AS sent, COALESCE(SUM(bytes_recv), 0) AS recv
       FROM events WHERE ${scope.where} AND ts IS NOT NULL
       GROUP BY bucket ORDER BY bucket`,
    )
    .all(bucketMs, bucketMs, ...scope.params) as { bucket: number; n: number; sent: number; recv: number }[];
  return {
    eventCount,
    firstSeen: new Date(minTs).toISOString(),
    lastSeen: new Date(maxTs).toISOString(),
    bucketMs,
    timeline: rows.map((r) => ({
      start: new Date(Number(r.bucket)).toISOString(),
      count: Number(r.n),
      bytesSent: Number(r.sent),
      bytesRecv: Number(r.recv),
    })),
  };
}

/** Correlate ensemble findings by entity within one dataset and attach each entity's event activity timeline. */
export async function correlateFindings(db: DatabaseSync, dbPath: string, tenant: string, opts: CorrelationOptions = {}): Promise<CorrelationReport> {
  const t = tenant.trim();
  if (!t) throw new Error('tenant is required');
  const minDetectors = opts.minDetectors ?? 2;
  if (!Number.isInteger(minDetectors) || minDetectors < 1) throw new Error('minDetectors must be a positive integer');
  const limit = opts.limit ?? 20;
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('limit must be an integer between 1 and 100');
  const entityFilter = parseEntityFilter(opts.entity);

  const ds = resolveEventsDataset(db, t, opts.dataset ?? null);
  const notes: string[] = [];
  const ensemble = await runEnsemble(db, ds.id, dbPath, t, MAX_ENUMERATED_FINDINGS, 0);
  if (ensemble.total > ensemble.rows.length) {
    notes.push(`correlation used the top ${ensemble.rows.length} of ${ensemble.total} findings`);
  }

  const excluded = new Set<string>();
  const byEntity = new Map<string, { entity: EntityRef; votes: EntityVote[] }>();
  const voteKeys = new Set<string>();
  for (const row of ensemble.rows) {
    if (TENANT_SCOPED_HUNTS.has(row.hunt)) {
      excluded.add(row.hunt);
      continue;
    }
    for (const entity of extractEntities(row.subject)) {
      const key = `${entity.kind}:${entity.value}`;
      const voteKey = `${key}\u0000${row.hunt}\u0000${row.subject}\u0000${row.detail}`;
      if (voteKeys.has(voteKey)) continue;
      voteKeys.add(voteKey);
      let bucket = byEntity.get(key);
      if (!bucket) {
        bucket = { entity, votes: [] };
        byEntity.set(key, bucket);
      }
      bucket.votes.push({
        hunt: row.hunt,
        subject: row.subject,
        score: row.score,
        detail: row.detail,
        detectorVersion: detectorVersionFor(row.hunt),
      });
    }
  }
  if (excluded.size) notes.push(`tenant-scoped hunts excluded (identity is dataset-scoped): ${[...excluded].sort().join(', ')}`);
  for (const n of ensemble.notes) notes.push(n);

  const threshold = entityFilter ? 1 : minDetectors;
  const matched = [...byEntity.values()]
    .map((b) => {
      const votes = b.votes.slice().sort((a, c) => c.score - a.score || a.hunt.localeCompare(c.hunt));
      const detectors = [...new Set(votes.map((v) => v.hunt))].sort();
      return { entity: b.entity, detectors, votes };
    })
    .filter((g) => g.detectors.length >= threshold)
    .filter((g) => {
      if (!entityFilter) return true;
      return g.entity.kind === entityFilter.kind && g.entity.value.toLowerCase() === entityFilter.value;
    })
    .sort((a, b) => b.detectors.length - a.detectors.length || b.votes[0].score - a.votes[0].score || a.entity.value.localeCompare(b.entity.value));

  const entities: CorrelatedEntity[] = matched.slice(0, limit).map((g) => ({
    entity: g.entity,
    detectors: g.detectors,
    votes: g.votes,
    ...entityActivity(db, ds.id, g.entity),
  }));

  return {
    tenant: t,
    scope: 'dataset',
    dataset: { id: ds.id, label: ds.label, kind: ds.kind },
    minDetectors,
    totalEntities: matched.length,
    entities,
    notes,
  };
}
