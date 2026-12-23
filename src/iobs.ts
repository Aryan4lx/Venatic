// Indicators of Behavior: tenant-scoped behavior indicators that run through
// the existing hunt engine with fixed parameters and tag matching findings.
import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { resolveEventsDataset, executeHunt } from './huntpayload.js';
import { allHuntIds, getLocalHunt } from './extensions.js';
import { getHunt } from './huntcatalog.js';

export type IobParamValue = string | number;

export interface Iob {
  id: number;
  tenant: string;
  name: string;
  hunt: string;
  params: Record<string, IobParamValue>;
  minScore: number | null;
  description: string;
  references: string[];
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface IobInput {
  id?: unknown;
  name: unknown;
  hunt: unknown;
  params?: unknown;
  minScore?: unknown;
  description: unknown;
  references?: unknown;
  enabled?: unknown;
}

export interface IobTag {
  id: number;
  name: string;
}

export interface IobEvaluationResult {
  iob: Iob;
  findings: Record<string, unknown>[];
  counts: { findings: number; belowMinScore: number; suppressed: number; belowThreshold: number };
  error?: string;
}

export interface IobEvaluationFinding extends Record<string, unknown> {
  hunt: string;
  subject: string;
  score: number;
  iobs: IobTag[];
}

export interface IobEvaluationReport {
  tenant: string;
  generatedAt: string;
  dataset: { id: number; label: string; imported_at: string; row_count: number };
  results: IobEvaluationResult[];
  findings: IobEvaluationFinding[];
}

const EXCLUDED_HUNTS = new Set(['ensemble', 'dns-clusters']);

// Parameters each hunt reads from huntPayload, mirrored here so IOBs cannot
// smuggle unknown or irrelevant knobs.
const HUNT_PARAMS: Record<string, readonly string[]> = {
  beaconing: ['min-conns', 'max-cv', 'min-interval', 'limit'],
  'fft-beacons': ['min-conns', 'http-get-200', 'limit'],
  'long-conns': ['min-duration', 'limit'],
  volume: ['by', 'limit'],
  lateral: ['min-conns', 'limit'],
  scan: ['min-pairs', 'limit'],
  web: ['min-404', 'limit'],
  'tls-nonstd-port': ['min-sessions', 'limit'],
  'http-nonstd-port': ['min-conns', 'limit'],
  'http-encoded-uri': ['min-conns', 'limit'],
  dnstunnel: ['min-conns', 'limit'],
  gaps: ['from', 'to', 'limit'],
  'ml-anomaly': ['limit'],
  'ml-lines': ['limit'],
};
const DEFAULT_PARAMS: readonly string[] = ['limit'];

function ensureSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS behavior_indicators (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tenant TEXT NOT NULL,
      name TEXT NOT NULL,
      hunt TEXT NOT NULL,
      params TEXT NOT NULL DEFAULT '{}',
      min_score INTEGER,
      description TEXT NOT NULL,
      refs TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_behavior_indicators_tenant_name
      ON behavior_indicators (tenant, name COLLATE NOCASE);
  `);
}

function cleanTenant(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') throw new Error('tenant is required');
  return value.trim();
}

function cleanName(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') throw new Error('iob name is required');
  const name = value.trim();
  if (name.length > 80) throw new Error('iob name is too long (max 80)');
  return name;
}

function cleanDescription(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') throw new Error('description is required');
  const text = value.trim();
  if (text.length > 1000) throw new Error('description is too long (max 1000)');
  return text;
}

function cleanHunt(value: unknown): string {
  if (typeof value !== 'string' || value.trim() === '') throw new Error('hunt is required');
  const hunt = value.trim().toLowerCase();
  if (EXCLUDED_HUNTS.has(hunt)) throw new Error(`hunt '${hunt}' cannot be evaluated as an iob`);
  const known = getHunt(hunt) ?? getLocalHunt(hunt);
  if (!known) throw new Error(`unknown hunt '${hunt}' (one of: ${allHuntIds().filter((h) => !EXCLUDED_HUNTS.has(h)).join(', ')})`);
  return hunt;
}

function cleanParams(raw: unknown, hunt: string): Record<string, IobParamValue> {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('params must be an object');
  const allowed = HUNT_PARAMS[hunt] ?? DEFAULT_PARAMS;
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length > 20) throw new Error('params allows at most 20 entries');
  const out: Record<string, IobParamValue> = {};
  for (const [key, value] of entries) {
    if (!allowed.includes(key)) throw new Error(`unknown parameter '${key}' for hunt '${hunt}' (allowed: ${allowed.join(', ')})`);
    if (key === 'by') {
      if (value !== 'src' && value !== 'dst') throw new Error("'by' must be 'src' or 'dst'");
      out[key] = value;
      continue;
    }
    if (key === 'from' || key === 'to') {
      if (typeof value !== 'string' || value.trim() === '') throw new Error(`'${key}' must be a non-empty string`);
      if (value.trim().length > 200) throw new Error(`'${key}' is too long (max 200)`);
      out[key] = value.trim();
      continue;
    }
    if (key === 'http-get-200') {
      const on = value === true || value === 1 || value === 'true' || value === '1';
      const off = value === false || value === 0 || value === 'false' || value === '0';
      if (!on && !off) throw new Error("'http-get-200' must be true or false");
      out[key] = on ? 'true' : 'false';
      continue;
    }
    const n = typeof value === 'number' ? value : typeof value === 'string' && value.trim() !== '' ? Number(value) : Number.NaN;
    if (key === 'limit') {
      if (!Number.isInteger(n) || n < 1 || n > 1000) throw new Error("'limit' must be an integer between 1 and 1000");
      out[key] = n;
      continue;
    }
    if (!Number.isFinite(n) || n < 0) throw new Error(`'${key}' must be a non-negative number`);
    out[key] = n;
  }
  return out;
}

function cleanReferences(raw: unknown): string[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw new Error('references must be an array');
  if (raw.length > 10) throw new Error('references allows at most 10 references');
  return raw.map((v, i) => {
    if (typeof v !== 'string' || v.trim() === '') throw new Error(`reference ${i + 1} is required`);
    const ref = v.trim();
    if (ref.length > 300) throw new Error(`reference ${i + 1} is too long (max 300)`);
    return ref;
  });
}

function cleanMinScore(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : Number.NaN;
  if (!Number.isInteger(n) || n < 0 || n > 100) throw new Error('minScore must be an integer between 0 and 100');
  return n;
}

interface IobRow {
  id: number;
  tenant: string;
  name: string;
  hunt: string;
  params: string;
  min_score: number | null;
  description: string;
  refs: string;
  enabled: number;
  created_at: string;
  updated_at: string;
}

function fromRow(row: IobRow): Iob {
  return {
    id: row.id,
    tenant: row.tenant,
    name: row.name,
    hunt: row.hunt,
    params: JSON.parse(row.params) as Record<string, IobParamValue>,
    minScore: row.min_score === null ? null : row.min_score,
    description: row.description,
    references: JSON.parse(row.refs) as string[],
    enabled: Boolean(row.enabled),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listIobs(db: DatabaseSync, tenant: string): Iob[] {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  // SAFETY: SELECT * returns the exact columns declared in IobRow.
  const rows = db.prepare('SELECT * FROM behavior_indicators WHERE tenant = ? ORDER BY name COLLATE NOCASE, id').all(t) as unknown as IobRow[];
  return rows.map(fromRow);
}

export function getIob(db: DatabaseSync, tenant: string, id: number): Iob | undefined {
  ensureSchema(db);
  // SAFETY: SELECT * returns the exact columns declared in IobRow.
  const row = db.prepare('SELECT * FROM behavior_indicators WHERE tenant = ? AND id = ?').get(cleanTenant(tenant), id) as unknown as IobRow | undefined;
  return row ? fromRow(row) : undefined;
}

export function saveIob(db: DatabaseSync, tenant: string, input: IobInput): Iob {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  const name = cleanName(input.name);
  const hunt = cleanHunt(input.hunt);
  const params = cleanParams(input.params, hunt);
  const description = cleanDescription(input.description);
  const references = cleanReferences(input.references);
  const minScore = cleanMinScore(input.minScore);

  type Existing = { id: number; name: string; enabled: number; created_at: string };
  let existing: Existing | undefined;
  if (input.id !== undefined && input.id !== null) {
    const id = typeof input.id === 'number' ? input.id : Number(input.id);
    if (!Number.isInteger(id) || id < 1) throw new Error('no behavior indicator #' + String(input.id));
    // SAFETY: the selected columns match the Existing shape.
    existing = db.prepare('SELECT id, name, enabled, created_at FROM behavior_indicators WHERE tenant = ? AND id = ?').get(t, id) as unknown as Existing | undefined;
    if (!existing) throw new Error(`no behavior indicator #${id}`);
  }
  // SAFETY: the selected columns match the Existing shape.
  const byName = db.prepare('SELECT id, name, enabled, created_at FROM behavior_indicators WHERE tenant = ? AND name = ? COLLATE NOCASE').get(t, name) as unknown as Existing | undefined;
  if (existing && byName && byName.id !== existing.id) throw new Error(`behavior indicator name '${name}' is already used by #${byName.id}`);
  if (!existing) existing = byName;

  let enabled: boolean;
  if (input.enabled === undefined) enabled = existing ? Boolean(existing.enabled) : true;
  else if (typeof input.enabled !== 'boolean') throw new Error('enabled must be a boolean');
  else enabled = input.enabled;

  const now = new Date().toISOString();
  const paramsJson = JSON.stringify(params);
  const refsJson = JSON.stringify(references);
  let id: number;
  if (existing) {
    db.prepare('UPDATE behavior_indicators SET name = ?, hunt = ?, params = ?, min_score = ?, description = ?, refs = ?, enabled = ?, updated_at = ? WHERE id = ? AND tenant = ?')
      .run(name, hunt, paramsJson, minScore, description, refsJson, enabled ? 1 : 0, now, existing.id, t);
    id = existing.id;
  } else {
    const res = db.prepare('INSERT INTO behavior_indicators (tenant, name, hunt, params, min_score, description, refs, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(t, name, hunt, paramsJson, minScore, description, refsJson, enabled ? 1 : 0, now, now);
    id = Number(res.lastInsertRowid);
  }
  return getIob(db, t, id)!;
}

export function removeIob(db: DatabaseSync, tenant: string, id: number): boolean {
  ensureSchema(db);
  return Number(db.prepare('DELETE FROM behavior_indicators WHERE tenant = ? AND id = ?').run(cleanTenant(tenant), id).changes) > 0;
}

function findingSubject(row: Record<string, unknown>): string {
  if (typeof row.subject === 'string' && row.subject.trim() !== '') return row.subject;
  const src = typeof row.src_ip === 'string' ? row.src_ip : typeof row.src === 'string' ? row.src : undefined;
  const dst = typeof row.dst_ip === 'string' ? row.dst_ip : typeof row.dst === 'string' ? row.dst : undefined;
  if (src && dst) {
    const port = typeof row.dst_port === 'number' ? row.dst_port : null;
    return `${src} -> ${dst}${port !== null ? `:${port}` : ''}`;
  }
  for (const key of ['hostname', 'host', 'ip', 'uri', 'path', 'user', 'name', 'entity', 'dst', 'src']) {
    const v = row[key];
    if (typeof v === 'string' && v.trim() !== '') return v;
  }
  return 'finding';
}

export async function evaluateIobs(
  db: DatabaseSync,
  dbPath: string,
  tenant: string,
  opts: { id?: number; label?: string | null; hunt?: string } = {},
): Promise<IobEvaluationReport> {
  ensureSchema(db);
  const t = cleanTenant(tenant);
  let selected: Iob[];
  if (opts.id !== undefined) {
    const iob = getIob(db, t, opts.id);
    if (!iob) throw new Error(`no behavior indicator #${opts.id}`);
    selected = [iob];
  } else {
    selected = listIobs(db, t).filter((i) => i.enabled && (opts.hunt === undefined || i.hunt === opts.hunt));
  }
  const ds = resolveEventsDataset(db, t, opts.label ?? null);

  const results: IobEvaluationResult[] = [];
  const merged = new Map<string, IobEvaluationFinding>();
  for (const iob of selected) {
    const q = new URLSearchParams({ hunt: iob.hunt, label: ds.label });
    for (const [k, v] of Object.entries(iob.params)) q.set(k, String(v));
    let payload: unknown;
    try {
      payload = await executeHunt(db, dbPath, t, q);
    } catch (err) {
      results.push({
        iob,
        findings: [],
        counts: { findings: 0, belowMinScore: 0, suppressed: 0, belowThreshold: 0 },
        error: err instanceof Error ? err.message : String(err),
      });
      continue;
    }
    const obj = (payload && typeof payload === 'object' ? payload : {}) as { findings?: unknown; suppressed?: unknown; belowThreshold?: unknown };
    let raw: unknown[];
    if (Array.isArray(obj.findings)) raw = obj.findings;
    else if (obj.findings && typeof obj.findings === 'object' && Array.isArray((obj.findings as { rows?: unknown }).rows)) raw = (obj.findings as { rows: unknown[] }).rows;
    else {
      results.push({
        iob,
        findings: [],
        counts: { findings: 0, belowMinScore: 0, suppressed: 0, belowThreshold: 0 },
        error: 'hunt returned no finding rows',
      });
      continue;
    }
    const kept: Record<string, unknown>[] = [];
    let belowMinScore = 0;
    for (const item of raw) {
      if (item === null || typeof item !== 'object') continue;
      const row = item as Record<string, unknown>;
      const score = Number.isFinite(Number(row.score)) ? Number(row.score) : 0;
      if (iob.minScore !== null && score < iob.minScore) {
        belowMinScore++;
        continue;
      }
      const finding = { ...row, hunt: iob.hunt, subject: findingSubject(row), score };
      kept.push(finding);
      const key = `${iob.hunt}\u0000${String(finding.subject)}`;
      const prev = merged.get(key);
      if (prev) {
        if (!prev.iobs.some((x) => x.id === iob.id)) prev.iobs.push({ id: iob.id, name: iob.name });
        if (score > prev.score) prev.score = score;
      } else {
        merged.set(key, { ...finding, iobs: [{ id: iob.id, name: iob.name }] });
      }
    }
    results.push({
      iob,
      findings: kept,
      counts: {
        findings: kept.length,
        belowMinScore,
        suppressed: Number(obj.suppressed) || 0,
        belowThreshold: Number(obj.belowThreshold) || 0,
      },
    });
  }

  const findings = [...merged.values()].sort((a, b) => b.score - a.score || a.hunt.localeCompare(b.hunt) || a.subject.localeCompare(b.subject));
  return {
    tenant: t,
    generatedAt: new Date().toISOString(),
    dataset: { id: ds.id, label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count },
    results,
    findings,
  };
}

// Open Cybersecurity Alliance extension definitions used by STIX IOB export.
const OCA_BEHAVIOR_EXT = 'extension-definition--9c59fd79-4215-4ba2-920d-3e4f320e1e62';
const OCA_DETECTION_EXT = 'extension-definition--c4690e13-107e-4796-8158-0dcf1ae7bc89';
const STIX_ANALYTIC_TYPE = 'venatic hunt - base64 encoded JSON';

export interface StixBundle {
  type: 'bundle';
  id: string;
  spec_version: '2.1';
  objects: Record<string, unknown>[];
}

export interface IobStixImportResult {
  added: number;
  updated: number;
  skipped: number;
  errors: string[];
}

function stixUuid(seed: string): string {
  const h = createHash('sha256').update(seed).digest('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${((parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function stixExternalRefs(refs: string[]): { source_name: string; url?: string; description?: string }[] {
  return refs.map((ref) => (/^https?:\/\//i.test(ref) ? { source_name: 'reference', url: ref } : { source_name: 'reference', description: ref }));
}

function refFromStix(item: unknown): string | null {
  if (!item || typeof item !== 'object') return null;
  const r = item as { url?: unknown; description?: unknown; source_name?: unknown };
  for (const v of [r.url, r.description, r.source_name]) {
    if (typeof v === 'string' && v.trim() !== '') return v.trim();
  }
  return null;
}

export function exportIobsStix(db: DatabaseSync, tenant: string): StixBundle {
  const t = cleanTenant(tenant);
  const iobs = listIobs(db, t);
  const created = iobs.reduce((min, i) => (i.createdAt < min ? i.createdAt : min), iobs[0]?.createdAt ?? '');
  const modified = iobs.reduce((max, i) => (i.updatedAt > max ? i.updatedAt : max), created || new Date().toISOString());
  const identityId = `identity--${stixUuid('venatic:identity')}`;
  const objects: Record<string, unknown>[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: created || new Date().toISOString(),
      modified,
      name: 'venatic',
      identity_class: 'system',
    },
  ];
  for (const iob of iobs) {
    const key = `venatic:iob:${t}:${iob.name.toLowerCase()}`;
    const behaviorId = `x-oca-behavior--${stixUuid(`${key}:behavior`)}`;
    const detectionId = `x-oca-detection--${stixUuid(`${key}:detection`)}`;
    const base = {
      spec_version: '2.1',
      created_by_ref: identityId,
      created: iob.createdAt,
      modified: iob.updatedAt,
      name: iob.name,
      description: iob.description,
    };
    objects.push(
      {
        ...base,
        type: 'x-oca-behavior',
        id: behaviorId,
        behavior_class: 'anomalous',
        ...(iob.references.length > 0 ? { external_references: stixExternalRefs(iob.references) } : {}),
        extensions: { [OCA_BEHAVIOR_EXT]: { extension_type: 'new-sdo' } },
      },
      {
        ...base,
        type: 'x-oca-detection',
        id: detectionId,
        analytic: {
          type: STIX_ANALYTIC_TYPE,
          rule: Buffer.from(JSON.stringify({ engine: 'venatic', version: 1, hunt: iob.hunt, params: iob.params, minScore: iob.minScore, enabled: iob.enabled })).toString('base64'),
        },
        extensions: { [OCA_DETECTION_EXT]: { extension_type: 'new-sdo' } },
      },
      {
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${stixUuid(`${key}:relationship`)}`,
        created_by_ref: identityId,
        created: iob.createdAt,
        modified: iob.updatedAt,
        relationship_type: 'detects',
        source_ref: detectionId,
        target_ref: behaviorId,
      },
    );
  }
  const bundleId = stixUuid(`venatic:iob:bundle:${t}:${iobs.map((i) => `${i.id}:${i.updatedAt}`).join('|')}`);
  return { type: 'bundle', id: `bundle--${bundleId}`, spec_version: '2.1', objects };
}

function stixObjectList(doc: unknown): Record<string, unknown>[] {
  if (Array.isArray(doc)) return doc.filter((o): o is Record<string, unknown> => o !== null && typeof o === 'object');
  if (doc && typeof doc === 'object') {
    const d = doc as { type?: unknown; spec_version?: unknown; objects?: unknown };
    if (d.type === 'bundle') {
      if (d.spec_version !== '2.1') throw new Error('not a STIX 2.1 bundle');
      if (!Array.isArray(d.objects)) throw new Error('STIX bundle has no objects array');
      return d.objects.filter((o): o is Record<string, unknown> => o !== null && typeof o === 'object');
    }
    if (typeof d.type === 'string') return [doc as Record<string, unknown>];
  }
  throw new Error('not a STIX 2.1 bundle');
}

export function importIobsStix(db: DatabaseSync, tenant: string, doc: unknown): IobStixImportResult {
  const t = cleanTenant(tenant);
  const objects = stixObjectList(doc);
  const detections = objects.filter((o) => o.type === 'x-oca-detection');
  if (detections.length === 0) throw new Error('no x-oca-detection objects found in STIX document');

  const behaviors = new Map<string, Record<string, unknown>>();
  for (const o of objects) if (o.type === 'x-oca-behavior' && typeof o.id === 'string') behaviors.set(o.id, o);
  const detects = new Map<string, string>();
  for (const o of objects) {
    if (o.type === 'relationship' && o.relationship_type === 'detects' && typeof o.source_ref === 'string' && typeof o.target_ref === 'string') {
      detects.set(o.source_ref, o.target_ref);
    }
  }

  const existing = new Set(listIobs(db, t).map((i) => i.name.toLowerCase()));
  const result: IobStixImportResult = { added: 0, updated: 0, skipped: 0, errors: [] };
  for (const det of detections) {
    const detName = typeof det.name === 'string' ? det.name.trim() : '';
    const label = detName || '(unnamed detection)';
    const fail = (msg: string) => { result.skipped++; result.errors.push(`detection '${label}': ${msg}`); };
    try {
      const analytic = det.analytic as { rule?: unknown; type?: unknown } | undefined;
      if (!analytic || typeof analytic !== 'object') throw new Error('missing analytic');
      if (typeof analytic.type === 'string' && analytic.type !== STIX_ANALYTIC_TYPE) throw new Error(`unsupported analytic type '${analytic.type}'`);
      if (typeof analytic.rule !== 'string' || analytic.rule === '') throw new Error('analytic.rule is missing');
      let payload: unknown;
      try {
        payload = JSON.parse(Buffer.from(analytic.rule, 'base64').toString('utf8'));
      } catch {
        throw new Error('analytic.rule is not base64-encoded venatic JSON');
      }
      if (!payload || typeof payload !== 'object') throw new Error('analytic.rule payload is not an object');
      const p = payload as Record<string, unknown>;
      if (p.engine !== undefined && p.engine !== 'venatic') throw new Error(`unsupported analytic engine '${String(p.engine)}'`);
      const linked = typeof det.id === 'string' ? detects.get(det.id) : undefined;
      const behavior = linked ? behaviors.get(linked) : objects.find((o) => o.type === 'x-oca-behavior' && typeof o.name === 'string' && o.name.toLowerCase() === detName.toLowerCase());
      const name = detName || (behavior && typeof behavior.name === 'string' ? behavior.name : '');
      const description = (behavior && typeof behavior.description === 'string' ? behavior.description : undefined)
        ?? (typeof det.description === 'string' ? det.description : '');
      const refsRaw = behavior && Array.isArray(behavior.external_references)
        ? behavior.external_references.map(refFromStix).filter((r): r is string => r !== null)
        : Array.isArray(det.external_references) ? det.external_references.map(refFromStix).filter((r): r is string => r !== null) : [];
      saveIob(db, t, {
        name,
        hunt: p.hunt,
        params: p.params,
        minScore: p.minScore,
        description,
        references: refsRaw,
        enabled: typeof p.enabled === 'boolean' ? p.enabled : true,
      });
      if (existing.has(name.toLowerCase())) result.updated++;
      else { result.added++; existing.add(name.toLowerCase()); }
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    }
  }
  return result;
}
