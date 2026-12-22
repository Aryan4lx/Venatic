// Evidence packs: bounded, analyst-readable exports for a finding or the triage queue.
import { readFileSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { getBook } from './book.js';
import { queryEvents, type EventRow } from './events.js';
import { applyFeedbackEnsembleRows, listFeedback } from './feedback.js';
import { HUNT_CATALOG, getHunt } from './huntcatalog.js';
import { huntPayload, resolveEventsDataset } from './huntpayload.js';
import { evaluateIobs } from './iobs.js';
import type { Dataset } from './store.js';
import { listThresholds } from './thresholds.js';
import { huntMatches, listSuppressions } from './suppressions.js';
import type { FindingEvidenceRef } from './contracts.js';
import type { PlaybookStep } from './playbooks.js';
import { renderNotebookSeed } from './notebook.js';

export const EVIDENCE_FORMATS = ['md', 'html', 'json', 'ipynb'] as const;
export type EvidenceFormat = (typeof EVIDENCE_FORMATS)[number];

export interface EvidenceFindingInput {
  hunt: string;
  subject: string;
  detail?: string;
  score: number;
}

export interface EvidenceRequest {
  tenant: string;
  label?: string | null;
  kind: 'finding' | 'queue';
  format?: string;
  finding?: unknown;
  rawLimit?: number;
  filters?: unknown;
}

export interface QueueViewFilters {
  severity?: 'high' | 'medium' | 'low';
  detector?: string;
  search?: string;
}

export interface RunManifest {
  schema: 'venatic.run.v1';
  generatedAt: string;
  tool: { name: string; version: string };
  tenant: string;
  kind: 'finding' | 'queue';
  dataset: { id: number; label: string; kind: string; imported_at: string; row_count: number };
  hunts: { hunt: string; version: number }[];
  thresholds: { hunt: string; minScore: number }[];
  suppressions: { id: number; hunt: string; pattern: string; note: string; createdAt: string }[];
  feedback: { id: number; hunt: string; pattern: string; verdict: string; note: string; updatedAt: string }[];
  filters: {
    hunt: string;
    label: string | null;
    limit?: number;
    offset?: number;
    rawLimit: number;
    view?: QueueViewFilters;
  };
  playbook?: { name: string; steps: PlaybookStep[] };
  iobs?: ManifestIob[];
}

export interface ManifestIob {
  id: number;
  name: string;
  hunt: string;
  params: Record<string, string | number>;
  minScore: number | null;
  description: string;
  references: string[];
}

export interface EvidenceIobTag {
  id: number;
  name: string;
}

export interface PackIob {
  id: number;
  name: string;
  hunt: string;
  matched: number;
  error?: string;
}

export interface EvidenceNote {
  text: string;
  updatedAt: string;
}

export interface EvidenceItem {
  hunt: string;
  subject: string;
  detail: string;
  score: number;
  baseScore?: number;
  feedback?: string;
  feedbackPattern?: string;
  detectorVersion?: string;
  evidence?: FindingEvidenceRef[];
  iobs?: EvidenceIobTag[];
  note?: EvidenceNote;
}

export interface EvidenceEvent extends EventRow {
  hunt?: string;
  subject?: string;
}

export interface EvidencePack {
  schema: 'venatic.evidence.v2';
  generatedAt: string;
  tenant: string;
  dataset: { label: string; imported_at: string; row_count: number };
  kind: 'finding' | 'queue';
  counts: {
    findings: number;
    rawRowsIncluded: number;
    rawRowsPerFindingLimit: number;
    suppressed: number;
    belowThreshold: number;
    byHunt?: Record<string, number>;
  };
  thresholds: { hunt: string; minScore: number }[];
  manifest: RunManifest;
  iobs?: PackIob[];
  findings: EvidenceItem[];
  rawRows: EvidenceEvent[];
}

const MAX_RAW_LIMIT = 50;
const MAX_TOTAL_RAW_ROWS = 100;
const QUEUE_FINDING_LIMIT = 100;
let cachedVersion: string | undefined;

function toolVersion(): string {
  if (cachedVersion) return cachedVersion;
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: unknown };
    cachedVersion = typeof pkg.version === 'string' ? pkg.version : '0.0.0';
  } catch {
    cachedVersion = '0.0.0';
  }
  return cachedVersion;
}

function parseViewFilters(raw: unknown): QueueViewFilters | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('filters must be an object');
  const f = raw as Record<string, unknown>;
  const out: QueueViewFilters = {};
  if (f.severity !== undefined && f.severity !== null && f.severity !== '' && f.severity !== 'all') {
    if (f.severity !== 'high' && f.severity !== 'medium' && f.severity !== 'low') {
      throw new Error(`invalid filters.severity '${String(f.severity)}' (use high, medium or low)`);
    }
    out.severity = f.severity;
  }
  if (f.detector !== undefined && f.detector !== null && f.detector !== '' && f.detector !== 'all') {
    if (typeof f.detector !== 'string') throw new Error('filters.detector must be a string');
    if (f.detector.length > 64) throw new Error('filters.detector is too long (max 64)');
    out.detector = f.detector;
  }
  if (f.search !== undefined && f.search !== null) {
    if (typeof f.search !== 'string') throw new Error('filters.search must be a string');
    if (f.search.length > 200) throw new Error('filters.search is too long (max 200)');
    const s = f.search.trim();
    if (s) out.search = s;
  }
  return Object.keys(out).length ? out : undefined;
}

function applyViewFilters(rows: EvidenceItem[], filters: QueueViewFilters): EvidenceItem[] {
  const q = filters.search?.toLowerCase();
  return rows.filter((r) => {
    if (filters.severity === 'high' && !(r.score >= 70)) return false;
    if (filters.severity === 'medium' && !(r.score >= 40 && r.score < 70)) return false;
    if (filters.severity === 'low' && !(r.score < 40)) return false;
    if (filters.detector && r.hunt !== filters.detector) return false;
    if (q && !`${r.subject} ${r.detail}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

function manifestDataset(ds: Dataset): RunManifest['dataset'] {
  return { id: ds.id, label: ds.label, kind: ds.kind, imported_at: ds.imported_at, row_count: ds.row_count };
}

function manifestRules(db: DatabaseSync, tenant: string, kind: 'finding' | 'queue', hunt: string | undefined): Pick<RunManifest, 'thresholds' | 'suppressions' | 'feedback'> {
  const thresholds = filteredThresholds(db, tenant, kind === 'finding' ? hunt : undefined);
  return {
    thresholds,
    suppressions: listSuppressions(db, tenant)
      .filter((r) => kind === 'queue' || huntMatches(r.hunt, hunt ?? ''))
      .map((r) => ({ id: r.id, hunt: r.hunt, pattern: r.pattern, note: r.note, createdAt: r.createdAt })),
    feedback: listFeedback(db, tenant)
      .filter((r) => kind === 'queue' || huntMatches(r.hunt, hunt ?? '', true))
      .map((r) => ({ id: r.id, hunt: r.hunt, pattern: r.pattern, verdict: r.verdict, note: r.note, updatedAt: r.updatedAt })),
  };
}

function manifestHunts(kind: 'finding' | 'queue', hunt: string | undefined): RunManifest['hunts'] {
  if (kind === 'finding') return [{ hunt: hunt ?? '', version: getHunt(hunt ?? '')?.version ?? 1 }];
  return HUNT_CATALOG.map((h) => ({ hunt: h.id, version: h.version }));
}

/** P3.7 run manifest used as the export/import vehicle for playbooks. */
export function buildPlaybookManifest(db: DatabaseSync, tenant: string, label: string | null, playbook: { name: string; steps: PlaybookStep[] }): RunManifest {
  const ds = resolveEventsDataset(db, tenant, label);
  const generatedAt = new Date().toISOString();
  const rules = manifestRules(db, tenant, 'queue', undefined);
  return {
    schema: 'venatic.run.v1',
    generatedAt,
    tool: { name: 'venatic', version: toolVersion() },
    tenant,
    kind: 'queue',
    dataset: manifestDataset(ds),
    hunts: manifestHunts('queue', undefined),
    ...rules,
    filters: { hunt: 'ensemble', label: ds.label, limit: QUEUE_FINDING_LIMIT, offset: 0, rawLimit: 0 },
    playbook,
  };
}

function requireText(value: unknown, name: string, max: number): string {
  if (typeof value !== 'string' || value.trim() === '') throw new Error(`${name} is required`);
  const text = value.trim();
  if (text.length > max) throw new Error(`${name} is too long (max ${max})`);
  return text;
}

function optionalText(value: unknown, name: string, max: number): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new Error(`${name} must be a string`);
  if (value.length > max) throw new Error(`${name} is too long (max ${max})`);
  return value;
}

function parseFormat(value: unknown): EvidenceFormat {
  if (value === undefined || value === null || value === '') return 'md';
  if (typeof value !== 'string' || !(EVIDENCE_FORMATS as readonly string[]).includes(value)) {
    throw new Error(`invalid format '${String(value)}' (use md, html, json or ipynb)`);
  }
  return value as EvidenceFormat;
}

function parseRawLimit(value: unknown, fallback: number): number {
  if (value === undefined || value === null || value === '') return fallback;
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(n) || n < 0 || n > MAX_RAW_LIMIT) {
    throw new Error(`invalid rawLimit '${String(value)}' (integer 0-${MAX_RAW_LIMIT})`);
  }
  return n;
}

function subjectQuery(subject: string): string {
  const arrow = subject.split(' -> ');
  let target = arrow.length === 2 ? arrow[1] : subject;
  if (target.startsWith('[')) {
    const close = target.indexOf(']');
    if (close > 0) target = target.slice(1, close);
  } else {
    const colon = target.lastIndexOf(':');
    if (target.split(':').length === 2 && /^\d+$/.test(target.slice(colon + 1))) target = target.slice(0, colon);
  }
  return target.trim();
}

function parseEvidenceRefs(value: unknown): FindingEvidenceRef[] | undefined {
  if (value === undefined || value === null) return undefined;
  if (!Array.isArray(value)) throw new Error('finding.evidence must be an array');
  if (value.length > 20) throw new Error('finding.evidence allows at most 20 references');
  return value.map((raw, i) => {
    if (raw === null || typeof raw !== 'object') throw new Error(`finding.evidence[${i}] must be an object`);
    const r = raw as Record<string, unknown>;
    return {
      dataset: requireText(r.dataset, `finding.evidence[${i}].dataset`, 200),
      datasetKind: requireText(r.datasetKind, `finding.evidence[${i}].datasetKind`, 64),
      hunt: requireText(r.hunt, `finding.evidence[${i}].hunt`, 64),
      subject: requireText(r.subject, `finding.evidence[${i}].subject`, 512),
    };
  });
}

function parseFinding(raw: unknown): Required<Pick<EvidenceFindingInput, 'hunt' | 'subject' | 'detail' | 'score'>> & Pick<EvidenceItem, 'detectorVersion' | 'evidence'> {
  if (raw === null || typeof raw !== 'object') throw new Error('finding is required');
  const f = raw as Record<string, unknown>;
  const hunt = requireText(f.hunt, 'finding.hunt', 64);
  const subject = requireText(f.subject, 'finding.subject', 512);
  const detail = optionalText(f.detail, 'finding.detail', 4000) ?? '';
  const score = Number(f.score);
  if (!Number.isFinite(score)) throw new Error('finding.score must be a number');
  const detectorVersion = optionalText(f.detectorVersion, 'finding.detectorVersion', 100);
  const evidence = parseEvidenceRefs(f.evidence);
  return { hunt, subject, detail, score, ...(detectorVersion ? { detectorVersion } : {}), ...(evidence ? { evidence } : {}) };
}

function noteKey(hunt: string, subject: string): string {
  return `${hunt}\u0000${subject}`;
}

function notesMap(db: DatabaseSync, tenant: string): Map<string, EvidenceNote> {
  const map = new Map<string, EvidenceNote>();
  for (const n of getBook(db, tenant).notes) map.set(noteKey(n.hunt, n.subject), { text: n.note, updatedAt: n.updatedAt });
  return map;
}

function datasetMeta(ds: { label: string; imported_at: string; row_count: number }): EvidencePack['dataset'] {
  return { label: ds.label, imported_at: ds.imported_at, row_count: ds.row_count };
}

function normalizeItem(row: Record<string, unknown>, notes: Map<string, EvidenceNote>): EvidenceItem {
  const hunt = typeof row.hunt === 'string' ? row.hunt : '';
  const subject = typeof row.subject === 'string' ? row.subject : '';
  const item: EvidenceItem = {
    hunt,
    subject,
    detail: typeof row.detail === 'string' ? row.detail : '',
    score: Number.isFinite(Number(row.score)) ? Number(row.score) : 0,
  };
  if (Number.isFinite(Number(row.baseScore))) item.baseScore = Number(row.baseScore);
  if (typeof row.feedback === 'string') item.feedback = row.feedback;
  if (typeof row.feedbackPattern === 'string') item.feedbackPattern = row.feedbackPattern;
  if (typeof row.detectorVersion === 'string') item.detectorVersion = row.detectorVersion;
  if (Array.isArray(row.evidence)) item.evidence = row.evidence as FindingEvidenceRef[];
  const note = notes.get(noteKey(hunt, subject));
  if (note) item.note = note;
  return item;
}

function filteredThresholds(db: DatabaseSync, tenant: string, hunt?: string): { hunt: string; minScore: number }[] {
  return listThresholds(db, tenant)
    .filter((t) => hunt === undefined || huntMatches(t.hunt, hunt))
    .map((t) => ({ hunt: t.hunt, minScore: t.minScore }));
}

function iobKey(hunt: string, subject: string): string {
  return `${hunt}\u0000${subject}`;
}

async function iobsForPack(
  db: DatabaseSync,
  dbPath: string,
  tenant: string,
  label: string,
  hunt?: string,
): Promise<{ manifest: ManifestIob[]; summary: PackIob[]; tags: Map<string, EvidenceIobTag[]> }> {
  const report = await evaluateIobs(db, dbPath, tenant, { label, ...(hunt ? { hunt } : {}) });
  const manifest: ManifestIob[] = [];
  const summary: PackIob[] = [];
  const tags = new Map<string, EvidenceIobTag[]>();
  for (const r of report.results) {
    manifest.push({
      id: r.iob.id,
      name: r.iob.name,
      hunt: r.iob.hunt,
      params: r.iob.params,
      minScore: r.iob.minScore,
      description: r.iob.description,
      references: r.iob.references,
    });
    summary.push({ id: r.iob.id, name: r.iob.name, hunt: r.iob.hunt, matched: r.findings.length, ...(r.error ? { error: r.error } : {}) });
    for (const f of r.findings) {
      const key = iobKey(String(f.hunt ?? ''), String(f.subject ?? ''));
      const list = tags.get(key) ?? [];
      if (!list.some((t) => t.id === r.iob.id)) list.push({ id: r.iob.id, name: r.iob.name });
      tags.set(key, list);
    }
  }
  return { manifest, summary, tags };
}

async function findingPack(db: DatabaseSync, dbPath: string, tenant: string, req: EvidenceRequest, rawLimit: number): Promise<EvidencePack> {
  if (req.filters !== undefined && req.filters !== null) throw new Error('filters is only supported for queue exports');
  const ds = resolveEventsDataset(db, tenant, req.label ?? null);
  const input = parseFinding(req.finding);
  const notes = notesMap(db, tenant);
  const row = { hunt: input.hunt, subject: input.subject, detail: input.detail, score: input.score, detectorVersion: input.detectorVersion, evidence: input.evidence };
  const [annotated] = applyFeedbackEnsembleRows(listFeedback(db, tenant), [row]);
  const annotatedRow: Record<string, unknown> = { ...annotated };
  const item = normalizeItem(annotatedRow, notes);
  const iobs = await iobsForPack(db, dbPath, tenant, ds.label, input.hunt);
  const itemTags = iobs.tags.get(iobKey(item.hunt, item.subject));
  if (itemTags) item.iobs = itemTags;
  const rawRows = rawLimit > 0
    ? queryEvents(db, tenant, { label: ds.label, q: subjectQuery(input.subject), limit: rawLimit }).events
    : [];
  const generatedAt = new Date().toISOString();
  const rules = manifestRules(db, tenant, 'finding', input.hunt);
  const manifest: RunManifest = {
    schema: 'venatic.run.v1',
    generatedAt,
    tool: { name: 'venatic', version: toolVersion() },
    tenant,
    kind: 'finding',
    dataset: manifestDataset(ds),
    hunts: manifestHunts('finding', input.hunt),
    ...rules,
    filters: { hunt: input.hunt, label: ds.label, rawLimit },
    ...(iobs.manifest.length ? { iobs: iobs.manifest } : {}),
  };
  return {
    schema: 'venatic.evidence.v2',
    generatedAt,
    tenant,
    dataset: datasetMeta(ds),
    kind: 'finding',
    counts: {
      findings: 1,
      rawRowsIncluded: rawRows.length,
      rawRowsPerFindingLimit: rawLimit,
      suppressed: 0,
      belowThreshold: 0,
    },
    thresholds: filteredThresholds(db, tenant, input.hunt),
    manifest,
    ...(iobs.summary.length ? { iobs: iobs.summary } : {}),
    findings: [item],
    rawRows,
  };
}

async function queuePack(db: DatabaseSync, dbPath: string, tenant: string, req: EvidenceRequest, rawLimit: number): Promise<EvidencePack> {
  const ds = resolveEventsDataset(db, tenant, req.label ?? null);
  const viewFilters = parseViewFilters(req.filters);
  const params = new URLSearchParams({ hunt: 'ensemble', limit: String(QUEUE_FINDING_LIMIT) });
  if (req.label) params.set('label', req.label);
  const result = await huntPayload(db, dbPath, tenant, params) as {
    dataset?: { label: string; imported_at: string; row_count: number };
    findings?: { rows?: unknown[] };
    suppressed?: number;
    belowThreshold?: number;
  };
  if (!result.dataset || !result.findings || !Array.isArray(result.findings.rows)) throw new Error('ensemble did not return findings');
  const notes = notesMap(db, tenant);
  const allFindings = result.findings.rows
    .filter((r): r is Record<string, unknown> => r !== null && typeof r === 'object')
    .map((r) => normalizeItem(r, notes));
  const findings = viewFilters ? applyViewFilters(allFindings, viewFilters) : allFindings;
  const iobs = await iobsForPack(db, dbPath, tenant, ds.label);
  for (const f of findings) {
    const tags = iobs.tags.get(iobKey(f.hunt, f.subject));
    if (tags) f.iobs = tags;
  }
  const byHunt: Record<string, number> = {};
  for (const f of findings) byHunt[f.hunt] = (byHunt[f.hunt] ?? 0) + 1;
  const rawRows: EvidenceEvent[] = [];
  if (rawLimit > 0) {
    for (const f of findings) {
      if (rawRows.length >= MAX_TOTAL_RAW_ROWS) break;
      const limit = Math.min(rawLimit, MAX_TOTAL_RAW_ROWS - rawRows.length);
      const ev = queryEvents(db, tenant, { label: ds.label, q: subjectQuery(f.subject), limit }).events;
      for (const e of ev) rawRows.push({ ...e, hunt: f.hunt, subject: f.subject });
    }
  }
  const generatedAt = new Date().toISOString();
  const rules = manifestRules(db, tenant, 'queue', undefined);
  const manifest: RunManifest = {
    schema: 'venatic.run.v1',
    generatedAt,
    tool: { name: 'venatic', version: toolVersion() },
    tenant,
    kind: 'queue',
    dataset: manifestDataset(ds),
    hunts: manifestHunts('queue', undefined),
    ...rules,
    filters: {
      hunt: 'ensemble',
      label: ds.label,
      limit: QUEUE_FINDING_LIMIT,
      offset: 0,
      rawLimit,
      ...(viewFilters ? { view: viewFilters } : {}),
    },
    ...(iobs.manifest.length ? { iobs: iobs.manifest } : {}),
  };
  return {
    schema: 'venatic.evidence.v2',
    generatedAt,
    tenant,
    dataset: datasetMeta(ds),
    kind: 'queue',
    counts: {
      findings: findings.length,
      rawRowsIncluded: rawRows.length,
      rawRowsPerFindingLimit: rawLimit,
      suppressed: Number(result.suppressed) || 0,
      belowThreshold: Number(result.belowThreshold) || 0,
      byHunt,
    },
    thresholds: filteredThresholds(db, tenant),
    manifest,
    ...(iobs.summary.length ? { iobs: iobs.summary } : {}),
    findings,
    rawRows,
  };
}

function slug(s: string): string {
  const out = s.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);
  return out || 'dataset';
}

export function evidenceFilename(tenant: string, datasetLabel: string, kind: 'finding' | 'queue', format: EvidenceFormat): string {
  return `venatic-evidence-${slug(tenant)}-${slug(datasetLabel)}-${kind}.${format}`;
}

function mdCell(v: unknown): string {
  const s = v === null || v === undefined || v === '' ? '-' : String(v);
  return s.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function eventTime(e: EventRow): string {
  return e.ts === null || e.ts === undefined ? '-' : new Date(e.ts).toISOString();
}

function eventDst(e: EventRow): string {
  if (e.dst_ip === null || e.dst_ip === undefined) return '-';
  return e.dst_port === null || e.dst_port === undefined ? e.dst_ip : `${e.dst_ip}:${e.dst_port}`;
}

function eventSrc(e: EventRow): string {
  if (e.src_ip === null || e.src_ip === undefined) return '-';
  return e.src_port === null || e.src_port === undefined ? e.src_ip : `${e.src_ip}:${e.src_port}`;
}

function manifestFilterText(m: RunManifest): string {
  const parts = [`hunt=${m.filters.hunt}`, `label=${m.filters.label ?? 'latest'}`];
  if (m.filters.limit !== undefined) parts.push(`limit=${m.filters.limit}`);
  if (m.filters.offset !== undefined) parts.push(`offset=${m.filters.offset}`);
  parts.push(`rawLimit=${m.filters.rawLimit}`);
  const v = m.filters.view;
  if (v) {
    if (v.severity) parts.push(`severity=${v.severity}`);
    if (v.detector) parts.push(`detector=${v.detector}`);
    if (v.search) parts.push(`search=${JSON.stringify(v.search)}`);
  }
  return parts.join('; ');
}

function manifestLines(m: RunManifest): string[] {
  const lines = [
    `- schema: ${m.schema}`,
    `- tool: ${m.tool.name} ${m.tool.version}`,
    `- generated: ${m.generatedAt}`,
    `- dataset id: ${m.dataset.id} (${mdCell(m.dataset.label)}, kind ${mdCell(m.dataset.kind)}, ${m.dataset.row_count} rows, imported ${mdCell(m.dataset.imported_at)})`,
    `- filters: ${mdCell(manifestFilterText(m))}`,
    `- hunt versions: ${mdCell(m.hunts.map((h) => `${h.hunt}@${h.version}`).join(', '))}`,
    `- suppressions applied: ${m.suppressions.length}`,
  ];
  for (const s of m.suppressions) lines.push(`  - ${mdCell(s.hunt)} / ${mdCell(s.pattern)}${s.note ? ` (${mdCell(s.note)})` : ''}`);
  lines.push(`- feedback applied: ${m.feedback.length}`);
  for (const f of m.feedback) lines.push(`  - ${mdCell(f.hunt)} / ${mdCell(f.pattern)} -> ${mdCell(f.verdict)}${f.note ? ` (${mdCell(f.note)})` : ''}`);
  if (m.iobs?.length) {
    lines.push(`- behavior indicators evaluated: ${m.iobs.length}`);
    for (const i of m.iobs) {
      const extra = [i.minScore !== null ? `min score ${i.minScore}` : '', i.references.length ? `refs: ${i.references.join(', ')}` : ''].filter(Boolean).join('; ');
      lines.push(`  - ${mdCell(i.name)} (#${i.id}, hunt ${mdCell(i.hunt)}${extra ? `; ${mdCell(extra)}` : ''}): ${mdCell(i.description)}`);
    }
  }
  return lines;
}

function manifestHtml(m: RunManifest): string {
  const list = (items: string[]): string => items.length ? `<ul>${items.map((i) => `<li>${i}</li>`).join('')}</ul>` : '';
  const sup = list(m.suppressions.map((s) => `${esc(s.hunt)} / ${esc(s.pattern)}${s.note ? ` (${esc(s.note)})` : ''}`));
  const fb = list(m.feedback.map((f) => `${esc(f.hunt)} / ${esc(f.pattern)} -&gt; ${esc(f.verdict)}${f.note ? ` (${esc(f.note)})` : ''}`));
  const iobs = m.iobs?.length
    ? `<li>behavior indicators evaluated: ${m.iobs.length}${list(m.iobs.map((i) => `${esc(i.name)} (#${i.id}, hunt ${esc(i.hunt)}${i.minScore !== null ? `, min score ${i.minScore}` : ''}): ${esc(i.description)}${i.references.length ? ` [refs: ${esc(i.references.join(', '))}]` : ''}`))}</li>`
    : '';
  return `<h2>Run manifest</h2>
<ul>
<li>schema: ${esc(m.schema)}</li>
<li>tool: ${esc(m.tool.name)} ${esc(m.tool.version)}</li>
<li>generated: ${esc(m.generatedAt)}</li>
<li>dataset id: ${m.dataset.id} (${esc(m.dataset.label)}, kind ${esc(m.dataset.kind)}, ${m.dataset.row_count} rows, imported ${esc(m.dataset.imported_at)})</li>
<li>filters: ${esc(manifestFilterText(m))}</li>
<li>hunt versions: ${esc(m.hunts.map((h) => `${h.hunt}@${h.version}`).join(', '))}</li>
<li>suppressions applied: ${m.suppressions.length}${sup}</li>
<li>feedback applied: ${m.feedback.length}${fb}</li>
${iobs}
</ul>`;
}

const RAW_EXTRA_COLUMNS = [
  ['action', 'action'], ['rule_name', 'rule'], ['app', 'app'], ['file_name', 'file'],
] as const;

function rawExtraColumns(rows: EvidenceEvent[]): (typeof RAW_EXTRA_COLUMNS)[number][] {
  return RAW_EXTRA_COLUMNS.filter(([key]) => rows.some((e) => e[key] !== null && e[key] !== undefined));
}

function rawEventTableMd(rows: EvidenceEvent[]): string {
  if (!rows.length) return 'No raw rows were included.\n';
  const extra = rawExtraColumns(rows);
  const extraHead = extra.map(([, title]) => ` ${title} |`).join('');
  const extraRule = extra.map(() => ' --- |').join('');
  const lines = [
    `| time (UTC) | src | dst | proto |${extraHead} sent | recv | hunt / subject | raw line |`,
    `| --- | --- | --- | --- |${extraRule} --- | --- | --- | --- |`,
  ];
  for (const e of rows) {
    const tag = e.hunt ? `${e.hunt}/${e.subject ?? ''}` : '';
    const extraCells = extra.map(([key]) => ` ${mdCell(e[key])} |`).join('');
    lines.push(`| ${mdCell(eventTime(e))} | ${mdCell(eventSrc(e))} | ${mdCell(eventDst(e))} | ${mdCell(e.proto)} |${extraCells} ${mdCell(e.bytes_sent)} | ${mdCell(e.bytes_recv)} | ${mdCell(tag)} | ${mdCell(e.raw_line)} |`);
  }
  return `${lines.join('\n')}\n`;
}

function findingsMd(findings: EvidenceItem[]): string {
  if (!findings.length) return 'No findings.\n';
  const parts: string[] = [];
  findings.forEach((f, i) => {
    parts.push(`### ${i + 1}. ${mdCell(f.hunt)} - ${mdCell(f.subject)} (score ${f.score})`);
    parts.push('');
    parts.push(`- detail: ${f.detail || '-'}`);
    if (f.detectorVersion) parts.push(`- detector version: ${f.detectorVersion}`);
    if (f.iobs?.length) parts.push(`- behavior indicators: ${f.iobs.map((i) => `${i.name} (#${i.id})`).join(', ')}`);
    if (f.baseScore !== undefined) parts.push(`- base score: ${f.baseScore}`);
    if (f.feedback) parts.push(`- disposition: ${f.feedback}${f.feedbackPattern ? ` (pattern: ${f.feedbackPattern})` : ''}`);
    if (f.note) parts.push(`- note (${f.note.updatedAt}): ${f.note.text.replace(/\r?\n/g, ' ')}`);
    parts.push('');
  });
  return `${parts.join('\n')}\n`;
}

function renderMarkdown(pack: EvidencePack): string {
  const c = pack.counts;
  const lines = [
    `# Venatic evidence pack - ${pack.tenant} / ${pack.dataset.label}`,
    '',
    `Generated: ${pack.generatedAt}`,
    `Kind: ${pack.kind}`,
    `Dataset: ${pack.dataset.label} (imported ${pack.dataset.imported_at}, ${pack.dataset.row_count} rows)`,
    '',
    '## Counts',
    '',
    `- findings: ${c.findings}`,
    `- raw rows included: ${c.rawRowsIncluded} (limit ${c.rawRowsPerFindingLimit} per finding)`,
    `- suppressed: ${c.suppressed}`,
    `- below threshold: ${c.belowThreshold}`,
  ];
  if (c.byHunt && Object.keys(c.byHunt).length) {
    lines.push('', '| hunt | findings |', '| --- | --- |');
    for (const [hunt, n] of Object.entries(c.byHunt).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))) {
      lines.push(`| ${mdCell(hunt)} | ${n} |`);
    }
  }
  lines.push('', '## Thresholds', '');
  if (pack.thresholds.length) {
    lines.push('| hunt | min score |', '| --- | --- |');
    for (const t of pack.thresholds) lines.push(`| ${mdCell(t.hunt)} | ${t.minScore} |`);
  } else {
    lines.push('No thresholds configured.');
  }
  if (pack.iobs?.length) {
    lines.push('', '## Behavior indicators', '', '| indicator | hunt | matched | error |', '| --- | --- | --- | --- |');
    for (const i of pack.iobs) lines.push(`| ${mdCell(i.name)} | ${mdCell(i.hunt)} | ${i.matched} | ${mdCell(i.error)} |`);
  }
  lines.push('', '## Run manifest', '', ...manifestLines(pack.manifest));
  lines.push('', '## Findings', '', findingsMd(pack.findings));
  lines.push('## Selected raw rows', '', rawEventTableMd(pack.rawRows));
  return lines.join('\n');
}

function esc(v: unknown): string {
  const s = v === null || v === undefined ? '' : String(v);
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function rawEventTableHtml(rows: EvidenceEvent[]): string {
  if (!rows.length) return '<p>No raw rows were included.</p>';
  const extra = rawExtraColumns(rows);
  const extraHead = extra.map(([, title]) => `<th>${title}</th>`).join('');
  const head = `<tr><th>time (UTC)</th><th>src</th><th>dst</th><th>proto</th>${extraHead}<th>sent</th><th>recv</th><th>hunt / subject</th><th>raw line</th></tr>`;
  const body = rows.map((e) => {
    const extraCells = extra.map(([key]) => `<td>${esc(e[key] ?? '-')}</td>`).join('');
    return `<tr><td>${esc(eventTime(e))}</td><td>${esc(eventSrc(e))}</td><td>${esc(eventDst(e))}</td><td>${esc(e.proto ?? '-')}</td>${extraCells}<td>${esc(e.bytes_sent ?? '-')}</td><td>${esc(e.bytes_recv ?? '-')}</td><td>${esc(e.hunt ? `${e.hunt}/${e.subject ?? ''}` : '')}</td><td><code>${esc(e.raw_line ?? '-')}</code></td></tr>`;
  }).join('');
  return `<table>${head}${body}</table>`;
}

function findingsHtml(findings: EvidenceItem[]): string {
  if (!findings.length) return '<p>No findings.</p>';
  return findings.map((f, i) => {
    const bits = [`<p>${esc(f.detail || '-')}</p>`];
    if (f.detectorVersion) bits.push(`<p>Detector version: ${esc(f.detectorVersion)}</p>`);
    if (f.iobs?.length) bits.push(`<p>Behavior indicators: ${esc(f.iobs.map((i) => `${i.name} (#${i.id})`).join(', '))}</p>`);
    if (f.baseScore !== undefined) bits.push(`<p>Base score: ${f.baseScore}</p>`);
    if (f.feedback) bits.push(`<p>Disposition: ${esc(f.feedback)}${f.feedbackPattern ? ` (pattern: ${esc(f.feedbackPattern)})` : ''}</p>`);
    if (f.note) bits.push(`<p>Note (${esc(f.note.updatedAt)}): ${esc(f.note.text)}</p>`);
    return `<section class="finding"><h3>${i + 1}. ${esc(f.hunt)} - ${esc(f.subject)} (score ${f.score})</h3>${bits.join('')}</section>`;
  }).join('');
}

function renderHtml(pack: EvidencePack): string {
  const c = pack.counts;
  const byHunt = c.byHunt && Object.keys(c.byHunt).length
    ? `<table><tr><th>hunt</th><th>findings</th></tr>${Object.entries(c.byHunt).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([h, n]) => `<tr><td>${esc(h)}</td><td>${n}</td></tr>`).join('')}</table>`
    : '';
  const thresholds = pack.thresholds.length
    ? `<table><tr><th>hunt</th><th>min score</th></tr>${pack.thresholds.map((t) => `<tr><td>${esc(t.hunt)}</td><td>${t.minScore}</td></tr>`).join('')}</table>`
    : '<p>No thresholds configured.</p>';
  const packIobs = pack.iobs?.length
    ? `<h2>Behavior indicators</h2><table><tr><th>indicator</th><th>hunt</th><th>matched</th><th>error</th></tr>${pack.iobs.map((i) => `<tr><td>${esc(i.name)}</td><td>${esc(i.hunt)}</td><td>${i.matched}</td><td>${esc(i.error ?? '-')}</td></tr>`).join('')}</table>`
    : '';
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Venatic evidence - ${esc(pack.tenant)} / ${esc(pack.dataset.label)}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#111;line-height:1.45}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:1.6rem}h3{font-size:1rem;margin-bottom:.25rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0;font-size:.85rem}
th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#f4f4f4}code{font-family:ui-monospace,Consolas,monospace;font-size:.8rem;white-space:pre-wrap;word-break:break-word}
.finding{margin:.8rem 0}.meta{color:#555;font-size:.85rem}
</style></head>
<body>
<h1>Venatic evidence pack - ${esc(pack.tenant)} / ${esc(pack.dataset.label)}</h1>
<p class="meta">Generated ${esc(pack.generatedAt)} &middot; kind ${esc(pack.kind)} &middot; dataset ${esc(pack.dataset.label)} (imported ${esc(pack.dataset.imported_at)}, ${pack.dataset.row_count} rows)</p>
<h2>Counts</h2>
<ul>
<li>findings: ${c.findings}</li>
<li>raw rows included: ${c.rawRowsIncluded} (limit ${c.rawRowsPerFindingLimit} per finding)</li>
<li>suppressed: ${c.suppressed}</li>
<li>below threshold: ${c.belowThreshold}</li>
</ul>
${byHunt}
<h2>Thresholds</h2>
${thresholds}
${packIobs}
${manifestHtml(pack.manifest)}
<h2>Findings</h2>
${findingsHtml(pack.findings)}
<h2>Selected raw rows</h2>
${rawEventTableHtml(pack.rawRows)}
</body></html>
`;
}

export function formatEvidence(pack: EvidencePack, format: EvidenceFormat): string {
  if (format === 'json') return `${JSON.stringify(pack, null, 2)}\n`;
  if (format === 'html') return renderHtml(pack);
  if (format === 'ipynb') {
    const first = pack.findings[0];
    const pivot = first ? subjectQuery(first.subject) : pack.manifest.filters.view?.search;
    return renderNotebookSeed(pack, pivot || undefined);
  }
  return renderMarkdown(pack);
}

export async function generateEvidence(db: DatabaseSync, dbPath: string, req: EvidenceRequest): Promise<{ format: EvidenceFormat; filename: string; body: string; pack: EvidencePack }> {
  const tenant = requireText(req.tenant, 'tenant', 128);
  const format = parseFormat(req.format);
  if (req.kind !== 'finding' && req.kind !== 'queue') throw new Error("kind must be 'finding' or 'queue'");
  const rawLimit = parseRawLimit(req.rawLimit, req.kind === 'finding' ? 10 : 0);
  const pack = req.kind === 'finding'
    ? await findingPack(db, dbPath, tenant, req, rawLimit)
    : await queuePack(db, dbPath, tenant, req, rawLimit);
  return { format, filename: evidenceFilename(pack.tenant, pack.dataset.label, pack.kind, format), body: formatEvidence(pack, format), pack };
}
