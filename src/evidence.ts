// Evidence packs: bounded, analyst-readable exports for a finding or the triage queue.
import type { DatabaseSync } from 'node:sqlite';
import { getBook } from './book.js';
import { queryEvents, type EventRow } from './events.js';
import { applyFeedbackEnsembleRows, listFeedback } from './feedback.js';
import { huntPayload, resolveEventsDataset } from './huntpayload.js';
import { listThresholds } from './thresholds.js';
import { huntMatches } from './suppressions.js';
import type { FindingEvidenceRef } from './contracts.js';

export const EVIDENCE_FORMATS = ['md', 'html', 'json'] as const;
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
  note?: EvidenceNote;
}

export interface EvidenceEvent extends EventRow {
  hunt?: string;
  subject?: string;
}

export interface EvidencePack {
  schema: 'venatic.evidence.v1';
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
  findings: EvidenceItem[];
  rawRows: EvidenceEvent[];
}

const MAX_RAW_LIMIT = 50;
const MAX_TOTAL_RAW_ROWS = 100;
const QUEUE_FINDING_LIMIT = 100;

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
    throw new Error(`invalid format '${String(value)}' (use md, html or json)`);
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

async function findingPack(db: DatabaseSync, tenant: string, req: EvidenceRequest, rawLimit: number): Promise<EvidencePack> {
  const ds = resolveEventsDataset(db, tenant, req.label ?? null);
  const input = parseFinding(req.finding);
  const notes = notesMap(db, tenant);
  const row = { hunt: input.hunt, subject: input.subject, detail: input.detail, score: input.score, detectorVersion: input.detectorVersion, evidence: input.evidence };
  const [annotated] = applyFeedbackEnsembleRows(listFeedback(db, tenant), [row]);
  const annotatedRow: Record<string, unknown> = { ...annotated };
  const item = normalizeItem(annotatedRow, notes);
  const rawRows = rawLimit > 0
    ? queryEvents(db, tenant, { label: ds.label, q: subjectQuery(input.subject), limit: rawLimit }).events
    : [];
  return {
    schema: 'venatic.evidence.v1',
    generatedAt: new Date().toISOString(),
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
    findings: [item],
    rawRows,
  };
}

async function queuePack(db: DatabaseSync, dbPath: string, tenant: string, req: EvidenceRequest, rawLimit: number): Promise<EvidencePack> {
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
  const findings = result.findings.rows
    .filter((r): r is Record<string, unknown> => r !== null && typeof r === 'object')
    .map((r) => normalizeItem(r, notes));
  const byHunt: Record<string, number> = {};
  for (const f of findings) byHunt[f.hunt] = (byHunt[f.hunt] ?? 0) + 1;
  const rawRows: EvidenceEvent[] = [];
  if (rawLimit > 0) {
    for (const f of findings) {
      if (rawRows.length >= MAX_TOTAL_RAW_ROWS) break;
      const limit = Math.min(rawLimit, MAX_TOTAL_RAW_ROWS - rawRows.length);
      const ev = queryEvents(db, tenant, { label: result.dataset.label, q: subjectQuery(f.subject), limit }).events;
      for (const e of ev) rawRows.push({ ...e, hunt: f.hunt, subject: f.subject });
    }
  }
  return {
    schema: 'venatic.evidence.v1',
    generatedAt: new Date().toISOString(),
    tenant,
    dataset: datasetMeta(result.dataset),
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
    findings,
    rawRows,
  };
}

function slug(s: string): string {
  const out = s.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);
  return out || 'dataset';
}

export function evidenceFilename(tenant: string, datasetLabel: string, kind: 'finding' | 'queue', format: EvidenceFormat): string {
  const ext = format === 'md' ? 'md' : format === 'html' ? 'html' : 'json';
  return `venatic-evidence-${slug(tenant)}-${slug(datasetLabel)}-${kind}.${ext}`;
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

function rawEventTableMd(rows: EvidenceEvent[]): string {
  if (!rows.length) return 'No raw rows were included.\n';
  const lines = [
    '| time (UTC) | src | dst | proto | sent | recv | hunt / subject | raw line |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const e of rows) {
    const tag = e.hunt ? `${e.hunt}/${e.subject ?? ''}` : '';
    lines.push(`| ${mdCell(eventTime(e))} | ${mdCell(eventSrc(e))} | ${mdCell(eventDst(e))} | ${mdCell(e.proto)} | ${mdCell(e.bytes_sent)} | ${mdCell(e.bytes_recv)} | ${mdCell(tag)} | ${mdCell(e.raw_line)} |`);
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
  const head = '<tr><th>time (UTC)</th><th>src</th><th>dst</th><th>proto</th><th>sent</th><th>recv</th><th>hunt / subject</th><th>raw line</th></tr>';
  const body = rows.map((e) => `<tr><td>${esc(eventTime(e))}</td><td>${esc(eventSrc(e))}</td><td>${esc(eventDst(e))}</td><td>${esc(e.proto ?? '-')}</td><td>${esc(e.bytes_sent ?? '-')}</td><td>${esc(e.bytes_recv ?? '-')}</td><td>${esc(e.hunt ? `${e.hunt}/${e.subject ?? ''}` : '')}</td><td><code>${esc(e.raw_line ?? '-')}</code></td></tr>`).join('');
  return `<table>${head}${body}</table>`;
}

function findingsHtml(findings: EvidenceItem[]): string {
  if (!findings.length) return '<p>No findings.</p>';
  return findings.map((f, i) => {
    const bits = [`<p>${esc(f.detail || '-')}</p>`];
    if (f.detectorVersion) bits.push(`<p>Detector version: ${esc(f.detectorVersion)}</p>`);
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
  return renderMarkdown(pack);
}

export async function generateEvidence(db: DatabaseSync, dbPath: string, req: EvidenceRequest): Promise<{ format: EvidenceFormat; filename: string; body: string; pack: EvidencePack }> {
  const tenant = requireText(req.tenant, 'tenant', 128);
  const format = parseFormat(req.format);
  if (req.kind !== 'finding' && req.kind !== 'queue') throw new Error("kind must be 'finding' or 'queue'");
  const rawLimit = parseRawLimit(req.rawLimit, req.kind === 'finding' ? 10 : 0);
  const pack = req.kind === 'finding'
    ? await findingPack(db, tenant, req, rawLimit)
    : await queuePack(db, dbPath, tenant, req, rawLimit);
  return { format, filename: evidenceFilename(pack.tenant, pack.dataset.label, pack.kind, format), body: formatEvidence(pack, format), pack };
}
