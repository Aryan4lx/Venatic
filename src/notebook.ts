// Pivot seed notebook: the current finding/queue context as a ready-to-run, read-only Jupyter notebook.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { EvidencePack } from './evidence.js';

interface NbCell {
  id?: string;
  cell_type: string;
  metadata: Record<string, unknown>;
  source: string[];
  execution_count?: number | null;
  outputs?: unknown[];
}

interface Notebook {
  nbformat: number;
  nbformat_minor: number;
  metadata: Record<string, unknown>;
  cells: NbCell[];
}

function srcLines(text: string): string[] {
  const parts = text.split('\n');
  return parts.map((l, i) => (i === parts.length - 1 ? l : `${l}\n`)).filter((l) => l.length > 0);
}

function mdCell(text: string): NbCell {
  return { cell_type: 'markdown', metadata: {}, source: srcLines(text) };
}

function codeCell(text: string): NbCell {
  return { cell_type: 'code', metadata: {}, execution_count: null, outputs: [], source: srcLines(text) };
}

// Outer JSON string literal is valid Python string syntax; json.loads parses the inner payload.
function pyJson(value: unknown): string {
  return JSON.stringify(JSON.stringify(value));
}

function contextMarkdown(pack: EvidencePack): string {
  const lines: string[] = [
    `# venatic pivot seed - ${pack.tenant} / ${pack.dataset.label}`,
    '',
    `Exported ${pack.generatedAt} from a **${pack.kind}** context.`,
    '',
    `- dataset: ${pack.dataset.label} (${pack.manifest.dataset.kind}, ${pack.dataset.row_count} rows, imported ${pack.dataset.imported_at})`,
  ];
  const f = pack.findings[0];
  if (pack.kind === 'finding' && f) {
    const detail = f.detail ? ` - ${f.detail.replace(/\s+/g, ' ')}` : '';
    lines.push(`- finding: ${f.hunt} / ${f.subject} (score ${f.score})${detail}`);
  }
  if (pack.kind === 'queue') {
    const byHunt = Object.entries(pack.counts.byHunt ?? {}).map(([h, n]) => `${h} ${n}`).join(', ');
    lines.push(`- queue: ${pack.counts.findings} findings${byHunt ? ` (${byHunt})` : ''}`);
  }
  const view = pack.manifest.filters.view;
  if (view) {
    const parts: string[] = [];
    if (view.severity) parts.push(`severity=${view.severity}`);
    if (view.detector) parts.push(`detector=${view.detector}`);
    if (view.search) parts.push(`search=${JSON.stringify(view.search)}`);
    if (parts.length) lines.push(`- view filters: ${parts.join('; ')}`);
  }
  lines.push(
    '',
    'The first cells pin the tenant/dataset and replay the exported context (findings snapshot and selected raw rows). The rest is the read-only exploration layer: it opens the venatic SQLite db with `mode=ro` (set `THREATHUNT_DB` when the db is not at the default location).',
    '',
    "When a pattern proves itself, promote it: freeze the exact filter/threshold, implement it as a TS hunt in `src/hunts.ts` with fixture tests, then delete the notebook's live role.",
  );
  return lines.join('\n');
}

function configSource(pack: EvidencePack): string {
  const f = pack.findings[0];
  const view = pack.manifest.filters.view;
  const hunt = pack.kind === 'finding' && f ? JSON.stringify(f.hunt) : 'None';
  const subject = pack.kind === 'finding' && f ? JSON.stringify(f.subject) : 'None';
  const viewFilters = view
    ? `{${Object.entries(view).map(([k, v]) => `${JSON.stringify(k)}: ${JSON.stringify(v)}`).join(', ')}}`
    : 'None';
  return [
    'import json, os, sqlite3',
    'import pandas as pd',
    'import matplotlib.pyplot as plt',
    '',
    `TENANT = ${JSON.stringify(pack.tenant)}`,
    `LABEL = ${JSON.stringify(pack.dataset.label)}  # pinned to the exported dataset`,
    `CONTEXT = ${JSON.stringify(pack.kind)}  # 'finding' or 'queue'`,
    `HUNT = ${hunt}`,
    `SUBJECT = ${subject}`,
    `VIEW_FILTERS = ${viewFilters}`,
    `RAW_LIMIT = ${pack.manifest.filters.rawLimit}`,
    '# default install location; override with the THREATHUNT_DB env var like the CLI does',
    "DB = os.environ.get('THREATHUNT_DB') or os.path.join(os.environ.get('USERPROFILE') or os.path.expanduser('~'), '.threathunt', 'threathunt.db')",
    "assert os.path.exists(DB), f'no db at {DB} - point THREATHUNT_DB at the venatic database'",
    '# read-only: the notebook can never write the db; WAL mode means reads never block the app',
    "con = sqlite3.connect(f'file:{DB}?mode=ro', uri=True, timeout=10)",
    "print('db:', DB)",
  ].join('\n');
}

function snapshotSource(pack: EvidencePack): string {
  return [
    `SEED_FINDINGS = json.loads(${pyJson(pack.findings)})`,
    `SEED_RAW = json.loads(${pyJson(pack.rawRows)})`,
    'findings = pd.DataFrame(SEED_FINDINGS)',
    'raw = pd.DataFrame(SEED_RAW)',
    "print(f'context findings: {len(findings)}; exported raw rows: {len(raw)} (limit {RAW_LIMIT} per finding)')",
    'findings',
  ].join('\n');
}

function pivotSource(pivot: string | undefined): string {
  return [
    `PIVOT = ${pivot ? JSON.stringify(pivot) : 'None'}`,
    'if PIVOT:',
    "    like = f'%{PIVOT}%'",
    '    pivot = pd.read_sql_query(',
    '        "SELECT ts, src_ip, dst_ip, dst_port, proto, duration_ms, bytes_sent, bytes_recv,"',
    '        "       method, status, uri, dst_host, raw_line"',
    '        " FROM events WHERE dataset_id = ?"',
    '        "   AND (src_ip LIKE ? OR dst_ip LIKE ? OR dst_host LIKE ? OR raw_line LIKE ?)"',
    '        " ORDER BY ts LIMIT 500",',
    '        con, params=(int(dsid), like, like, like, like))',
    "    print(f'{len(pivot)} events match {PIVOT!r} (limit 500)')",
    '    pivot.head(20)',
    'else:',
    "    print('no pivot subject/filter in this context')",
  ].join('\n');
}

function starterPath(): URL | string {
  const fromSource = new URL('../notebooks/hunt-starter.ipynb', import.meta.url);
  if (existsSync(fromSource)) return fromSource;
  const fromCwd = join(process.cwd(), 'notebooks', 'hunt-starter.ipynb');
  if (existsSync(fromCwd)) return fromCwd;
  throw new Error('notebook starter missing: notebooks/hunt-starter.ipynb not found next to the source or in the current directory');
}

export function renderNotebookSeed(pack: EvidencePack, pivot: string | undefined): string {
  const starter = JSON.parse(readFileSync(starterPath(), 'utf8')) as Notebook;
  const cells = starter.cells;
  const dsIdx = cells.findIndex((c) => c.cell_type === 'code' && c.source.join('').includes('FROM datasets WHERE tenant = ?'));
  const evIdx = cells.findIndex((c) => c.cell_type === 'code' && c.source.join('').includes('ev = pd.read_sql_query('));
  if (dsIdx < 0 || evIdx < dsIdx) throw new Error('notebook starter layout changed: expected dataset and event load cells');
  const outCells = [
    mdCell(contextMarkdown(pack)),
    codeCell(configSource(pack)),
    ...cells.slice(dsIdx, evIdx + 1),
    codeCell(snapshotSource(pack)),
    codeCell(pivotSource(pivot)),
    ...cells.slice(evIdx + 1),
  ].map((cell, i) => ({ id: `cell-${i}`, ...cell }));
  const out: Notebook = {
    nbformat: starter.nbformat,
    nbformat_minor: Math.max(starter.nbformat_minor, 5),
    metadata: starter.metadata,
    cells: outCells,
  };
  return `${JSON.stringify(out, null, 1)}\n`;
}
