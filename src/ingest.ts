// Shared ingest pipeline - used by the CLI commands and the dashboard's
// POST /api/import. Import under a temp label, swap only on success: a bad
// file must never destroy the previous dataset via --replace.
import { basename } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import {
  createDataset, deleteDataset, getDataset, refreshRowCount,
  EventWriter, HostWriter, type Dataset,
} from './store.js';
import { readHosts, type CsvParseOptions } from './csv.js';
import { readZeek } from './zeek.js';
import { readSiem } from './siem.js';

export interface IngestOpts {
  target: string; // file or directory, source-dependent
  tenant: string;
  label?: string;
  replace?: boolean;
  // dns-csv only:
  hostCol?: string;
  countCol?: string;
  noHeader?: boolean;
}

export interface IngestResult {
  label: string;
  rows: number;
  summary: string[]; // human-readable lines, identical to the CLI output
}

function need<T>(v: T | undefined | null, msg: string): T {
  if (v === undefined || v === null) throw new Error(msg);
  return v;
}

/** Shared atomic events import: temp dataset -> reader -> row_count -> label swap. */
async function ingestEvents(
  db: DatabaseSync,
  o: IngestOpts,
  defaultLabel: string,
  read: (writer: EventWriter) => Promise<string>,
): Promise<IngestResult> {
  const { tenant } = o;
  let dataset: Dataset | undefined;
  try {
    const label = o.label ?? defaultLabel;
    const existing = getDataset(db, tenant, label);
    if (existing && !o.replace) {
      throw new Error(`dataset '${label}' already exists for tenant '${tenant}' (imported ${existing.imported_at}). Use --replace to overwrite.`);
    }
    dataset = createDataset(db, tenant, `__import_tmp_${process.pid}_${Date.now()}`, 'events');
    const writer = new EventWriter(db, dataset.id);
    const summary = await read(writer);
    writer.flush(); // otherwise the final buffered batch never reaches the table
    const total = db.prepare('SELECT COUNT(*) AS n FROM events WHERE dataset_id = ?').get(dataset.id) as { n: number | bigint };
    dataset.row_count = Number(total.n);
    if (dataset.row_count === 0) throw new Error(`no usable events found in ${o.target}`);
    db.prepare('UPDATE datasets SET row_count = ? WHERE id = ?').run(dataset.row_count, dataset.id);
    db.exec('BEGIN');
    try {
      if (existing) deleteDataset(db, existing.id);
      db.prepare('UPDATE datasets SET label = ? WHERE id = ?').run(label, dataset.id);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    dataset.label = label;
    return {
      label,
      rows: dataset.row_count,
      summary: [
        `imported ${dataset.row_count} events from ${o.target}`,
        `tenant '${tenant}', dataset '${label}' | ${summary}`,
      ],
    };
  } catch (err) {
    if (dataset) deleteDataset(db, dataset.id);
    throw err;
  }
}

export async function ingestZeekDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.(log|csv)(\.gz)?$/i, '');
  return ingestEvents(db, o, defaultLabel, async (writer) => {
    const results = await readZeek(o.target, (e) => writer.add(e));
    if (results.length === 0) throw new Error(`no Zeek log files (*.log, *.log.gz) found in ${o.target}`);
    const byKind = new Map<string, number>();
    for (const r of results) byKind.set(r.kind, (byKind.get(r.kind) ?? 0) + r.rows);
    const parts = [...byKind.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}: ${v}`).join(', ');
    const unsupported = [...new Set(results.filter((r) => !['conn', 'dns', 'http'].includes(r.kind)).map((r) => r.kind))];
    return `events by log type - ${parts || 'none'}${unsupported.length ? `; skipped unsupported: ${unsupported.join(', ')}` : ''}`;
  });
}

export async function ingestSiemDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.csv$/i, '');
  return ingestEvents(db, o, defaultLabel, async (writer) => {
    const res = await readSiem(o.target, (e) => writer.add(e));
    const skipped = res.skipped > 0 ? `; skipped ${res.skipped} rows (empty or unsupported raw log types)` : '';
    return `fortinet: ${res.fortinet}, iis: ${res.iis}${skipped}`;
  });
}

export async function ingestCsvDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  let dataset: Dataset | undefined;
  try {
    const label = o.label ?? basename(o.target).replace(/\.csv$/i, '');
    const existing = getDataset(db, o.tenant, label);
    if (existing && !o.replace) {
      throw new Error(`dataset '${label}' already exists for tenant '${o.tenant}' (imported ${existing.imported_at}). Use --replace to overwrite.`);
    }
    dataset = createDataset(db, o.tenant, `__import_tmp_${process.pid}_${Date.now()}`);
    const writer = new HostWriter(db, dataset.id);
    const csvOpts: CsvParseOptions = { noHeader: o.noHeader === true, hostCol: o.hostCol, countCol: o.countCol };
    const meta = await readHosts(o.target, csvOpts, (row) => writer.add(row.hostname, row.count));
    writer.flush();
    dataset.row_count = refreshRowCount(db, dataset.id);
    db.exec('BEGIN');
    try {
      if (existing) deleteDataset(db, existing.id);
      db.prepare('UPDATE datasets SET label = ? WHERE id = ?').run(label, dataset.id);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    dataset.label = label;
    const hostCol = typeof meta.hostKey === 'number' ? `column 1` : `'${meta.hostKey}'`;
    const countCol = meta.countKey === null ? 'no count column' : typeof meta.countKey === 'number' ? `column 2` : `'${meta.countKey}'`;
    return {
      label,
      rows: dataset.row_count,
      summary: [
        `imported ${dataset.row_count} unique hostnames (${writer.rowsSeen} rows) from ${o.target}`,
        `tenant '${o.tenant}', dataset '${label}' | host column: ${hostCol}, count column: ${countCol}`,
      ],
    };
  } catch (err) {
    if (dataset) deleteDataset(db, dataset.id);
    throw err;
  }
}

export function requireTenant(tenant: string | undefined, flag = 'tenant'): string {
  return need(tenant, `--${flag} <name> is required`);
}
