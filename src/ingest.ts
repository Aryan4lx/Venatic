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
import { readZeek, type ZeekAsset } from './zeek.js';
import { upsertZeekAssets } from './zeekassets.js';
import { readSiem } from './siem.js';
import { readJsonEvents } from './jsonlogs.js';
import { readSyslog } from './syslog.js';
import { readEvtxEvents } from './evtx.js';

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
  skipped: number;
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
  read: (writer: EventWriter, datasetId: number) => Promise<string>,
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
    writer.suspendSearchIndex();
    let summary: string;
    try {
      summary = await read(writer, dataset.id);
      writer.flush(); // otherwise the final buffered batch never reaches the table
    } finally {
      writer.resumeSearchIndex();
    }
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
      skipped: 0,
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

const ZEEK_EVENT_KINDS = ['conn', 'dns', 'http', 'ssl', 'files', 'smb_files', 'kerberos', 'ntlm', 'notice', 'weird'];
const ZEEK_ASSET_KINDS = ['known_hosts', 'known_services', 'software'];

function ingestZeekAssetOnly(db: DatabaseSync, o: IngestOpts, label: string, assets: ZeekAsset[], skipped: number): IngestResult {
  let dataset: Dataset | undefined;
  try {
    const existing = getDataset(db, o.tenant, label);
    if (existing && !o.replace) {
      throw new Error(`dataset '${label}' already exists for tenant '${o.tenant}' (imported ${existing.imported_at}). Use --replace to overwrite.`);
    }
    dataset = createDataset(db, o.tenant, `__import_tmp_${process.pid}_${Date.now()}`, 'zeek-assets');
    const counts = upsertZeekAssets(db, dataset.id, assets);
    if (counts.total === 0) throw new Error(`no usable events or Zeek asset rows found in ${o.target}`);
    dataset.row_count = counts.total;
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
      rows: counts.total,
      skipped,
      summary: [
        `imported ${counts.total} Zeek asset rows from ${o.target}`,
        `tenant '${o.tenant}', dataset '${label}' | hosts: ${counts.hosts}, services: ${counts.services}, software: ${counts.software}`,
      ],
    };
  } catch (err) {
    if (dataset) deleteDataset(db, dataset.id);
    throw err;
  }
}

export async function ingestZeekDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.(log|csv)(\.gz)?$/i, '');
  const assets: ZeekAsset[] = [];
  let assetCounts: { hosts: number; services: number; software: number } | null = null;
  let skipped = 0;
  try {
    const res = await ingestEvents(db, o, defaultLabel, async (writer, datasetId) => {
      const results = await readZeek(o.target, (e) => writer.add(e), (a) => assets.push(a));
      if (results.length === 0) throw new Error(`no Zeek log files (*.log, *.log.gz) found in ${o.target}`);
      skipped = results.reduce((sum, r) => sum + r.skipped, 0);
      const byKind = new Map<string, number>();
      for (const r of results) byKind.set(r.kind, (byKind.get(r.kind) ?? 0) + r.rows);
      const parts = [...byKind.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}: ${v}`).join(', ');
      const supported = [...ZEEK_EVENT_KINDS, ...ZEEK_ASSET_KINDS];
      const unsupported = [...new Set(results.filter((r) => !supported.includes(r.kind)).map((r) => r.kind))];
      if (assets.length) {
        const c = upsertZeekAssets(db, datasetId, assets);
        assetCounts = { hosts: c.hosts, services: c.services, software: c.software };
      }
      return `events by log type - ${parts || 'none'}${unsupported.length ? `; skipped unsupported: ${unsupported.join(', ')}` : ''}`;
    });
    res.skipped = skipped;
    if (assetCounts) {
      const a = assetCounts as { hosts: number; services: number; software: number };
      res.summary.push(`Zeek assets observed: ${a.hosts} host(s), ${a.services} service(s), ${a.software} software item(s)`);
    }
    return res;
  } catch (err) {
    if (assets.length > 0 && err instanceof Error && err.message.startsWith('no usable events found')) {
      return ingestZeekAssetOnly(db, o, o.label ?? defaultLabel, assets, skipped);
    }
    throw err;
  }
}

export async function ingestSiemDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.csv$/i, '');
  let skipped = 0;
  const result = await ingestEvents(db, o, defaultLabel, async (writer) => {
    const res = await readSiem(o.target, (e) => writer.add(e));
    skipped = res.skipped;
    const parts = [`fortinet: ${res.fortinet}`, `iis: ${res.iis}`];
    if (res.unparsed > 0) parts.push(`unparsed retained: ${res.unparsed}`);
    if (res.skipped > 0) parts.push(`skipped ${res.skipped} empty rows`);
    return parts.join(', ');
  });
  result.skipped = skipped;
  return result;
}

export async function ingestJsonDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.(jsonl|ndjson|json)(\.gz)?$/i, '');
  let skipped = 0;
  const result = await ingestEvents(db, o, defaultLabel, async (writer) => {
    const res = await readJsonEvents(o.target, (e) => writer.add(e));
    skipped = res.skipped;
    const parts = [`mapped: ${res.mapped}`, `raw-only retained: ${res.rawOnly}`];
    if (res.skipped > 0) parts.push(`skipped ${res.skipped} malformed/empty records`);
    return parts.join(', ');
  });
  result.skipped = skipped;
  return result;
}

export async function ingestSyslogDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.(log|txt)(\.gz)?$/i, '');
  let skipped = 0;
  const result = await ingestEvents(db, o, defaultLabel, async (writer) => {
    const res = await readSyslog(o.target, (e) => writer.add(e));
    skipped = res.skipped;
    const parts = [
      `fortinet: ${res.fortinet}`, `iis: ${res.iis}`, `pfsense: ${res.pfsense}`, `cisco: ${res.cisco}`,
      `paloalto: ${res.paloalto}`, `juniper: ${res.juniper}`, `checkpoint: ${res.checkpoint}`,
    ];
    if (res.rawOnly > 0) parts.push(`raw-only retained: ${res.rawOnly}`);
    if (res.skipped > 0) parts.push(`skipped ${res.skipped} empty lines`);
    return parts.join(', ');
  });
  result.skipped = skipped;
  return result;
}

export async function ingestEvtxDataset(db: DatabaseSync, o: IngestOpts): Promise<IngestResult> {
  const defaultLabel = basename(o.target).replace(/\.evtx$/i, '');
  let skipped = 0;
  const result = await ingestEvents(db, o, defaultLabel, async (writer) => {
    const res = await readEvtxEvents(o.target, (e) => writer.add(e));
    skipped = res.skipped;
    const parts = [`mapped: ${res.mapped}`, `raw-only retained: ${res.rawOnly}`];
    if (res.skipped > 0) parts.push(`skipped ${res.skipped} unusable records`);
    return parts.join(', ');
  });
  result.skipped = skipped;
  return result;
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
      skipped: meta.skipped,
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
