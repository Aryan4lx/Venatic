import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { getDataset } from './store.js';

export type ModelKind = 'host' | 'logline' | 'proto';

export interface ModelStatus {
  kind: ModelKind;
  label: string;
  exists: boolean;
  valid: boolean;
  stale: boolean;
  staleReason?: string;
  trainedOn?: string;
  samples?: number;
  epochs?: number;
  savedAt?: string;
  classes?: string[];
  vocab?: number;
  error?: string;
}

type FileRead = { status: 'missing' } | { status: 'error'; error: string } | { status: 'ok'; value: Record<string, unknown> };

function readJsonObject(file: string): FileRead {
  if (!existsSync(file)) return { status: 'missing' };
  try {
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { status: 'error', error: 'model file is not a JSON object - retrain' };
    }
    return { status: 'ok', value: parsed as Record<string, unknown> };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { status: 'error', error: `unreadable model file (${message})` };
  }
}

function metaOf(value: Record<string, unknown>): Record<string, unknown> | undefined {
  const meta = value.meta;
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return undefined;
  return meta as Record<string, unknown>;
}

function numberField(meta: Record<string, unknown>, key: string): number | undefined {
  const v = meta[key];
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function describeModel(kind: ModelKind, meta: Record<string, unknown>): Partial<ModelStatus> | string {
  const trainedOn = typeof meta.trainedOn === 'string' && meta.trainedOn.trim() !== '' ? meta.trainedOn : undefined;
  const savedAt = typeof meta.savedAt === 'string' ? meta.savedAt : undefined;
  if (!trainedOn || !savedAt || Number.isNaN(Date.parse(savedAt))) {
    return 'model metadata is missing trainedOn/savedAt - retrain';
  }
  const base = { trainedOn, savedAt, epochs: numberField(meta, 'epochs') };
  if (kind === 'host') {
    if (!Array.isArray(meta.featureNames) || !meta.featureNames.every((f) => typeof f === 'string')) {
      return 'model metadata is not a host autoencoder - retrain';
    }
    return { ...base, samples: numberField(meta, 'hosts') };
  }
  if (kind === 'logline') {
    if (meta.kind !== 'logline-v1' || !Array.isArray(meta.vocab)) {
      return 'model file is not a log-line model - retrain';
    }
    return { ...base, samples: numberField(meta, 'lines'), vocab: meta.vocab.length };
  }
  if (meta.kind !== 'proto-v1' || !Array.isArray(meta.classes) || !meta.classes.every((c) => typeof c === 'string')) {
    return 'model file is not a protocol classifier model - retrain';
  }
  return { ...base, samples: numberField(meta, 'samples'), classes: meta.classes as string[] };
}

/** One-line summary for CLI output. */
export function formatModelStatus(m: ModelStatus): string {
  const name = m.label.padEnd(20);
  if (!m.exists) return `${name} not trained`;
  if (!m.valid) return `${name} invalid - ${m.error ?? 'unknown error'}`;
  const parts = [`trained on ${m.trainedOn}`];
  if (m.samples !== undefined) {
    if (m.kind === 'host') parts.push(`${m.samples} hosts`);
    else if (m.kind === 'logline') parts.push(`${m.samples} lines${m.vocab !== undefined ? `, ${m.vocab} tokens` : ''}`);
    else parts.push(`${m.samples} samples${m.classes?.length ? `, classes ${m.classes.join('/')}` : ''}`);
  }
  if (m.savedAt) parts.push(`saved ${m.savedAt}`);
  return `${name} ${m.stale ? 'stale' : 'trained'} - ${parts.join(', ')}${m.staleReason ? ` [${m.staleReason}]` : ''}`;
}

const MODELS: { kind: ModelKind; label: string; suffix: string }[] = [
  { kind: 'host', label: 'host autoencoder', suffix: '' },
  { kind: 'logline', label: 'log-line model', suffix: '-lines' },
  { kind: 'proto', label: 'protocol classifier', suffix: '-proto' },
];

/** Inspect the tenant's saved models without loading tfjs, and flag models whose training dataset changed. */
export function listModels(db: DatabaseSync, dbPath: string, tenant: string): ModelStatus[] {
  const dir = join(dirname(dbPath), 'models');
  const base = tenant.replace(/[^\w.-]+/g, '_');
  return MODELS.map(({ kind, label, suffix }) => {
    const file = join(dir, `${base}${suffix}.json`);
    const read = readJsonObject(file);
    if (read.status === 'missing') return { kind, label, exists: false, valid: false, stale: false };
    if (read.status === 'error') return { kind, label, exists: true, valid: false, stale: false, error: read.error };
    const meta = metaOf(read.value);
    if (!meta) return { kind, label, exists: true, valid: false, stale: false, error: 'model file has no metadata - retrain' };
    const described = describeModel(kind, meta);
    if (typeof described === 'string') return { kind, label, exists: true, valid: false, stale: false, error: described };
    const expectedKind = kind === 'proto' ? 'prefixes' : 'events';
    let staleReason: string | undefined;
    const ds = getDataset(db, tenant, described.trainedOn as string);
    if (!ds) staleReason = `trained dataset '${described.trainedOn}' no longer exists`;
    else if (ds.kind !== expectedKind) staleReason = `trained dataset '${described.trainedOn}' is now kind '${ds.kind}'`;
    else if (Date.parse(ds.imported_at) > Date.parse(described.savedAt as string)) {
      staleReason = `dataset '${described.trainedOn}' was re-imported after training`;
    }
    return {
      kind,
      label,
      exists: true,
      valid: true,
      stale: Boolean(staleReason),
      staleReason,
      ...described,
    };
  });
}
