// Protocol classifier: Hoelzer's first-16-bytes model. Prefix rows come from a
// Zeek sensor log (scripts/classify-prefix.zeek) or a labelled CSV; the tfjs
// dense classifier learns protocol labels and flags low-confidence scans.
import { closeSync, createReadStream, existsSync, mkdirSync, openSync, readFileSync, readSync, writeFileSync } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { parse } from 'csv-parse';
import { basename, dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { createDataset, deleteDataset, getDataset, latestDataset, type Dataset, type Row } from './store.js';
import { b64, loadTf, unb64 } from './nn.js';
import { zeekRecords } from './zeek.js';
import { c } from './hunts.js';

export interface PrefixImportOpts {
  target: string;
  tenant: string;
  label?: string;
  replace?: boolean;
}

export interface PrefixIngestResult {
  label: string;
  rows: number;
  skipped: number;
  summary: string[];
}

export interface PrefixSampleRow {
  id: number;
  ts: number | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  proto: string | null;
  prefix: string;
  label: string | null;
}

export interface ProtoTrainResult {
  modelPath: string;
  samples: number;
  classes: string[];
  epochs: number;
  finalLoss: number;
}

export interface ProtoPrediction {
  index: number;
  ts: number | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  prefix: string;
  label: string | null;
  predicted: string;
  confidence: number;
}

interface ProtoMeta {
  kind: 'proto-v1';
  classes: string[];
  maxBytes: number;
  trainedOn: string;
  samples: number;
  epochs: number;
  savedAt: string;
}

interface ProtoBundle {
  topology: unknown;
  specs: unknown;
  weights: string;
  meta: ProtoMeta;
}

const MAX_TRAIN_PREFIXES = 50000;
const MAX_SCAN_PREFIXES = 20000;
const MIN_TRAIN_PREFIXES = 12;
const PREFIX_BYTES = 16;
const PREFIX_BITS = PREFIX_BYTES * 8;
const HEX_RE = /^[0-9a-f]+$/i;

/** Normalizes a hex prefix to lowercase without 0x/separators; rejects bad length or hex. */
export function normalizePrefix(raw: unknown): string | null {
  let s = String(raw ?? '').trim().toLowerCase();
  if (!s) return null;
  if (s.startsWith('0x')) s = s.slice(2);
  s = s.replace(/[:\-\s]/g, '');
  if (s.length < 2 || s.length > PREFIX_BITS / 4 || s.length % 2 !== 0 || !HEX_RE.test(s)) return null;
  return s;
}

/** First 16 bytes -> 128 binary features, missing bytes padded with zeros. */
export function prefixBits(hex: string): number[] {
  const norm = normalizePrefix(hex);
  if (!norm) throw new Error(`invalid hex prefix '${hex}'`);
  const bytes = Buffer.from(norm, 'hex');
  const out: number[] = [];
  for (let i = 0; i < PREFIX_BYTES; i++) {
    const byte = bytes[i] ?? 0;
    for (let bit = 7; bit >= 0; bit--) out.push((byte >> bit) & 1);
  }
  return out;
}

function parseTs(raw: string): number | null {
  if (!raw) return null;
  const n = Number(raw);
  if (!Number.isFinite(n)) return null;
  return Math.round(n > 1e12 ? n : n * 1000);
}

function parsePort(raw: string): number | null {
  if (!raw) return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}

function isZeekFile(file: string): boolean {
  const lower = file.toLowerCase();
  if (lower.endsWith('.log.gz')) return true;
  const fd = openSync(file, 'r');
  try {
    const buf = Buffer.alloc(512);
    const n = readSync(fd, buf, 0, buf.length, 0);
    return !lower.endsWith('.gz') && buf.subarray(0, n).toString('utf8').trimStart().startsWith('#');
  } finally {
    closeSync(fd);
  }
}

interface RawPrefixRow {
  ts: string;
  src_ip: string;
  src_port: string;
  dst_ip: string;
  dst_port: string;
  proto: string;
  prefix: string;
  label: string;
}

function csvField(rec: Record<string, string>, keys: string[]): string {
  for (const k of keys) {
    const v = rec[k];
    if (v !== undefined && v !== '') return v.trim();
  }
  return '';
}

async function* prefixRows(file: string): AsyncGenerator<RawPrefixRow> {
  if (isZeekFile(file)) {
    for await (const { header, data } of zeekRecords(file)) {
      const get = (field: string): string => {
        const i = header.fields.indexOf(field);
        if (i === -1) return '';
        const v = data[i] ?? '';
        return v === header.unset || v === header.empty ? '' : v.trim();
      };
      yield {
        ts: get('ts'),
        src_ip: get('id.orig_h'),
        src_port: get('id.orig_p'),
        dst_ip: get('id.resp_h'),
        dst_port: get('id.resp_p'),
        proto: get('proto') || 'tcp',
        prefix: get('prefix'),
        label: get('label'),
      };
    }
    return;
  }
  const input = file.toLowerCase().endsWith('.gz') ? createReadStream(file).pipe(createGunzip()) : createReadStream(file);
  const parser = input.pipe(
    parse({
      bom: true,
      skip_empty_lines: true,
      relax_quotes: true,
      relax_column_count: true,
      columns: (header: string[]) => header.map((h) => h.trim().toLowerCase().replace(/\s+/g, '_')),
    }),
  );
  for await (const rec of parser as AsyncIterable<Record<string, string>>) {
    yield {
      ts: csvField(rec, ['ts', 'time']),
      src_ip: csvField(rec, ['src_ip', 'orig_h', 'id.orig_h']),
      src_port: csvField(rec, ['src_port', 'orig_p', 'id.orig_p']),
      dst_ip: csvField(rec, ['dst_ip', 'resp_h', 'id.resp_h']),
      dst_port: csvField(rec, ['dst_port', 'resp_p', 'id.resp_p']),
      proto: csvField(rec, ['proto']) || 'tcp',
      prefix: csvField(rec, ['prefix', 'payload_prefix', 'stream_prefix']),
      label: csvField(rec, ['label', 'proto_label', 'service']),
    };
  }
}

export async function ingestPrefixDataset(db: DatabaseSync, o: PrefixImportOpts): Promise<PrefixIngestResult> {
  const { tenant } = o;
  const label = o.label ?? basename(o.target).replace(/\.(log|csv)(\.gz)?$/i, '');
  let dataset: Dataset | undefined;
  try {
    const existing = getDataset(db, tenant, label);
    if (existing && !o.replace) {
      throw new Error(`dataset '${label}' already exists for tenant '${tenant}' (imported ${existing.imported_at}). Use --replace to overwrite.`);
    }
    dataset = createDataset(db, tenant, `__import_tmp_${process.pid}_${Date.now()}`, 'prefixes');
    const insert = db.prepare(
      'INSERT INTO prefix_samples (dataset_id, ts, src_ip, src_port, dst_ip, dst_port, proto, prefix, label) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    );
    let rows = 0;
    let invalid = 0;
    let unlabeled = 0;
    let batch = 0;
    db.exec('BEGIN');
    try {
      for await (const r of prefixRows(o.target)) {
        const prefix = normalizePrefix(r.prefix);
        if (!prefix) { invalid++; continue; }
        const rowLabel = r.label.trim().toLowerCase();
        if (!rowLabel) unlabeled++;
        insert.run(
          dataset.id, parseTs(r.ts), r.src_ip || null, parsePort(r.src_port), r.dst_ip || null, parsePort(r.dst_port),
          r.proto || null, prefix, rowLabel || null,
        );
        rows++;
        batch++;
        if (batch >= 5000) { db.exec('COMMIT'); db.exec('BEGIN'); batch = 0; }
      }
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
      throw err;
    }
    if (rows === 0) throw new Error(`no usable prefix rows found in ${o.target} (expected a 'prefix' column or Zeek classify_prefix log)`);
    dataset.row_count = rows;
    db.prepare('UPDATE datasets SET row_count = ? WHERE id = ?').run(rows, dataset.id);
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
      rows,
      skipped: invalid,
      summary: [
        `imported ${rows} prefix samples from ${o.target}`,
        `tenant '${tenant}', dataset '${label}' | unlabeled: ${unlabeled}${invalid ? `, invalid skipped: ${invalid}` : ''}`,
      ],
    };
  } catch (err) {
    if (dataset) deleteDataset(db, dataset.id);
    throw err;
  }
}

export function resolvePrefixDataset(db: DatabaseSync, tenant: string, label?: string | null): Dataset {
  if (label) {
    const ds = getDataset(db, tenant, label);
    if (!ds) throw new Error(`no dataset '${label}' for tenant '${tenant}'`);
    if (ds.kind !== 'prefixes') throw new Error(`dataset '${label}' is kind '${ds.kind}', not a prefix dataset`);
    return ds;
  }
  const ds = latestDataset(db, tenant, 'prefixes');
  if (!ds) throw new Error(`no prefix dataset for tenant '${tenant}' - import one with 'th import-prefixes' or the Data tab`);
  return ds;
}

export function listPrefixSamples(db: DatabaseSync, datasetId: number, limit = MAX_SCAN_PREFIXES): PrefixSampleRow[] {
  const rows = db.prepare(
    `SELECT id, ts, src_ip, src_port, dst_ip, dst_port, proto, prefix, label
     FROM prefix_samples WHERE dataset_id = ? ORDER BY id LIMIT ?`,
  ).all(datasetId, limit) as Row[];
  return rows.map((r) => ({
    id: Number(r.id),
    ts: r.ts === null ? null : Number(r.ts),
    src_ip: r.src_ip === null ? null : String(r.src_ip),
    src_port: r.src_port === null ? null : Number(r.src_port),
    dst_ip: r.dst_ip === null ? null : String(r.dst_ip),
    dst_port: r.dst_port === null ? null : Number(r.dst_port),
    proto: r.proto === null ? null : String(r.proto),
    prefix: String(r.prefix),
    label: r.label === null ? null : String(r.label),
  }));
}

function modelPath(dbPath: string, tenant: string): string {
  const dir = join(dirname(dbPath), 'models');
  mkdirSync(dir, { recursive: true });
  return join(dir, `${tenant.replace(/[^\w.-]+/g, '_')}-proto.json`);
}

export async function trainProtoClassifier(
  db: DatabaseSync,
  datasetId: number,
  dbPath: string,
  tenant: string,
  datasetLabel: string,
  epochs = 20,
  onEpoch?: (epoch: number, total: number) => void,
): Promise<ProtoTrainResult> {
  if (!Number.isInteger(epochs) || epochs < 1 || epochs > 200) throw new Error('epochs must be an integer between 1 and 200');
  const rows = listPrefixSamples(db, datasetId, MAX_TRAIN_PREFIXES).filter((r) => r.label);
  if (rows.length < MIN_TRAIN_PREFIXES) {
    throw new Error(`only ${rows.length} labeled prefix samples in dataset '${datasetLabel}' - need at least ${MIN_TRAIN_PREFIXES} (import a CSV with prefix,label columns)`);
  }
  const classes = [...new Set(rows.map((r) => r.label as string))].sort();
  if (classes.length < 2) throw new Error(`need at least 2 protocol labels in dataset '${datasetLabel}' (found ${classes.length})`);
  const classIndex = new Map(classes.map((name, i) => [name, i]));
  const xsData = rows.map((r) => prefixBits(r.prefix));
  const ysData = rows.map((r) => classIndex.get(r.label as string) as number);
  const tf = await loadTf();
  const xs = tf.tensor2d(xsData, [xsData.length, PREFIX_BITS], 'float32');
  const ys = tf.cast(tf.oneHot(tf.tensor1d(ysData, 'int32'), classes.length), 'float32');
  const model = tf.sequential({
    layers: [
      tf.layers.dense({ inputShape: [PREFIX_BITS], units: 64, activation: 'relu' }),
      tf.layers.dense({ units: 32, activation: 'relu' }),
      tf.layers.dense({ units: classes.length, activation: 'softmax' }),
    ],
  });
  model.compile({ optimizer: tf.train.adam(0.01), loss: 'categoricalCrossentropy' });
  let finalLoss = NaN;
  try {
    const history = await model.fit(xs, ys, {
      epochs, batchSize: 32, shuffle: true, verbose: 0,
      callbacks: onEpoch ? { onEpochEnd: async (epoch) => { onEpoch(epoch + 1, epochs); } } : undefined,
    });
    const losses = history.history.loss;
    if (losses && losses.length) finalLoss = Number(losses[losses.length - 1]);
    interface SavedArtifacts {
      modelTopology: unknown;
      weightSpecs: unknown;
      weightData: ArrayBuffer;
    }
    // SAFETY: tfjs withSaveHandler returns serialized model artifacts (topology, specs, weightData) though its public return type is broad.
    const saved = (await model.save(
      tf.io.withSaveHandler(async (a) => ({
        modelArtifactsInfo: { dateSaved: new Date(), modelTopologyType: 'JSON' as const },
        ...a,
      })),
    )) as unknown as SavedArtifacts;
    const bundle: ProtoBundle = {
      topology: saved.modelTopology,
      specs: saved.weightSpecs,
      weights: b64(saved.weightData as ArrayBuffer),
      meta: {
        kind: 'proto-v1',
        classes,
        maxBytes: PREFIX_BYTES,
        trainedOn: datasetLabel,
        samples: rows.length,
        epochs,
        savedAt: new Date().toISOString(),
      },
    };
    const p = modelPath(dbPath, tenant);
    writeFileSync(p, JSON.stringify(bundle));
    return { modelPath: p, samples: rows.length, classes, epochs, finalLoss };
  } finally {
    xs.dispose();
    ys.dispose();
    model.dispose();
  }
}

async function loadProtoModel(dbPath: string, tenant: string) {
  const p = modelPath(dbPath, tenant);
  if (!existsSync(p)) throw new Error(`no trained protocol model for tenant '${tenant}' - use 'th ml-train-proto' or the Train protocol model button`);
  const bundle = JSON.parse(readFileSync(p, 'utf8')) as ProtoBundle;
  const meta = bundle.meta;
  if (!meta || meta.kind !== 'proto-v1' || !Array.isArray(meta.classes) || meta.classes.length < 2) {
    throw new Error(`model file '${p}' is not a protocol classifier model - retrain with 'th ml-train-proto'`);
  }
  const tf = await loadTf();
  const model = await tf.loadLayersModel(
    tf.io.fromMemory({ modelTopology: bundle.topology, weightSpecs: bundle.specs, weightData: unb64(bundle.weights) }),
  );
  return { tf, model, meta };
}

export async function classifyPrefixDataset(
  db: DatabaseSync,
  datasetId: number,
  dbPath: string,
  tenant: string,
  limit = MAX_SCAN_PREFIXES,
): Promise<ProtoPrediction[]> {
  const rows = listPrefixSamples(db, datasetId, limit);
  if (!rows.length) return [];
  const { tf, model, meta } = await loadProtoModel(dbPath, tenant);
  const xs = tf.tensor2d(rows.map((r) => prefixBits(r.prefix)), [rows.length, PREFIX_BITS], 'float32');
  let probs: number[][];
  let out: import('@tensorflow/tfjs').Tensor | null = null;
  try {
    out = model.predict(xs) as import('@tensorflow/tfjs').Tensor;
    probs = (await out.array()) as number[][];
  } finally {
    xs.dispose();
    if (out) out.dispose();
    model.dispose();
  }
  return rows.map((r, i) => {
    const row = probs[i] ?? [];
    let best = 0;
    for (let k = 1; k < row.length; k++) if ((row[k] ?? 0) > (row[best] ?? 0)) best = k;
    const confidence = Math.round((row[best] ?? 0) * 10000) / 10000;
    return {
      index: r.id,
      ts: r.ts,
      src_ip: r.src_ip,
      dst_ip: r.dst_ip,
      dst_port: r.dst_port,
      prefix: r.prefix,
      label: r.label,
      predicted: meta.classes[best] ?? 'unknown',
      confidence,
    };
  });
}

/** Confidence threshold semantics from ML-RESEARCH: max softmax below threshold = anomaly. */
export function filterProtoAnomalies(preds: ProtoPrediction[], threshold = 0.95, limit = 25): ProtoPrediction[] {
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) throw new Error('threshold must be between 0 and 1');
  if (!Number.isInteger(limit) || limit < 1) throw new Error('limit must be a positive integer');
  return preds
    .filter((p) => p.confidence < threshold)
    .sort((a, b) => a.confidence - b.confidence || a.index - b.index)
    .slice(0, limit);
}

export async function scanProtoAnomalies(
  db: DatabaseSync,
  datasetId: number,
  dbPath: string,
  tenant: string,
  threshold = 0.95,
  limit = 25,
): Promise<ProtoPrediction[]> {
  const preds = await classifyPrefixDataset(db, datasetId, dbPath, tenant, MAX_SCAN_PREFIXES);
  return filterProtoAnomalies(preds, threshold, limit);
}

export function renderProtoScan(findings: ProtoPrediction[], o: { json?: boolean } = {}): void {
  if (o.json) {
    console.log(JSON.stringify(findings, null, 2));
    return;
  }
  if (!findings.length) {
    console.log(c('gray', 'no low-confidence protocol prefix anomalies below the threshold'));
    return;
  }
  console.log(`${'conf'.padEnd(7)} ${'predicted'.padEnd(14)} ${'source -> destination'.padEnd(38)} prefix`);
  for (const f of findings) {
    const endpoint = `${f.src_ip ?? '-'} -> ${f.dst_ip ?? '-'}${f.dst_port === null ? '' : `:${f.dst_port}`}`;
    console.log(`${f.confidence.toFixed(4)}  ${f.predicted.slice(0, 14).padEnd(14)} ${endpoint.slice(0, 38).padEnd(38)} ${f.prefix}`);
  }
}
