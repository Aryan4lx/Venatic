// Log-line autoencoder: BPE-tokenized SIEM raw log lines (timestamps stripped)
// through an embedding + Conv1D sequence autoencoder. Flags lines the model
// reconstructs badly, explained by the tokens with the highest loss.
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import type { Row } from './store.js';
import { b64, loadTf, unb64 } from './nn.js';

export const MAX_LINE_TOKENS = 48;
const MAX_BASE_CHARS = 78;
const TARGET_VOCAB = 160;
const MIN_TRAIN_LINES = 20;
const MAX_TRAIN_LINES = 1000;
const MAX_SCORE_LINES = 5000;

const PAD_ID = 0;
const UNK_ID = 1;

export interface BpeModel {
  vocab: string[];
  merges: [number, number][];
  baseCount: number;
}

export function normalizeLogLine(line: string): string {
  return line
    .replace(/\b(?:date|time|tz)=("[^"]*"|\S+)/gi, ' ')
    .replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, ' ')
    .replace(/\b\d{4}-\d{2}-\d{2}\b/g, ' ')
    .replace(/\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b/g, ' ')
    .replace(/\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function trainBpe(lines: string[], targetVocab = TARGET_VOCAB): BpeModel {
  const freq = new Map<string, number>();
  for (const line of lines) for (const ch of line) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  const chars = [...freq.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, MAX_BASE_CHARS)
    .map(([ch]) => ch);
  const base = new Map<string, number>(chars.map((ch, i) => [ch, i + 2]));
  const vocab = ['<pad>', '<unk>', ...chars];
  const baseCount = chars.length;
  const tokenized = lines.map((line) => [...line].map((ch) => base.get(ch) ?? UNK_ID));
  const merges: [number, number][] = [];
  while (vocab.length < targetVocab) {
    const counts = new Map<string, { a: number; b: number; n: number }>();
    for (const ids of tokenized) {
      for (let i = 0; i + 1 < ids.length; i++) {
        const a = ids[i];
        const b = ids[i + 1];
        const key = `${a},${b}`;
        const cur = counts.get(key);
        if (cur) cur.n++;
        else counts.set(key, { a, b, n: 1 });
      }
    }
    if (!counts.size) break;
    let best: { a: number; b: number; n: number } | null = null;
    for (const v of counts.values()) {
      if (!best || v.n > best.n || (v.n === best.n && (v.a < best.a || (v.a === best.a && v.b < best.b)))) best = v;
    }
    if (!best) break;
    const id = vocab.length;
    vocab.push(vocab[best.a] + vocab[best.b]);
    merges.push([best.a, best.b]);
    for (const ids of tokenized) {
      for (let i = 0; i + 1 < ids.length; ) {
        if (ids[i] === best.a && ids[i + 1] === best.b) {
          ids.splice(i, 2, id);
          i++;
        } else {
          i++;
        }
      }
    }
  }
  return { vocab, merges, baseCount };
}

function encodeLogLine(line: string, model: Pick<BpeModel, 'vocab' | 'merges' | 'baseCount'>): number[] {
  const base = new Map<string, number>();
  for (let i = 0; i < model.baseCount; i++) base.set(model.vocab[i + 2], i + 2);
  let ids = [...normalizeLogLine(line)].map((ch) => base.get(ch) ?? UNK_ID);
  for (let m = 0; m < model.merges.length; m++) {
    const [a, b] = model.merges[m];
    const nextId = model.baseCount + 2 + m;
    const next: number[] = [];
    for (let i = 0; i < ids.length; ) {
      if (i + 1 < ids.length && ids[i] === a && ids[i + 1] === b) {
        next.push(nextId);
        i += 2;
      } else {
        next.push(ids[i]);
        i++;
      }
    }
    ids = next;
  }
  const seq = ids.slice(0, MAX_LINE_TOKENS);
  while (seq.length < MAX_LINE_TOKENS) seq.push(PAD_ID);
  return seq;
}

function tokenLabel(token: string): string {
  if (token === ' ') return '␠';
  if (token === '') return '∅';
  return token;
}

interface LineModelMeta extends BpeModel {
  kind: 'logline-v1';
  maxLen: number;
  trainedOn: string;
  lines: number;
  epochs: number;
  savedAt: string;
}

interface LineModelBundle {
  topology: unknown;
  specs: unknown;
  weights: string;
  meta: LineModelMeta;
}

export interface LineTrainResult {
  modelPath: string;
  lines: number;
  vocab: number;
  epochs: number;
  finalLoss: number;
}

export interface LogLineFinding {
  line: string;
  score: number; // mean negative log-likelihood over non-pad tokens (comparative only)
  tokens: number;
  topTokens: { token: string; loss: number }[];
}

function modelPath(dbPath: string, tenant: string): string {
  const dir = join(dirname(dbPath), 'models');
  mkdirSync(dir, { recursive: true });
  return join(dir, `${tenant.replace(/[^\w.-]+/g, '_')}-lines.json`);
}

function rawLines(db: DatabaseSync, datasetId: number, limit: number): string[] {
  const rows = db
    .prepare("SELECT raw_line FROM events WHERE dataset_id = ? AND raw_line IS NOT NULL AND TRIM(raw_line) <> '' ORDER BY id LIMIT ?")
    .all(datasetId, limit) as Pick<Row, 'raw_line'>[];
  return rows.map((r) => String(r.raw_line));
}

export async function trainLineAutoencoder(
  db: DatabaseSync,
  datasetId: number,
  dbPath: string,
  tenant: string,
  datasetLabel: string,
  epochs = 20,
  onEpoch?: (epoch: number, total: number) => void,
): Promise<LineTrainResult> {
  if (!Number.isInteger(epochs) || epochs < 1 || epochs > 200) throw new Error('epochs must be an integer between 1 and 200');
  const lines = rawLines(db, datasetId, MAX_TRAIN_LINES);
  const normalized = lines.map(normalizeLogLine).filter(Boolean);
  if (normalized.length < MIN_TRAIN_LINES) {
    throw new Error(`only ${normalized.length} retained raw log lines in dataset '${datasetLabel}' - need at least ${MIN_TRAIN_LINES} (import SIEM logs with raw wrapper rows first)`);
  }
  const bpe = trainBpe(normalized);
  const sequences = normalized.map((line) => encodeLogLine(line, bpe));
  const tf = await loadTf();
  const vocabSize = bpe.vocab.length;
  const xs = tf.tensor2d(sequences, [sequences.length, MAX_LINE_TOKENS], 'int32');
  const ys = tf.cast(tf.oneHot(xs, vocabSize), 'float32');
  const model = tf.sequential({
    layers: [
      tf.layers.embedding({
        inputDim: vocabSize,
        outputDim: 16,
        inputLength: MAX_LINE_TOKENS,
        embeddingsInitializer: tf.initializers.randomUniform({ minval: -0.05, maxval: 0.05, seed: 11 }),
      }),
      tf.layers.conv1d({ filters: 24, kernelSize: 3, padding: 'same', activation: 'relu', kernelInitializer: tf.initializers.glorotUniform({ seed: 12 }) }),
      tf.layers.conv1d({ filters: 12, kernelSize: 3, padding: 'same', activation: 'relu', kernelInitializer: tf.initializers.glorotUniform({ seed: 13 }) }),
      tf.layers.conv1d({ filters: 24, kernelSize: 3, padding: 'same', activation: 'relu', kernelInitializer: tf.initializers.glorotUniform({ seed: 14 }) }),
      tf.layers.conv1d({ filters: 16, kernelSize: 3, padding: 'same', activation: 'relu', kernelInitializer: tf.initializers.glorotUniform({ seed: 15 }) }),
      tf.layers.dense({ units: vocabSize, activation: 'softmax', kernelInitializer: tf.initializers.glorotUniform({ seed: 16 }) }),
    ],
  });
  model.compile({ optimizer: tf.train.adam(0.01), loss: 'categoricalCrossentropy' });
  const history = await model.fit(xs, ys, {
    epochs, batchSize: 16, shuffle: true, verbose: 0,
    callbacks: onEpoch ? { onEpochEnd: async (epoch) => { onEpoch(epoch + 1, epochs); } } : undefined,
  });
  const finalLoss = history.history.loss ? Number(history.history.loss[history.history.loss.length - 1]) : NaN;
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
  xs.dispose();
  ys.dispose();
  model.dispose();
  const bundle: LineModelBundle = {
    topology: saved.modelTopology,
    specs: saved.weightSpecs,
    weights: b64(saved.weightData as ArrayBuffer),
    meta: {
      kind: 'logline-v1',
      vocab: bpe.vocab,
      merges: bpe.merges,
      baseCount: bpe.baseCount,
      maxLen: MAX_LINE_TOKENS,
      trainedOn: datasetLabel,
      lines: normalized.length,
      epochs,
      savedAt: new Date().toISOString(),
    },
  };
  const p = modelPath(dbPath, tenant);
  writeFileSync(p, JSON.stringify(bundle));
  return { modelPath: p, lines: normalized.length, vocab: vocabSize, epochs, finalLoss };
}

export async function scoreLogLines(db: DatabaseSync, datasetId: number, dbPath: string, tenant: string, limit = 25): Promise<LogLineFinding[]> {
  const p = modelPath(dbPath, tenant);
  if (!existsSync(p)) throw new Error(`no trained log-line model for tenant '${tenant}' - use 'th ml-train-lines' or the Train log-line model button`);
  const bundle = JSON.parse(readFileSync(p, 'utf8')) as LineModelBundle;
  const meta = bundle.meta;
  if (meta.kind !== 'logline-v1' || !Array.isArray(meta.vocab) || !Array.isArray(meta.merges)) {
    throw new Error(`model file '${p}' is not a log-line model - retrain with 'th ml-train-lines'`);
  }
  const lines = rawLines(db, datasetId, MAX_SCORE_LINES);
  if (!lines.length) return [];
  const tf = await loadTf();
  const model = await tf.loadLayersModel(
    tf.io.fromMemory({ modelTopology: bundle.topology, weightSpecs: bundle.specs, weightData: unb64(bundle.weights) }),
  );
  const findings: LogLineFinding[] = [];
  const batchSize = 64;
  for (let start = 0; start < lines.length; start += batchSize) {
    const batch = lines.slice(start, start + batchSize);
    const seqs = batch.map((line) => encodeLogLine(line, meta));
    const xs = tf.tensor2d(seqs, [seqs.length, meta.maxLen || MAX_LINE_TOKENS], 'int32');
    const out = model.predict(xs) as import('@tensorflow/tfjs').Tensor3D;
    const probs = (await out.array()) as number[][][];
    xs.dispose();
    out.dispose();
    for (let b = 0; b < batch.length; b++) {
      let total = 0;
      let count = 0;
      const tokenLosses: { token: string; loss: number }[] = [];
      for (let i = 0; i < seqs[b].length; i++) {
        const id = seqs[b][i];
        if (id === PAD_ID) continue;
        const prob = Math.max(1e-12, probs[b]?.[i]?.[id] ?? 0);
        const loss = -Math.log(prob);
        total += loss;
        count++;
        tokenLosses.push({ token: tokenLabel(meta.vocab[id] ?? '<unk>'), loss });
      }
      if (!count) continue;
      const topTokens = tokenLosses.sort((a, b) => b.loss - a.loss).slice(0, 3).map((x) => ({ token: x.token, loss: Math.round(x.loss * 1000) / 1000 }));
      findings.push({
        line: batch[b],
        score: Math.round((total / count) * 1000) / 1000,
        tokens: count,
        topTokens,
      });
    }
  }
  model.dispose();
  findings.sort((a, b) => b.score - a.score || a.line.localeCompare(b.line));
  return findings.slice(0, limit);
}

export function renderLogLines(f: LogLineFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`SIEM log lines that fit the trained line model worst (mean token NLL):\n`);
  for (const x of f) {
    const preview = x.line.length > 180 ? `${x.line.slice(0, 177)}...` : x.line;
    console.log(`${x.score.toFixed(3)}  ${preview}`);
    if (x.topTokens.length) {
      const label = (t: { token: string; loss: number }) => `${t.token.length > 48 ? `${t.token.slice(0, 45)}...` : t.token} (${t.loss.toFixed(2)})`;
      console.log(`      tokens: ${x.topTokens.map(label).join(', ')}`);
    }
  }
}
