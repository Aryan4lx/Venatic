import { styleText } from 'node:util';
import { domainToUnicode } from 'node:url';
import type { DatabaseSync } from 'node:sqlite';
import type { Row } from './store.js';
import { fftMagnitudes, nextPow2, standardize, dbscan, pca2, qnameFeatures, isolationForest } from './ml.js';
import { extractHostProfiles, standardizeRows, PROFILE_FEATURES } from './nn.js';
import { hostRoles } from './netmap.js';
import { isPrivateV4 } from './ranges.js';
import type { DenySpikeFinding, ExfilAppFinding, FileIntelFinding, NetworkAuthFinding, PolicyAnomalyFinding, SmbLateralFinding, TlsAnomalyFinding } from './nethunts.js';

const useColor = process.stdout.isTTY === true && !process.env.NO_COLOR;
export const c = (color: 'green' | 'red' | 'yellow' | 'gray' | 'cyan', s: string): string => (useColor ? styleText(color, s) : s);

// ---------- shared helpers ----------

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(1)} ${units[i]}`;
}

export function formatDuration(ms: number): string {
  const s = Math.round(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

/** Shannon entropy of a string, in bits per character. */
export function entropy(s: string): number {
  if (!s.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let e = 0;
  for (const f of freq.values()) {
    const p = f / s.length;
    e -= p * Math.log2(p);
  }
  return e;
}

/** Naive base-domain: last two labels. Good enough for v1 (shortcut: no PSL). */
export function baseDomain(host: string): string {
  const labels = host.replace(/\.$/, '').toLowerCase().split('.');
  return labels.length <= 2 ? labels.join('.') : labels.slice(-2).join('.');
}

function mean(values: number[]): number {
  return values.reduce((a, b) => a + b, 0) / values.length;
}

function stdev(values: number[]): number {
  if (values.length < 2) return 0;
  const m = mean(values);
  return Math.sqrt(values.reduce((a, b) => a + (b - m) * (b - m), 0) / (values.length - 1));
}

interface HuntOpts {
  limit: number;
  json?: boolean;
}

export function huntHeader(db: DatabaseSync, tenant: string, datasetId: number, title: string, noun = 'events'): void {
  const ds = db.prepare('SELECT label, imported_at, row_count FROM datasets WHERE id = ?').get(datasetId) as Row;
  console.log('');
  console.log(`tenant:   ${tenant}`);
  console.log(`dataset:  ${String(ds.label)}  (imported ${String(ds.imported_at)}, ${Number(ds.row_count)} ${noun})`);
  console.log(c('cyan', `${title}`));
  console.log('');
}

// ---------- beaconing ----------

export interface BeaconFinding {
  src_ip: string;
  dst_ip: string;
  dst_port: number | null;
  conns: number;
  meanIntervalMs: number;
  jitterMs: number;
  cv: number;
  sizeCv: number | null;
  score: number;
}

/**
 * Beaconing detection: for each (src, dst) pair with enough connections,
 * measure how regular the inter-connection intervals are. Malware C2 checks
 * in at near-fixed intervals (low coefficient of variation of the deltas);
 * human browsing is bursty. Score blends interval regularity, payload size
 * regularity, and a connection-count ramp.
 */
export function huntBeaconing(db: DatabaseSync, datasetId: number, opts: { minConns?: number; maxCv?: number; minIntervalMs?: number; limit?: number } = {}): BeaconFinding[] {
  const minConns = Math.max(2, opts.minConns ?? 20);
  const maxCv = opts.maxCv ?? 0.2;
  const minIntervalMs = opts.minIntervalMs ?? 1000; // sub-second "regular" pairs are bulk/script noise, not C2
  const limit = opts.limit ?? 25;
  const pairs = db
    .prepare(
      'SELECT src_ip, dst_ip, dst_port, COUNT(*) AS c FROM events ' +
        'WHERE dataset_id = ? AND ts IS NOT NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL ' +
        'GROUP BY src_ip, dst_ip HAVING COUNT(*) >= ?',
    )
    .all(datasetId, minConns) as Row[];
  const tsStmt = db.prepare('SELECT ts FROM events WHERE dataset_id = ? AND src_ip = ? AND dst_ip = ? AND ts IS NOT NULL ORDER BY ts');
  const sizeStmt = db.prepare(
    'SELECT bytes_sent + bytes_recv AS b FROM events WHERE dataset_id = ? AND src_ip = ? AND dst_ip = ? AND bytes_sent IS NOT NULL AND bytes_recv IS NOT NULL',
  );
  const findings: BeaconFinding[] = [];
  for (const p of pairs) {
    const ts = (tsStmt.all(datasetId, String(p.src_ip), String(p.dst_ip)) as Row[]).map((r) => Number(r.ts));
    if (ts.length < minConns) continue;
    const deltas: number[] = [];
    for (let i = 1; i < ts.length; i++) deltas.push(ts[i] - ts[i - 1]);
    const m = mean(deltas);
    if (m <= 0 || m < minIntervalMs) continue; // all-zero same-ms burst, or too fast to be a check-in
    const sd = stdev(deltas);
    const cv = sd / m;
    if (cv > maxCv) continue;
    let sizeCv: number | null = null;
    const sizes = (sizeStmt.all(datasetId, String(p.src_ip), String(p.dst_ip)) as Row[]).map((r) => Number(r.b));
    if (sizes.length >= minConns) {
      const sm = mean(sizes);
      if (sm > 0) sizeCv = stdev(sizes) / sm;
    }
    const intervalReg = 1 - Math.min(1, cv);
    const sizeReg = sizeCv === null ? 0.5 : 1 - Math.min(1, sizeCv);
    const score = Math.round((0.7 * intervalReg + 0.3 * sizeReg) * Math.min(1, ts.length / 40) * 100);
    findings.push({ src_ip: String(p.src_ip), dst_ip: String(p.dst_ip), dst_port: p.dst_port === null ? null : Number(p.dst_port), conns: ts.length, meanIntervalMs: Math.round(m), jitterMs: Math.round(sd), cv, sizeCv, score });
  }
  findings.sort((a, b) => b.score - a.score);
  return findings.slice(0, limit);
}

export function renderBeaconing(f: BeaconFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`beaconing candidates: ${f.length}${f.length ? '  (score = interval regularity + size regularity + conn count)' : ''}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 40 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.src_ip} -> ${x.dst_ip}${x.dst_port ? `:${x.dst_port}` : ''}`);
    console.log(`     ${x.conns} conns | mean every ${formatDuration(x.meanIntervalMs)} (jitter ${formatDuration(x.jitterMs)}, cv ${x.cv.toFixed(3)})${x.sizeCv !== null ? ` | size cv ${x.sizeCv.toFixed(3)}` : ''}`);
  }
}

// ---------- long connections ----------

export interface LongConnFinding {
  src_ip: string;
  dst_ip: string;
  dst_port: number | null;
  proto: string | null;
  durationMs: number;
  bytesSent: number | null;
  bytesRecv: number | null;
}

export function huntLongConns(db: DatabaseSync, datasetId: number, opts: { minDurationMs?: number; limit?: number } = {}): LongConnFinding[] {
  const min = opts.minDurationMs ?? 3600 * 1000;
  const rows = db
    .prepare(
      'SELECT src_ip, dst_ip, dst_port, proto, duration_ms, bytes_sent, bytes_recv FROM events ' +
        'WHERE dataset_id = ? AND duration_ms >= ? ORDER BY duration_ms DESC LIMIT ?',
    )
    .all(datasetId, min, opts.limit ?? 50) as Row[];
  return rows.map((r) => ({
    src_ip: String(r.src_ip ?? '?'),
    dst_ip: String(r.dst_ip ?? '?'),
    dst_port: r.dst_port === null || r.dst_port === undefined ? null : Number(r.dst_port),
    proto: r.proto === null || r.proto === undefined ? null : String(r.proto),
    durationMs: Number(r.duration_ms),
    bytesSent: r.bytes_sent === null || r.bytes_sent === undefined ? null : Number(r.bytes_sent),
    bytesRecv: r.bytes_recv === null || r.bytes_recv === undefined ? null : Number(r.bytes_recv),
  }));
}

export function renderLongConns(f: LongConnFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`long connections: ${f.length}\n`);
  for (const x of f) {
    console.log(`${c('yellow', formatDuration(x.durationMs).padEnd(10))}  ${x.src_ip} -> ${x.dst_ip}${x.dst_port ? `:${x.dst_port}` : ''} ${c('gray', `${x.proto ?? ''}  sent ${x.bytesSent !== null ? formatBytes(x.bytesSent) : '-'}  recv ${x.bytesRecv !== null ? formatBytes(x.bytesRecv) : '-'}`)}`);
  }
}

// ---------- volume outliers ----------

export interface VolumeFinding {
  ip: string;
  bytes: number;
  conns: number;
  medianRatio: number;
}

/**
 * Volume outliers: total transferred bytes per host (src or dst side), ranked
 * against the median. A host moving 100x the median traffic is exfil,
 * staging, or policy violation - all worth a look.
 */
export function huntVolume(db: DatabaseSync, datasetId: number, opts: { by?: 'src' | 'dst'; limit?: number } = {}): VolumeFinding[] {
  const col = opts.by === 'dst' ? 'dst_ip' : 'src_ip';
  const rows = db
    .prepare(
      `SELECT ${col} AS ip, SUM(COALESCE(bytes_sent, 0) + COALESCE(bytes_recv, 0)) AS bytes, COUNT(*) AS conns
       FROM events WHERE dataset_id = ? AND ${col} IS NOT NULL GROUP BY ${col} ORDER BY bytes DESC`,
    )
    .all(datasetId) as Row[];
  const totals = rows.map((r) => Number(r.bytes)).sort((a, b) => a - b);
  const median = totals.length ? totals[Math.floor(totals.length / 2)] : 0;
  return rows.slice(0, opts.limit ?? 20).map((r) => ({
    ip: String(r.ip),
    bytes: Number(r.bytes),
    conns: Number(r.conns),
    // median 0 (e.g. deny-heavy firewalls) -> Infinity for any traffic at all
    medianRatio: median > 0 ? Number(r.bytes) / median : Number(r.bytes) > 0 ? Infinity : 0,
  }));
}

export function renderVolume(f: VolumeFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`top hosts by transferred bytes: ${f.length}\n`);
  for (const x of f) {
    const flag = x.medianRatio >= 10 ? c('red', '!!') : x.medianRatio >= 3 ? c('yellow', '! ') : '  ';
    const ratio = x.medianRatio === Infinity ? 'infinity x median' : `${x.medianRatio.toFixed(1)}x median`;
    console.log(`${flag} ${x.ip.padEnd(18)} ${formatBytes(x.bytes).padStart(12)}  ${c('gray', `${x.conns} conns, ${ratio}`)}`);
  }
}

// ---------- exfil by direction (T1041/T1048) ----------

export interface ExfilFinding {
  src_ip: string;
  dst_ip: string;
  sent: number;
  recv: number;
  conns: number;
  ratio: number;
  score: number;
  detail: string;
}

/** Exfil by direction (T1041/T1048): an internal host pushing far more up to an external dst than it gets back - legit traffic is download-dominated. */
export function huntExfil(db: DatabaseSync, datasetId: number, opts: { limit?: number; minSent?: number; minRatio?: number; minConns?: number } = {}): ExfilFinding[] {
  const limit = opts.limit ?? 25;
  const minSent = opts.minSent ?? 5_000_000;
  const minRatio = opts.minRatio ?? 5;
  const minConns = opts.minConns ?? 3;
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, COUNT(*) AS conns, SUM(COALESCE(bytes_sent, 0)) AS sent, SUM(COALESCE(bytes_recv, 0)) AS recv
       FROM events
       WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND (bytes_sent IS NOT NULL OR bytes_recv IS NOT NULL)
       GROUP BY src_ip, dst_ip`,
    )
    .all(datasetId) as Row[];
  const findings: ExfilFinding[] = [];
  for (const r of rows) {
    const src = String(r.src_ip);
    const dst = String(r.dst_ip);
    if (!isPrivateV4(src) || isPrivateV4(dst)) continue; // internal -> external only
    const conns = Number(r.conns);
    const sent = Number(r.sent);
    const recv = Number(r.recv);
    if (conns < minConns || sent < minSent) continue;
    const ratio = recv > 0 ? sent / recv : Infinity;
    if (ratio < minRatio) continue;
    const score = Math.min(90, 60 + (sent >= 50_000_000 ? 10 : 0) + (ratio >= 20 ? 10 : 0) + (recv === 0 ? 10 : 0));
    findings.push({
      src_ip: src,
      dst_ip: dst,
      sent,
      recv,
      conns,
      ratio: recv > 0 ? Math.round(ratio * 10) / 10 : Infinity,
      score,
      detail: `sent ${(sent / 1_000_000).toFixed(1)} MB to external host receiving ${(recv / 1_000_000).toFixed(1)} MB back (${recv > 0 ? `${ratio.toFixed(1)}:1` : 'one-way'}) across ${conns} conns - upload-dominant outbound flow (T1041)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.sent - a.sent);
  return findings.slice(0, limit);
}

export function renderExfil(findings: ExfilFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no exfil-direction candidates');
  console.log(`exfil-direction candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.src_ip.padEnd(16)} -> ${f.dst_ip.padEnd(16)} ${String(f.conns).padStart(5)} conns`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

// ---------- fft beacons ----------

export interface FftBeaconFinding {
  src_ip: string;
  dst_ip: string;
  dst_host?: string;
  dst_port: number | null;
  conns: number;
  spanMs: number;
  periodMs: number;
  peakRatio: number;
  score: number;
}

/**
 * FFT beaconing (Hoelzer's "old data, new tricks"): bin each (src,dst) pair's
 * connection timestamps into a fixed-width time series and run a discrete
 * Fourier transform over it. A machine checking in on a schedule spikes one
 * frequency bin even when its jitter is too high for interval-CV detection.
 * Bin 0 (DC) is ignored - it is an artifact on real-valued input.
 * Groups by the L7 target (dst_host = HTTP Host / TLS SNI / DNS query) when
 * present, so CDN-fronted beacons that rotate IPs stay one logical endpoint
 * (Brenton FQDN beacons), and sweeps two bin resolutions per pair.
 * httpGet200 restricts the series to HTTP GET requests that returned 200.
 */
export function huntFftBeacons(db: DatabaseSync, datasetId: number, opts: { minConns?: number; minPeakRatio?: number; limit?: number; httpGet200?: boolean } = {}): FftBeaconFinding[] {
  const minConns = Math.max(16, opts.minConns ?? 60);
  const minPeakRatio = opts.minPeakRatio ?? 3;
  const limit = opts.limit ?? 25;
  const targetExpr = "COALESCE(NULLIF(LOWER(dst_host), ''), dst_ip)";
  const httpFilter = opts.httpGet200 ? " AND LOWER(method) = 'get' AND status = 200" : '';
  const pairs = db
    .prepare(
      `SELECT src_ip, ${targetExpr} AS target, COUNT(*) AS c, MIN(ts) AS lo, MAX(ts) AS hi, ` +
        'MAX(dst_ip) AS dst_ip, MAX(dst_port) AS dst_port, MAX(dst_host) AS any_host FROM events ' +
        'WHERE dataset_id = ? AND ts IS NOT NULL AND src_ip IS NOT NULL AND (dst_ip IS NOT NULL OR dst_host IS NOT NULL) ' +
        httpFilter +
        ' GROUP BY src_ip, target HAVING COUNT(*) >= ?',
    )
    .all(datasetId, minConns) as Row[];
  const tsStmt = db.prepare(`SELECT ts FROM events WHERE dataset_id = ? AND src_ip = ? AND ${targetExpr} = ? AND ts IS NOT NULL${httpFilter} ORDER BY ts`);
  const findings: FftBeaconFinding[] = [];
  for (const p of pairs) {
    const conns = Number(p.c);
    const spanMs = Number(p.hi) - Number(p.lo);
    if (spanMs <= 0) continue;
    const target = String(p.target);
    const host = p.any_host !== null && p.any_host !== undefined && String(p.any_host).toLowerCase() === target ? target : undefined;
    const ts = (tsStmt.all(datasetId, String(p.src_ip), target) as Row[]).map((r) => Number(r.ts));
    // sweep two resolutions: ~2 and ~4 bins per connection, coarse keeps jittered
    // arrivals together, fine separates close frequencies
    const candidates: number[] = [];
    for (const mult of [2, 4]) {
      const b = Math.max(16, Math.min(1024, nextPow2(conns * mult)));
      if (!candidates.includes(b)) candidates.push(b);
    }
    let best: { peakRatio: number; periodMs: number } | null = null;
    for (const bins of candidates) {
      const binMs = spanMs / bins;
      const signal = new Array<number>(bins).fill(0);
      for (const t of ts) signal[Math.min(bins - 1, Math.floor((t - Number(p.lo)) / binMs))]++;
      const mags = fftMagnitudes(signal);
      // skip bin 0 (DC) and bin 1 (single whole-span cycle = trend, not a beacon)
      const body = mags.slice(2, mags.length - 1); // last bin is Nyquist mirror
      const floor = median(body);
      if (floor <= 0) continue;
      let peakBin = 2;
      let peak = mags[2];
      for (let k = 3; k < mags.length - 1; k++) {
        if (mags[k] > peak) {
          peak = mags[k];
          peakBin = k;
        }
      }
      const peakRatio = peak / floor;
      if (peakRatio < minPeakRatio) continue;
      // a real schedule repeats several times over the window; a 1-2 bin period
      // against the whole span is a burst artifact
      const periodMs = spanMs / peakBin;
      if (peakBin < 2 || spanMs / periodMs < 3) continue;
      if (!best || peakRatio > best.peakRatio) best = { peakRatio, periodMs };
    }
    if (!best) continue;
    const { peakRatio, periodMs } = best;
    const score = Math.round(Math.min(1, Math.log2(peakRatio) / Math.log2(20)) * 60 + Math.min(1, conns / 120) * 40);
    findings.push({
      src_ip: String(p.src_ip),
      dst_ip: p.dst_ip === null || p.dst_ip === undefined ? target : String(p.dst_ip),
      ...(host ? { dst_host: host } : {}),
      dst_port: p.dst_port === null || p.dst_port === undefined ? null : Number(p.dst_port),
      conns,
      spanMs,
      periodMs: Math.round(periodMs),
      peakRatio: Math.round(peakRatio * 10) / 10,
      score,
    });
  }
  findings.sort((a, b) => b.score - a.score);
  return findings.slice(0, limit);
}

function median(values: number[]): number {
  if (!values.length) return 0;
  const s = [...values].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

export function renderFftBeacons(f: FftBeaconFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`fft beacon candidates: ${f.length}  (spectral peak vs noise floor; catches jitter the interval-cv hunt misses)\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 40 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    const target = x.dst_host ? `${x.dst_host} (${x.dst_ip})` : x.dst_ip;
    console.log(`${sev}  ${x.src_ip} -> ${target}${x.dst_port ? `:${x.dst_port}` : ''}`);
    console.log(`     ${x.conns} conns over ${formatDuration(x.spanMs)} | repeating every ${formatDuration(x.periodMs)} | peak ${x.peakRatio}x noise floor`);
  }
}

// ---------- dns clustering ----------

export interface DnsClusterFinding {
  cluster: number;
  size: number;
  meanEntropy: number;
  meanMaxLabel: number;
  meanDigitRatio: number;
  meanRarity: number;
  weirdness: number;
  samples: string[];
}

export interface DnsClusterResult {
  uniqueQnames: number;
  clustered: number;
  noise: number;
  clusters: DnsClusterFinding[];
  outliers: { qname: string; rarity: number; entropy: number }[];
  scatter: { q: string; x: number; y: number; c: number }[]; // pca projection for the dashboard
}

/**
 * Hoelzer's DBSCAN approach: engineer numeric features per unique DNS query
 * name, density-cluster the population, and let "the weird" fall into its own
 * small clusters (iodine-style tunnels always did in his demos). Noise points
 * are the other place to look. Unsupervised - no labels, no baseline.
 */
export function huntDnsClusters(db: DatabaseSync, datasetId: number, opts: { eps?: number; minPts?: number; maxPoints?: number; limit?: number } = {}): DnsClusterResult {
  const eps = opts.eps ?? 1.1;
  const minPts = opts.minPts ?? 4;
  const maxPoints = opts.maxPoints ?? 20000;
  const limit = opts.limit ?? 25;
  const rows = db
    .prepare('SELECT DISTINCT dst_host AS q FROM events WHERE dataset_id = ? AND dst_host IS NOT NULL')
    .all(datasetId) as Row[];
  const names = rows
    .map((r) => String(r.q).toLowerCase())
    .filter((q) => q.includes('.') && !/^[0-9.]+$/.test(q) && !q.endsWith('.arpa') && !/\.(local|lan|home|internal|intranet)$/.test(q));
  const uniq = [...new Set(names)];
  const result: DnsClusterResult = { uniqueQnames: uniq.length, clustered: 0, noise: 0, clusters: [], outliers: [], scatter: [] };
  if (uniq.length < minPts + 2) return result;
  // sample for the O(n^2) clustering step, deterministic by hash so reruns match
  let pool = uniq;
  if (uniq.length > maxPoints) {
    const stride = uniq.length / maxPoints;
    pool = [];
    for (let i = 0; i < maxPoints; i++) pool.push(uniq[Math.floor(i * stride)]); // deterministic stride sample
  }
  const feats = pool.map(qnameFeatures);
  const vectors = feats.map((f) => [f.length, f.labels, f.maxLabel, f.entropy, f.digitRatio, f.rarity]);
  const { data } = standardize(vectors);
  const labels = dbscan(data, eps, minPts);
  const byCluster = new Map<number, number[]>();
  const noiseIdx: number[] = [];
  labels.forEach((l, i) => {
    if (l >= 0) {
      let a = byCluster.get(l);
      if (!a) byCluster.set(l, (a = []));
      a.push(i);
    } else if (l === -1) noiseIdx.push(i);
  });
  const maxRarity = Math.max(...feats.map((f) => f.rarity), 0.001);
  for (const [cid, idxs] of byCluster) {
    const avg = (pick: (f: (typeof feats)[number]) => number): number => idxs.reduce((a, i) => a + pick(feats[i]), 0) / idxs.length;
    const weirdness = avg((f) => f.rarity / maxRarity) + avg((f) => Math.min(1, f.entropy / 5)) + avg((f) => f.digitRatio);
    result.clusters.push({
      cluster: cid,
      size: idxs.length,
      meanEntropy: avg((f) => f.entropy),
      meanMaxLabel: avg((f) => f.maxLabel),
      meanDigitRatio: avg((f) => f.digitRatio),
      meanRarity: avg((f) => f.rarity),
      weirdness: Math.round(weirdness * 100) / 100,
      samples: idxs.slice(0, 5).map((i) => feats[i].qname),
    });
  }
  result.clusters.sort((a, b) => b.weirdness - a.weirdness);
  result.clusters = result.clusters.slice(0, limit);
  result.outliers = noiseIdx
    .map((i) => ({ qname: feats[i].qname, rarity: feats[i].rarity, entropy: feats[i].entropy }))
    .sort((a, b) => b.rarity + b.entropy / 5 - (a.rarity + a.entropy / 5))
    .slice(0, 15);
  result.noise = noiseIdx.length;
  result.clustered = pool.length - noiseIdx.length;
  const { proj } = pca2(data);
  const scatterCap = 2000;
  result.scatter = proj
    .slice(0, scatterCap)
    .map((p, i) => ({ q: feats[i].qname, x: Math.round(p.x * 100) / 100, y: Math.round(p.y * 100) / 100, c: labels[i] }));
  return result;
}

export function renderDnsClusters(r: DnsClusterResult, o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(r, null, 2));
  console.log(`dns clustering: ${r.uniqueQnames} unique names -> ${r.clusters.length} clusters, ${r.noise} noise outliers${r.uniqueQnames > 20000 ? ' (sampled 20000)' : ''}\n`);
  for (const cl of r.clusters) {
    const sev = cl.weirdness >= 1.5 ? c('red', `cluster ${cl.cluster}`) : cl.weirdness >= 1.0 ? c('yellow', `cluster ${cl.cluster}`) : c('gray', `cluster ${cl.cluster}`);
    console.log(`${sev}  ${cl.size} names | entropy ${cl.meanEntropy.toFixed(2)} | max label ${cl.meanMaxLabel.toFixed(0)} chars | digits ${(cl.meanDigitRatio * 100).toFixed(0)}% | rarity ${cl.meanRarity.toFixed(2)} | weirdness ${cl.weirdness}`);
    console.log(`     e.g. ${cl.samples.join(', ')}`);
  }
  if (r.outliers.length) {
    console.log(`\ntop lone outliers (noise) - each stands alone in feature space:`);
    for (const x of r.outliers) console.log(`  ${x.qname}  ${c('gray', `(entropy ${x.entropy.toFixed(2)}, rarity ${(x.rarity * 100).toFixed(0)}%)`)}`);
  }
}

// ---------- lateral movement ----------

export interface LateralFinding {
  src_ip: string;
  dst_ip: string;
  dst_port: number | null;
  conns: number;
  bytes: number;
  firstSeenMs: number | null;
  crossSubnet: boolean;
  score: number;
}

const LATERAL_PORTS: ReadonlySet<number> = new Set([135, 445, 3389, 5985, 5986]);

function ipv4Prefix(ip: string): string | null {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return null;
  return ip.split('.').slice(0, 3).join('.');
}

/** Workstation-to-workstation spread candidates: directed edges where neither endpoint is a server-role host. */
export function huntLateral(db: DatabaseSync, datasetId: number, opts: { limit?: number; minConns?: number } = {}): LateralFinding[] {
  const limit = opts.limit ?? 25;
  const minConns = opts.minConns ?? 3;
  const roles = hostRoles(db, datasetId);
  const win = db.prepare('SELECT MIN(ts) AS lo, MAX(ts) AS hi FROM events WHERE dataset_id = ?').get(datasetId) as Row;
  const lo = win.lo === null ? null : Number(win.lo);
  const hi = win.hi === null ? null : Number(win.hi);
  const lateFrom = lo !== null && hi !== null ? lo + 0.75 * (hi - lo) : null;
  const edges = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_port, COUNT(*) AS conns, SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)) AS bytes, MIN(ts) AS first
       FROM events
       WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND src_ip <> dst_ip
       GROUP BY src_ip, dst_ip, dst_port`,
    )
    .all(datasetId) as Row[];
  const findings: LateralFinding[] = [];
  for (const e of edges) {
    if (Number(e.conns) < minConns) continue;
    const src = String(e.src_ip);
    const dst = String(e.dst_ip);
    if (roles.get(src) === 'server' || roles.get(dst) === 'server') continue;
    const srcRole = roles.get(src) ?? 'unknown';
    const dstRole = roles.get(dst) ?? 'unknown';
    const port = e.dst_port === null ? null : Number(e.dst_port);
    const pre = ipv4Prefix(src);
    const post = ipv4Prefix(dst);
    const crossSubnet = pre !== null && post !== null && pre !== post;
    let score = srcRole === 'client' && dstRole === 'client' ? 40 : 25;
    if (port !== null && LATERAL_PORTS.has(port)) score += 15;
    if (crossSubnet) score += 15;
    if (lateFrom !== null && e.first !== null && Number(e.first) >= lateFrom) score += 10;
    findings.push({
      src_ip: src,
      dst_ip: dst,
      dst_port: port,
      conns: Number(e.conns),
      bytes: Number(e.bytes),
      firstSeenMs: e.first === null ? null : Number(e.first),
      crossSubnet,
      score: Math.min(100, score),
    });
  }
  findings.sort((a, b) => b.score - a.score || b.conns - a.conns);
  return findings.slice(0, limit);
}

// ---------- port scans (discovery) ----------

export interface ScanFinding {
  src_ip: string;
  pairs: number;
  ports: number;
  conns: number;
  score: number;
  samples: string[];
  detail: string;
}

/** Port-scan discovery (T1046): one src touching many distinct (host, port) pairs with mostly tiny/empty responses - real traffic fans out with substance. */
export function huntPortScan(db: DatabaseSync, datasetId: number, opts: { limit?: number; minPairs?: number; minPorts?: number; minLowShare?: number } = {}): ScanFinding[] {
  const limit = opts.limit ?? 25;
  const minPairs = opts.minPairs ?? 25;
  const minPorts = opts.minPorts ?? 10;
  const minLowShare = opts.minLowShare ?? 0.6;
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_port, bytes_sent, bytes_recv, COUNT(*) AS n
       FROM events
       WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL
       GROUP BY src_ip, dst_ip, dst_port`,
    )
    .all(datasetId) as Row[];
  const perSrc = new Map<string, { pairs: number; ports: Set<number>; conns: number; low: number; top: Map<string, number> }>();
  for (const r of rows) {
    const src = String(r.src_ip);
    const st = perSrc.get(src) ?? { pairs: 0, ports: new Set<number>(), conns: 0, low: 0, top: new Map<string, number>() };
    const pair = `${r.dst_ip}:${r.dst_port}`;
    st.pairs++;
    st.ports.add(Number(r.dst_port));
    const n = Number(r.n);
    st.conns += n;
    const bytes = (Number(r.bytes_sent) || 0) + (Number(r.bytes_recv) || 0);
    if (bytes < 1024) st.low += n;
    st.top.set(pair, n);
    perSrc.set(src, st);
  }
  const findings: ScanFinding[] = [];
  for (const [src, st] of perSrc) {
    if (st.pairs < minPairs || st.ports.size < minPorts) continue;
    const lowShare = st.low / st.conns;
    if (lowShare < minLowShare) continue;
    const score = Math.min(95, 50 + Math.min(30, Math.floor(st.pairs / 10) * 5) + (lowShare >= 0.9 ? 10 : 0));
    findings.push({
      src_ip: src,
      pairs: st.pairs,
      ports: st.ports.size,
      conns: st.conns,
      score,
      samples: [...st.top.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([p]) => p),
      detail: `${st.pairs} distinct (host, port) pairs across ${st.ports.size} ports, ${Math.round(lowShare * 100)}% tiny/empty responses - host sweep (T1046)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.pairs - a.pairs);
  return findings.slice(0, limit);
}

export function renderPortScan(findings: ScanFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no port-scan candidates');
  console.log(`port-scan candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.src_ip.padEnd(16)} ${String(f.pairs).padStart(4)} pairs, ${String(f.ports).padStart(3)} ports, ${String(f.conns).padStart(5)} conns`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

export function renderDenySpike(findings: DenySpikeFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no deny-spike candidates');
  console.log(`deny-spike candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.src_ip.padEnd(16)} ${String(f.denies).padStart(5)} denies, ${String(f.distinctPorts).padStart(3)} ports`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

export function renderExfilApp(findings: ExfilAppFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no exfil-app candidates');
  console.log(`exfil-app candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.subject.padEnd(40)} ${formatBytes(f.sentBytes).padStart(10)} sent, ${f.flows} flow(s)`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

export function renderNetworkAuth(findings: NetworkAuthFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no network-auth candidates');
  console.log(`network-auth candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.subject.padEnd(38)} ${String(f.fails).padStart(4)} fails, ${f.distinctDsts} dst(s), ${f.apps.join('/')}${f.errorMsg ? `  [${f.errorMsg}]` : ''}`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

export function renderSmbLateral(findings: SmbLateralFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no smb-lateral candidates');
  console.log(`smb-lateral candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.src_ip.padEnd(40)} ${String(f.distinctDsts).padStart(3)} target(s), ${f.adminShareHits} admin-share hit(s)${f.fileActions.length ? ` [${f.fileActions.join(', ')}]` : ''}`);
    console.log(`    targets: ${f.targets.join(', ')}`);
  }
}

export function renderPolicyAnomaly(findings: PolicyAnomalyFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no policy-anomaly candidates');
  console.log(`policy-anomaly candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    const tags = [f.isNew ? 'new' : '', f.isDefault ? 'default' : ''].filter(Boolean).join(', ');
    console.log(`${sev}  ${f.subject.padEnd(36)} ${String(f.hits).padStart(5)} hits, ${formatBytes(f.bytes).padStart(10)}${tags ? `  [${tags}]` : ''}`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

export function renderFileIntel(findings: FileIntelFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no file-intel candidates');
  console.log(`file-intel candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.subject.padEnd(48)} ${String(f.flows).padStart(4)} flow(s)`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

export function renderTlsAnomaly(findings: TlsAnomalyFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no tls-anomaly candidates');
  console.log(`tls-anomaly candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.subject.padEnd(48)} ${f.flags.join('+')} ${String(f.flows).padStart(4)} flow(s)`);
    console.log(`    ${c('gray', f.detail)}`);
  }
}

// ---------- transfer follow-on (payload landed, then first contact) ----------

export interface TransferFinding {
  src_ip: string;
  uri: string;
  bytes_recv: number;
  new_dsts: string[];
  first_dst: string | null;
  delta_ms: number | null;
  score: number;
  detail: string;
}

/** Payload-download follow-on (T1105): an executable/archive HTTP download, then a connection to a host this src never talked to before within the window - dropper or staged movement. */
export function huntTransfer(db: DatabaseSync, datasetId: number, opts: { limit?: number; windowMs?: number; minBytes?: number } = {}): TransferFinding[] {
  const limit = opts.limit ?? 25;
  const windowMs = opts.windowMs ?? 15 * 60_000;
  const minBytes = opts.minBytes ?? 10_000;
  const dls = db
    .prepare(
      `SELECT ts, src_ip, dst_ip, uri, bytes_recv, status
       FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND ts IS NOT NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
         AND bytes_recv IS NOT NULL AND bytes_recv >= ?
       ORDER BY ts`,
    )
    .all(datasetId, minBytes) as Row[];
  const downloads: { ts: number; src: string; dst: string; uri: string; bytes: number; ext: string }[] = [];
  for (const r of dls) {
    const dlPath = String(r.uri).split(/[?#]/)[0];
    const segs = dlPath.split('/').filter((s) => s.length > 0);
    const ext = segs.length ? (/\.[a-z0-9]+$/i.exec(segs[segs.length - 1])?.[0] ?? '').toLowerCase() : '';
    const statusOk = r.status === null || r.status === undefined || (Number(r.status) >= 200 && Number(r.status) < 300);
    if (!statusOk || !DOWNLOAD_EXTS.has(ext)) continue;
    downloads.push({ ts: Number(r.ts), src: String(r.src_ip), dst: String(r.dst_ip), uri: String(r.uri), bytes: Number(r.bytes_recv), ext });
  }
  const findings: TransferFinding[] = [];
  if (downloads.length) {
    // first-ever contact time per (src, dst) - the newness reference for every download
    const firstSeenBySrc = new Map<string, Map<string, number>>();
    // conn rows only: exclude http (uri) and dns (qtype) shaped events
    for (const r of db.prepare(`SELECT ts, src_ip, dst_ip FROM events WHERE dataset_id = ? AND uri IS NULL AND qtype IS NULL AND ts IS NOT NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL ORDER BY ts`).all(datasetId) as Row[]) {
      let perDst = firstSeenBySrc.get(String(r.src_ip));
      if (!perDst) firstSeenBySrc.set(String(r.src_ip), (perDst = new Map()));
      if (!perDst.has(String(r.dst_ip))) perDst.set(String(r.dst_ip), Number(r.ts));
    }
    // cluster each src's downloads that share a window; the cluster anchor is the first download.
    // the download host's own conn row often closes AFTER the http row logs, so cluster dsts are
    // excluded from "new contacts"
    const clusters: { anchor: number; uri: string; bytes: number; src: string; dsts: Set<string> }[] = [];
    for (const d of downloads) {
      const last = clusters[clusters.length - 1];
      if (last && last.src === d.src && d.ts - last.anchor <= windowMs) {
        last.bytes = Math.max(last.bytes, d.bytes);
        last.dsts.add(d.dst);
      } else {
        clusters.push({ anchor: d.ts, uri: d.uri, bytes: d.bytes, src: d.src, dsts: new Set([d.dst]) });
      }
    }
    for (const a of clusters) {
      const perDst = firstSeenBySrc.get(a.src);
      if (!perDst) continue;
      const newDsts: { dst: string; delta: number }[] = [];
      for (const [dst, ts] of perDst) {
        if (a.dsts.has(dst)) continue;
        if (ts >= a.anchor && ts <= a.anchor + windowMs) newDsts.push({ dst, delta: ts - a.anchor });
      }
      if (!newDsts.length) continue;
      newDsts.sort((x, y) => x.delta - y.delta);
      const score = Math.min(90, 65 + (newDsts.length >= 2 ? 10 : 0) + (a.bytes >= 1_000_000 ? 10 : 0));
      findings.push({
        src_ip: a.src,
        uri: a.uri,
        bytes_recv: a.bytes,
        new_dsts: newDsts.map((n) => n.dst),
        first_dst: newDsts[0].dst,
        delta_ms: newDsts[0].delta,
        score,
        detail: `${(a.bytes / 1_000_000).toFixed(1)} MB payload download (${a.uri}) then first-ever contact with ${newDsts.length} new dst${newDsts.length === 1 ? '' : 's'}, first after ${Math.round(newDsts[0].delta / 1000)}s - dropper or staged movement (T1105)`,
      });
    }
  }
  findings.sort((a, b) => b.score - a.score || b.bytes_recv - a.bytes_recv);
  return findings.slice(0, limit);
}

export function renderTransfer(findings: TransferFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no transfer follow-on candidates');
  console.log(`transfer follow-on candidates: ${findings.length}\n`);
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.src_ip.padEnd(16)} ${String(f.bytes_recv).padStart(9)} bytes  ${f.uri}`);
    console.log(`    ${c('gray', f.detail)}`);
    console.log(`    ${c('gray', `new dsts: ${f.new_dsts.slice(0, 5).join(', ')}${f.new_dsts.length > 5 ? `, +${f.new_dsts.length - 5} more` : ''}`)}`);
  }
}

export function renderLateral(findings: LateralFinding[], o: { json?: boolean }): void {
  if (o.json) return void console.log(JSON.stringify(findings, null, 2));
  if (!findings.length) return void console.log('no lateral-movement candidates');
  for (const f of findings) {
    const sev = f.score >= 70 ? c('red', String(f.score).padStart(3)) : f.score >= 40 ? c('yellow', String(f.score).padStart(3)) : c('gray', String(f.score).padStart(3));
    console.log(`${sev}  ${f.src_ip} -> ${f.dst_ip}${f.dst_port ? `:${f.dst_port}` : ''}`);
    const seen = f.firstSeenMs !== null ? new Date(f.firstSeenMs).toISOString().replace('T', ' ').slice(0, 16) : '-';
    console.log(`    ${c('gray', `${f.conns} conns, ${formatBytes(f.bytes)}${f.crossSubnet ? ', cross-subnet' : ''}, first seen ${seen}`)}`);
  }
}

// ---------- dns tunneling / dga ----------

export interface DnsFinding {
  base: string;
  uniqueQnames: number;
  conns: number;
  nxRatio: number;
  txtShare: number;
  maxLabelLen: number;
  avgEntropy: number;
  score: number;
  resolvedIps?: number;
  joinedConns?: number;
}

/**
 * DNS tunneling/DGA detection: per base domain, count unique query names,
 * NXDOMAIN ratio, TXT share, and subdomain label length/entropy. Tunnels
 * (dnscat2, iodine) produce many unique high-entropy labels under one base;
 * DGAs produce mostly-NXDOMAIN hammers across lookalike bases.
 */
export function huntDnsTunnel(db: DatabaseSync, datasetId: number, opts: { minConns?: number; limit?: number; minJoin?: number } = {}): DnsFinding[] {
  const minConns = Math.max(1, opts.minConns ?? 30);
  const limit = opts.limit ?? 25;
  const perQname = db
    .prepare(
      'SELECT dst_host AS q, COUNT(*) AS c, SUM(CASE WHEN rcode = \'NXDOMAIN\' OR rcode = \'3\' THEN 1 ELSE 0 END) AS nx, SUM(CASE WHEN qtype = \'TXT\' THEN 1 ELSE 0 END) AS txt ' +
        'FROM events WHERE dataset_id = ? AND dst_host IS NOT NULL GROUP BY dst_host',
    )
    .iterate(datasetId) as IterableIterator<Row>;
  const bases = new Map<string, { c: number; nx: number; txt: number; u: number; maxLabel: number; entSum: number }>();
  for (const r of perQname) {
    const q = String(r.q).toLowerCase();
    // reverse-lookup zones (PTR) create huge unique-name counts but can't carry tunnel data;
    // IP literals (fortios logs blocked queries as dst_host 0.0.0.0) are not names either
    if (q.endsWith('.arpa') || /^[0-9.]+$/.test(q)) continue;
    const b = baseDomain(q);
    const cnt = Number(r.c);
    let st = bases.get(b);
    if (!st) {
      st = { c: 0, nx: 0, txt: 0, u: 0, maxLabel: 0, entSum: 0 };
      bases.set(b, st);
    }
    st.c += cnt;
    st.nx += Number(r.nx);
    st.txt += Number(r.txt);
    st.u += 1;
    // data-carrying label = everything except the base domain part
    const sub = q.length > b.length ? q.slice(0, q.length - b.length - 1) : '';
    const longest = sub.split('.').reduce((m, l) => Math.max(m, l.length), 0);
    st.maxLabel = Math.max(st.maxLabel, longest);
    st.entSum += entropy(sub) * cnt;
  }
  const out: DnsFinding[] = [];
  for (const [base, st] of bases) {
    if (st.c < minConns) continue;
    const avgEntropy = st.entSum / st.c;
    const nxRatio = st.nx / st.c;
    const txtShare = st.txt / st.c;
    const score = Math.round(
      (0.4 * Math.min(1, st.u / 500) + 0.3 * Math.min(1, avgEntropy / 4) + 0.2 * nxRatio + 0.1 * txtShare) * 100,
    );
    out.push({ base, uniqueQnames: st.u, conns: st.c, nxRatio, txtShare, maxLabelLen: st.maxLabel, avgEntropy, score });
  }
  // resolved-IP join (FP reducer): tunnel-looking queries whose answer IPs receive real conn
  // traffic are confirmed; lookalike noise that never gets a conn stays at the base score
  const answerIps = new Map<string, Set<string>>();
  for (const r of db.prepare('SELECT dst_host AS q, dns_answers AS a FROM events WHERE dataset_id = ? AND dns_answers IS NOT NULL').iterate(datasetId) as IterableIterator<Row>) {
    try {
      const q = String(r.q).toLowerCase();
      if (q.endsWith('.arpa')) continue;
      const b = baseDomain(q);
      const ips = JSON.parse(String(r.a)) as string[];
      const set = answerIps.get(b);
      if (set) for (const ip of ips) set.add(ip);
      else answerIps.set(b, new Set(ips));
    } catch {
      // corrupted answers blob: skip row
    }
  }
  for (const f of out) {
    const set = answerIps.get(f.base);
    if (!set || !set.size) continue;
    f.resolvedIps = set.size;
    const list = [...set].slice(0, 256);
    // placeholders built from list.length only - the IPs themselves are bound parameters
    const marks = new Array<string>(list.length).fill('?').join(',');
    const joined = Number(
      (db.prepare('SELECT COUNT(*) AS c FROM events WHERE dataset_id = ? AND dst_ip IN (' + marks + ') AND (dst_port IS NULL OR dst_port != 53)').get(datasetId, ...list) as Row).c,
    );
    if (joined >= Math.max(1, opts.minJoin ?? 3)) {
      f.joinedConns = joined;
      f.score = Math.min(95, f.score + 20);
    }
  }
  out.sort((a, b) => b.score - a.score);
  return out.slice(0, limit);
}

export function renderDnsTunnel(f: DnsFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`dns tunneling / dga candidates: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 60 ? c('red', `score ${x.score}`) : x.score >= 35 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    const join = x.joinedConns ? ` | ${x.resolvedIps} resolved ips -> ${x.joinedConns} conns to them` : '';
    console.log(`${sev}  ${x.base}`);
    console.log(`     ${x.conns} queries | ${x.uniqueQnames} unique names | nx ${(x.nxRatio * 100).toFixed(0)}% | max label ${x.maxLabelLen} chars | avg entropy ${x.avgEntropy.toFixed(2)} | txt ${(x.txtShare * 100).toFixed(0)}%${join}`);
  }
}

// ---------- fast-flux (T1568.001) ----------

export interface FastFluxFinding {
  qname: string;
  lookups: number;
  distinctIps: number;
  churn: number;
  score: number;
  detail: string;
}

/** Fast-flux (T1568.001): a name whose A answers churn across many distinct IPs - CDNs keep stable sets, flux networks do not. */
export function huntFastFlux(db: DatabaseSync, datasetId: number, opts: { minLookups?: number; minIps?: number; limit?: number } = {}): FastFluxFinding[] {
  const minLookups = Math.max(2, opts.minLookups ?? 5);
  const minIps = opts.minIps ?? 4;
  const rows = db
    .prepare("SELECT dst_host AS q, dns_answers AS a FROM events WHERE dataset_id = ? AND dns_answers IS NOT NULL AND qtype = 'A' ORDER BY ts")
    .all(datasetId) as Row[];
  const perQ = new Map<string, Set<string>[]>()
  for (const r of rows) {
    let ips: string[];
    try {
      ips = JSON.parse(String(r.a)) as string[];
    } catch {
      continue; // corrupted answers blob
    }
    const q = String(r.q).toLowerCase();
    if (q.endsWith('.arpa')) continue;
    const list = perQ.get(q);
    if (list) list.push(new Set(ips));
    else perQ.set(q, [new Set(ips)]);
  }
  const out: FastFluxFinding[] = [];
  for (const [qname, sets] of perQ) {
    if (sets.length < minLookups) continue;
    const all = new Set<string>();
    for (const s of sets) for (const ip of s) all.add(ip);
    if (all.size < minIps) continue;
    // churn: answer sets of the first half of lookups vs the second half
    const half = Math.floor(sets.length / 2);
    const early = new Set<string>();
    const late = new Set<string>();
    sets.forEach((s, i) => {
      const target = i < half ? early : late;
      for (const ip of s) target.add(ip);
    });
    let shared = 0;
    for (const ip of early) if (late.has(ip)) shared++;
    const churn = early.size ? 1 - shared / early.size : 0;
    if (churn < 0.5) continue; // stable answer sets are CDN behavior, not flux
    const score = Math.min(85, 50 + (all.size >= 8 ? 15 : 0) + (sets.length >= 20 ? 10 : 0) + (churn >= 0.9 ? 10 : 0));
    out.push({
      qname,
      lookups: sets.length,
      distinctIps: all.size,
      churn,
      score,
      detail: `fast-flux infrastructure: ${all.size} distinct IPs across ${sets.length} lookups, answer sets churn ${(churn * 100).toFixed(0)}% (T1568.001)`,
    });
  }
  out.sort((a, b) => b.score - a.score || a.qname.localeCompare(b.qname));
  return out.slice(0, opts.limit ?? 25);
}

export function renderFastFlux(f: FastFluxFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`fast-flux domains: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', String(x.score)) : x.score >= 50 ? c('yellow', String(x.score)) : c('gray', String(x.score));
    console.log(`${sev}  ${x.qname}`);
    console.log(`    ${c('gray', x.detail)}`);
  }
}

// ---------- web anomalies ----------

export interface WebFinding {
  kind: '404-burst' | 'suspicious-ua' | 'exploit-pattern' | 'download-uri' | 'rare-ua' | 'http-c2' | 'webshell';
  src_ip: string;
  dst_ip: string | null;
  conns: number;
  score: number;
  samples: string[];
  detail: string;
}

const TOOL_UA_RE = /(curl|wget|python|go-http-client|java\/|libwww|okhttp|scrapy|masscan|nmap|nikto|dirbuster|gobuster|sqlmap|wfuzz|ffuf|nessus|zgrab|fuzzer)/i;
const BROWSER_UA_RE = /(mozilla|chrome|safari|firefox|edge|opera|msie)/i;
const DOWNLOAD_EXTS = new Set(['.exe', '.msi', '.dll', '.ps1', '.bat', '.vbs', '.js', '.jar', '.hta', '.scr', '.com', '.apk', '.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.iso', '.img', '.dmg', '.pkg', '.deb', '.rpm', '.msix', '.appx']);
const EXPLOIT_PATTERNS: { tag: string; re: RegExp }[] = [
  { tag: 'path-traversal', re: /\.\.[\\/]|%2e%2e/i },
  { tag: 'sensitive-file', re: /etc\/passwd|proc\/self|win\.ini|boot\.ini/i },
  { tag: 'cmd-injection', re: /[?&](?:cmd|exec|command)=|[?&=](?:whoami|uname|powershell)(?:\b|&|$)|%3b\s*(?:id|cat)\b/i },
  { tag: 'jndi-lookup', re: /\$\{jndi:/i },
  { tag: 'xss-probe', re: /<script|%3cscript/i },
  { tag: 'sqli-probe', re: /union(?:\s|\+|%20)+select|%20or%201%3d1|'\s*or\s*'1'\s*=\s*'1/i },
];

// paths where shells get dropped or invoked: writable content dirs, command-ish endpoints, or a web-script file with a long name
const SHELL_PATH_RE = /\/(?:uploads?|tmp|temp|test|files|attachments|media|assets|img|data|cache|bin|cmd|debug|console|api)\/|\/[\w-]{6,}\.(?:php|jsp|jspx|asp|aspx|ashx|ascx|cgi|pl)(?:$|[?/])/i;

interface HttpGroup {
  src: string;
  dst: string | null;
  uri: string;
  status: number | null;
  ua: string | null;
  n: number;
}

function httpGroups(db: DatabaseSync, datasetId: number): HttpGroup[] {
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, uri, status, user_agent, COUNT(*) AS n
       FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND src_ip IS NOT NULL
       GROUP BY src_ip, dst_ip, uri, status, user_agent`,
    )
    .all(datasetId) as { src_ip: string; dst_ip: string | null; uri: string; status: number | null; user_agent: string | null; n: number }[];
  return rows.map((r) => ({ src: r.src_ip, dst: r.dst_ip, uri: r.uri, status: r.status === null ? null : Number(r.status), ua: r.user_agent, n: Number(r.n) }));
}

/** HTTP-layer abuse and transfer signals: path scanning (404 bursts), tooling and rare user-agents, exploit patterns, executable/archive downloads, and regular-interval check-ins (http C2, T1071.001). */
export function huntWeb(db: DatabaseSync, datasetId: number, opts: { limit?: number; min404?: number } = {}): WebFinding[] {
  const limit = opts.limit ?? 25;
  const min404 = opts.min404 ?? 20;
  const groups = httpGroups(db, datasetId);
  // a dataset that never carries user-agents says nothing about tooling - only flag empty UA when real ones exist to contrast with
  const hasRealUa = groups.some((g) => g.ua !== null && g.ua !== '');
  const findings: WebFinding[] = [];

  const notFound = new Map<string, { conns: number; uris: Set<string> }>();
  const uas = new Map<string, { src: string; ua: string | null; conns: number; uris: Set<string> }>();
  const exploits = new Map<string, { src: string; dst: string | null; tag: string; conns: number; uris: Set<string> }>();
  const downloads = new Map<string, { src: string; dst: string | null; conns: number; uris: Set<string>; exts: Set<string>; best: number }>();
  const uaStats = new Map<string, { total: number; srcs: Map<string, { n: number; uris: Set<string> }> }>();
  const browserSrcs = new Set<string>();
  for (const g of groups) {
    if (g.status === 404) {
      const st = notFound.get(g.src) ?? { conns: 0, uris: new Set<string>() };
      st.conns += g.n;
      st.uris.add(g.uri);
      notFound.set(g.src, st);
    }
    const uaFlag = g.ua === null || g.ua === ''
      ? hasRealUa
      : TOOL_UA_RE.test(g.ua) && !BROWSER_UA_RE.test(g.ua);
    if (uaFlag) {
      const key = `${g.src}|${g.ua ?? ''}`;
      const st = uas.get(key) ?? { src: g.src, ua: g.ua, conns: 0, uris: new Set<string>() };
      st.conns += g.n;
      st.uris.add(g.uri);
      uas.set(key, st);
    }
    for (const p of EXPLOIT_PATTERNS) {
      if (!p.re.test(g.uri)) continue;
      const key = `${g.src}|${g.dst}|${p.tag}`;
      const st = exploits.get(key) ?? { src: g.src, dst: g.dst, tag: p.tag, conns: 0, uris: new Set<string>() };
      st.conns += g.n;
      st.uris.add(g.uri);
      exploits.set(key, st);
    }
    // executable/archive transfer (T1105-style ingress): score by path depth (root-level = classic payload drop) and agent
    const dlPath = g.uri.split(/[?#]/)[0];
    const dlSegs = dlPath.split('/').filter((s) => s.length > 0);
    const dlExt = dlSegs.length ? (/\.[a-z0-9]+$/i.exec(dlSegs[dlSegs.length - 1])?.[0] ?? '').toLowerCase() : '';
    if (dlExt && DOWNLOAD_EXTS.has(dlExt) && (g.status === null || (g.status >= 200 && g.status < 300))) {
      const score = Math.min(90, 60 + (dlSegs.length <= 1 ? 20 : 0) + (uaFlag ? 10 : 0));
      const key = `${g.src}|${g.dst ?? ''}`;
      const st = downloads.get(key) ?? { src: g.src, dst: g.dst, conns: 0, uris: new Set<string>(), exts: new Set<string>(), best: 0 };
      st.conns += g.n;
      st.uris.add(g.uri);
      st.exts.add(dlExt);
      st.best = Math.max(st.best, score);
      downloads.set(key, st);
    }
    if (g.ua !== null && g.ua !== '') {
      const st = uaStats.get(g.ua) ?? { total: 0, srcs: new Map<string, { n: number; uris: Set<string> }> };
      st.total += g.n;
      const one = st.srcs.get(g.src) ?? { n: 0, uris: new Set<string>() };
      one.n += g.n;
      one.uris.add(g.uri);
      st.srcs.set(g.src, one);
      uaStats.set(g.ua, st);
      if (BROWSER_UA_RE.test(g.ua)) browserSrcs.add(g.src);
    }
  }

  for (const [src, st] of notFound) {
    if (st.conns < min404) continue;
    findings.push({
      kind: '404-burst',
      src_ip: src,
      dst_ip: null,
      conns: st.conns,
      score: Math.min(90, 55 + Math.floor((st.conns - min404) / 20) * 5),
      samples: [...st.uris].slice(0, 3),
      detail: `${st.conns} requests returned 404 - scanning for paths`,
    });
  }
  for (const st of uas.values()) {
    findings.push({
      kind: 'suspicious-ua',
      src_ip: st.src,
      dst_ip: null,
      conns: st.conns,
      score: 50,
      samples: [...st.uris].slice(0, 3),
      detail: st.ua === null || st.ua === '' ? `${st.conns} requests with no user-agent` : `${st.conns} requests with tooling user-agent '${st.ua}'`,
    });
  }
  for (const st of exploits.values()) {
    findings.push({
      kind: 'exploit-pattern',
      src_ip: st.src,
      dst_ip: st.dst,
      conns: st.conns,
      score: 90,
      samples: [...st.uris].slice(0, 3),
      detail: `uri matches ${st.tag} pattern`,
    });
  }
  for (const st of downloads.values()) {
    findings.push({
      kind: 'download-uri',
      src_ip: st.src,
      dst_ip: st.dst,
      conns: st.conns,
      score: st.best,
      samples: [...st.uris].slice(0, 3),
      detail: `${st.conns} executable/archive download${st.conns === 1 ? '' : 's'} (${[...st.exts].sort().join(', ')})`,
    });
  }
  for (const [ua, st] of uaStats) {
    if (st.srcs.size !== 1 || st.total < 2) continue; // one-offs are noise; shared agents are baseline
    if (TOOL_UA_RE.test(ua) || BROWSER_UA_RE.test(ua)) continue; // tooling is suspicious-ua's beat
    const [src, one] = [...st.srcs.entries()][0];
    const contrast = [...browserSrcs].filter((s) => s !== src).length;
    if (contrast < 3) continue;
    findings.push({
      kind: 'rare-ua',
      src_ip: src,
      dst_ip: null,
      conns: one.n,
      score: 45,
      samples: [...one.uris].slice(0, 3),
      detail: `user-agent '${ua}' seen only from this host (${st.total} reqs) - ${contrast} other hosts use standard browsers`,
    });
  }

  // regular-interval check-ins (T1071.001): same src/dst/uri repeating on a metronome - the http layer of huntBeaconing
  const beaconGroups = new Map<string, { src: string; dst: string; uri: string; n: number; tss: number[]; uas: Set<string> }>();
  const beaconRows = db
    .prepare(
      `SELECT src_ip, dst_ip, uri, user_agent, ts FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND ts IS NOT NULL
       ORDER BY ts`,
    )
    .all(datasetId) as { src_ip: string; dst_ip: string; uri: string; user_agent: string | null; ts: number }[];
  for (const r of beaconRows) {
    const key = `${r.src_ip}|${r.dst_ip}|${r.uri}`;
    const st = beaconGroups.get(key) ?? { src: r.src_ip, dst: r.dst_ip, uri: r.uri, n: 0, tss: [], uas: new Set<string>() };
    st.n++;
    if (r.user_agent) st.uas.add(r.user_agent);
    st.tss.push(Number(r.ts));
    beaconGroups.set(key, st);
  }
  for (const st of beaconGroups.values()) {
    if (st.n < 20) continue; // regularity is meaningless on short series
    const deltas: number[] = [];
    for (let i = 1; i < st.tss.length; i++) deltas.push(st.tss[i] - st.tss[i - 1]);
    const mean = deltas.reduce((a, d) => a + d, 0) / deltas.length;
    if (mean <= 0) continue;
    const median = [...deltas].sort((a, b) => a - b)[Math.floor(deltas.length / 2)];
    if (median < 5_000) continue; // same-second bursts are scanning, not check-ins
    const sd = Math.sqrt(deltas.reduce((a, d) => a + (d - mean) ** 2, 0) / deltas.length);
    const cv = sd / mean;
    if (cv > 0.5) continue; // human browsing, not a timer
    const score = Math.min(90, 70 + (cv <= 0.2 ? 15 : 0) + (st.n >= 50 ? 5 : 0));
    findings.push({
      kind: 'http-c2',
      src_ip: st.src,
      dst_ip: st.dst,
      conns: st.n,
      score,
      samples: [st.uri],
      detail: `${st.n} check-ins every ~${Math.round(median / 1000)}s (jitter CV ${cv.toFixed(2)})${st.uas.size <= 2 ? ', constant user-agent' : ''}`,
    });
  }

  // web shells (T1505.003): few clients POSTing small bodies to a web-script path no browser ever GETs - the dropped file answering commands
  const shellGroups = new Map<string, { dst: string; path: string; uri: string; postN: number; gets: number; srcs: Set<string>; reqBytes: number[] }>();
  const shellRows = db
    .prepare(
      `SELECT src_ip, dst_ip, uri, method, bytes_sent FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND dst_ip IS NOT NULL AND method IS NOT NULL AND status = 200`,
    )
    .all(datasetId) as { src_ip: string; dst_ip: string; uri: string; method: string; bytes_sent: number | null }[];
  for (const r of shellRows) {
    const path = r.uri.split(/[?#]/)[0];
    const key = `${r.dst_ip}|${path}`;
    const st = shellGroups.get(key) ?? { dst: r.dst_ip, path, uri: r.uri, postN: 0, gets: 0, srcs: new Set<string>(), reqBytes: [] };
    if (r.method.toUpperCase() === 'POST') {
      st.postN++;
      st.srcs.add(r.src_ip);
      if (r.bytes_sent !== null) st.reqBytes.push(Number(r.bytes_sent));
    } else {
      st.gets++;
    }
    shellGroups.set(key, st);
  }
  for (const st of shellGroups.values()) {
    if (st.postN < 3 || st.gets > 0 || st.srcs.size > 3) continue; // repeated, POST-only (never fetched by a browser), few clients
    const sorted = [...st.reqBytes].sort((a, b) => a - b);
    const medianReq = sorted.length ? sorted[Math.floor(sorted.length / 2)] : 0;
    if (medianReq > 2048) continue; // command strings, not uploads
    const score = Math.min(90, 55 + (SHELL_PATH_RE.test(st.path) ? 15 : 0) + (st.srcs.size === 1 ? 10 : 0) + (isPrivateV4(st.dst) ? 5 : 0) + (st.postN >= 10 ? 10 : 0));
    findings.push({
      kind: 'webshell',
      src_ip: [...st.srcs].sort().join(', '),
      dst_ip: st.dst,
      conns: st.postN,
      score,
      samples: [st.uri],
      detail: `${st.postN} small POSTs (median ${medianReq} B) from ${st.srcs.size} client${st.srcs.size === 1 ? '' : 's'} to a never-fetched path on ${st.dst} - possible web shell (T1505.003)`,
    });
  }

  findings.sort((a, b) => b.score - a.score || b.conns - a.conns || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}

// ---------- web shells (T1505.003) ----------

export function renderWeb(f: WebFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`web anomalies: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.kind.padEnd(16)} ${x.src_ip}${x.dst_ip ? ` -> ${x.dst_ip}` : ''}  ${x.conns} reqs`);
    console.log(`     ${x.detail}`);
    if (x.samples.length) console.log(`     ${c('gray', x.samples.join(' | '))}`);
  }
}

// ---------- Bianco ThreatHunting Project adoptions (research/bianco-hunts.md) ----------
// #7 dynamic-DNS C2, #12 response-size outliers, #1 PCR (pushed-connection-remote)

const DEFAULT_DDNS_SUFFIXES = [
  'hopto.org', 'ddns.net', 'ddns.org', 'no-ip.org', 'noip.me', 'zapto.org', 'myftp.org',
  'servebeer.com', 'duckdns.org', 'afraid.org', 'dynu.com', 'dynv6.net', 'changeip.com',
  'now-dns.com', 'gotdns.ch', 'ddnss.de', 'synology.me', 'myqnapcloud.com',
];

export interface DdnsFinding {
  domain: string;
  subdomains: number;
  conns: number;
  srcs: number;
  txtShare: number;
  score: number;
  detail: string;
}

/** Bianco #7: dynamic-DNS domains queried by few unique internal sources. */
export function huntDdnsC2(db: DatabaseSync, datasetId: number, opts: { limit?: number; minConns?: number; maxSrcs?: number; suffixes?: string[] } = {}): DdnsFinding[] {
  const minConns = Math.max(1, opts.minConns ?? 5);
  const maxSrcs = opts.maxSrcs ?? 3;
  const limit = opts.limit ?? 25;
  const suffixes = (opts.suffixes ?? DEFAULT_DDNS_SUFFIXES).map((s) => s.toLowerCase());
  const rows = db
    .prepare('SELECT dst_host AS q, src_ip, qtype FROM events WHERE dataset_id = ? AND dst_host IS NOT NULL')
    .iterate(datasetId) as IterableIterator<Row>;
  const bases = new Map<string, { c: number; txt: number; srcs: Set<string>; subs: Set<string> }>();
  for (const r of rows) {
    const q = String(r.q).toLowerCase();
    if (q.endsWith('.arpa') || /^[0-9.]+$/.test(q)) continue; // reverse zones / IP literals are not names
    const suffix = suffixes.find((s) => q === s || q.endsWith('.' + s));
    if (!suffix) continue;
    let st = bases.get(suffix);
    if (!st) {
      st = { c: 0, txt: 0, srcs: new Set(), subs: new Set() };
      bases.set(suffix, st);
    }
    st.c += 1;
    if (r.qtype === 'TXT') st.txt += 1;
    if (r.src_ip) st.srcs.add(String(r.src_ip));
    st.subs.add(q);
  }
  const out: DdnsFinding[] = [];
  for (const [domain, st] of bases) {
    if (st.c < minConns || st.srcs.size > maxSrcs) continue; // shared normal domains have many sources
    const txtShare = st.txt / st.c;
    const score = Math.min(90, 55 + (st.srcs.size === 1 ? 15 : 0) + Math.round(txtShare * 10) + (st.c >= 20 ? 10 : 0));
    out.push({
      domain,
      subdomains: st.subs.size,
      conns: st.c,
      srcs: st.srcs.size,
      txtShare,
      score,
      detail: `${st.c} queries for ${st.subs.size} name(s) under dynamic-DNS domain ${domain} from ${st.srcs.size} source(s)${txtShare >= 0.3 ? `, TXT-heavy (${Math.round(txtShare * 100)}%)` : ''} - possible C2 over dynamic DNS (T1071.004)`,
    });
  }
  out.sort((a, b) => b.score - a.score || b.conns - a.conns);
  return out.slice(0, limit);
}

export function renderDdnsC2(f: DdnsFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`dynamic-DNS C2 candidates: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.domain}`);
    console.log(`     ${x.conns} queries | ${x.subdomains} names | ${x.srcs} source(s) | txt ${(x.txtShare * 100).toFixed(0)}%`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

export interface ResponseFinding {
  host: string;
  uri: string;
  form: 'large' | 'error';
  reqs: number;
  srcs: number;
  medianRecv: number;
  score: number;
  detail: string;
}

/** Bianco #12: per-path response-size outliers - big 200s (data dump) and error probing. */
export function huntResponseOutlier(db: DatabaseSync, datasetId: number, opts: { limit?: number; minReqs?: number; bigFactor?: number; minProbe?: number; errFactor?: number } = {}): ResponseFinding[] {
  const limit = opts.limit ?? 25;
  const minReqs = opts.minReqs ?? 10;
  const bigFactor = opts.bigFactor ?? 3;
  const minProbe = opts.minProbe ?? 20;
  const errFactor = opts.errFactor ?? 0.25;
  const rows = db
    .prepare('SELECT dst_host, uri, status, bytes_recv, src_ip FROM events WHERE dataset_id = ? AND uri IS NOT NULL AND dst_host IS NOT NULL')
    .iterate(datasetId) as IterableIterator<Row>;
  // per (host, path): 200-status recv sizes for the large form
  const paths = new Map<string, { host: string; path: string; okRecv: number[]; maxRecv: number; maxUri: string; srcs: Set<string> }>();
  // per (host, src): request count + error share + recv sizes for the error form
  const perSrc = new Map<string, { host: string; src: string; reqs: number; errs: number; recv: number[] }>();
  for (const r of rows) {
    const host = String(r.dst_host);
    const uri = String(r.uri);
    const path = uri.split(/[?#]/)[0];
    const key = `${host} ${path}`;
    let p = paths.get(key);
    if (!p) {
      p = { host, path, okRecv: [], maxRecv: 0, maxUri: uri, srcs: new Set() };
      paths.set(key, p);
    }
    if (r.src_ip) p.srcs.add(String(r.src_ip));
    if (r.status === 200 && typeof r.bytes_recv === 'number') {
      p.okRecv.push(r.bytes_recv);
      if (r.bytes_recv > p.maxRecv) {
        p.maxRecv = r.bytes_recv;
        p.maxUri = uri;
      }
    }
    const skey = `${host}|${String(r.src_ip)}`;
    let s = perSrc.get(skey);
    if (!s) {
      s = { host, src: String(r.src_ip), reqs: 0, errs: 0, recv: [] };
      perSrc.set(skey, s);
    }
    s.reqs += 1;
    if (typeof r.status === 'number' && r.status >= 400) s.errs += 1;
    if (typeof r.bytes_recv === 'number') s.recv.push(r.bytes_recv);
  }
  const out: ResponseFinding[] = [];
  for (const p of paths.values()) {
    if (p.okRecv.length < minReqs) continue;
    const med = median(p.okRecv);
    if (med > 0 && p.maxRecv >= bigFactor * med) {
      const score = Math.min(90, 60 + (p.maxRecv >= bigFactor * 10 * med ? 10 : 0) + (p.maxRecv >= 5_000_000 ? 10 : 0));
      out.push({
        host: p.host,
        uri: p.maxUri,
        form: 'large',
        reqs: p.okRecv.length,
        srcs: p.srcs.size,
        medianRecv: med,
        score,
        detail: `200 response of ${formatBytes(p.maxRecv)} vs ${formatBytes(med)} median for ${p.path} - possible successful injection / data dump (T1190)`,
      });
    }
  }
  const hostMedian = new Map<string, number>();
  for (const p of paths.values()) {
    if (p.okRecv.length >= 5) hostMedian.set(p.host, median(p.okRecv));
  }
  for (const s of perSrc.values()) {
    const hm = hostMedian.get(s.host);
    if (!hm || s.reqs < minProbe) continue;
    const errShare = s.errs / s.reqs;
    const srcMed = median(s.recv);
    if (errShare >= 0.5 && srcMed > 0 && srcMed <= errFactor * hm) {
      const score = Math.min(85, 55 + (errShare >= 0.8 ? 15 : 0) + (s.reqs >= 50 ? 10 : 0));
      out.push({
        host: s.host,
        uri: '-',
        form: 'error',
        reqs: s.reqs,
        srcs: 1,
        medianRecv: srcMed,
        score,
        detail: `${s.reqs} requests from ${s.src} to ${s.host}, ${Math.round(errShare * 100)}% errors, responses far below the ${formatBytes(hm)} site median - error-based probing (T1190)`,
      });
    }
  }
  out.sort((a, b) => b.score - a.score || b.reqs - a.reqs);
  return out.slice(0, limit);
}

export function renderResponseOutlier(f: ResponseFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`response-size outliers: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.form.padEnd(5)} ${x.host}  ${x.reqs} reqs`);
    console.log(`     ${x.form === 'large' ? `${x.uri} - ` : ''}median recv ${formatBytes(x.medianRecv)}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

export interface PcrFinding {
  host: string;
  pcr: number;
  sent: number;
  recv: number;
  conns: number;
  form: 'network' | 'dns';
  score: number;
  detail: string;
}

/** Bianco #1: pushed-connection-remote per host - upload-dominant or DNS-dominant behavior. */
export function huntPcr(db: DatabaseSync, datasetId: number, opts: { limit?: number; minBytes?: number; threshold?: number; minDns?: number; dnsRatio?: number } = {}): PcrFinding[] {
  const limit = opts.limit ?? 25;
  const minBytes = opts.minBytes ?? 1_000_000;
  const threshold = opts.threshold ?? 0.2;
  const minDns = opts.minDns ?? 50;
  const dnsRatio = opts.dnsRatio ?? 5;
  const hosts = new Map<string, { sent: number; recv: number; conns: number; dns: number; flows: number }>();
  const byteRows = db
    .prepare('SELECT src_ip, SUM(bytes_sent) AS s, SUM(bytes_recv) AS r, COUNT(*) AS c FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL AND bytes_sent IS NOT NULL GROUP BY src_ip')
    .iterate(datasetId) as IterableIterator<Row>;
  for (const r of byteRows) {
    hosts.set(String(r.src_ip), { sent: Number(r.s), recv: Number(r.r), conns: Number(r.c), dns: 0, flows: 0 });
  }
  const dnsRows = db
    .prepare('SELECT src_ip, COUNT(*) AS d FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL AND qtype IS NOT NULL GROUP BY src_ip')
    .iterate(datasetId) as IterableIterator<Row>;
  const flowRows = db
    .prepare('SELECT src_ip, COUNT(*) AS f FROM events WHERE dataset_id = ? AND src_ip IS NOT NULL AND qtype IS NULL AND proto IS NOT NULL GROUP BY src_ip')
    .iterate(datasetId) as IterableIterator<Row>;
  for (const r of dnsRows) {
    const h = hosts.get(String(r.src_ip)) ?? { sent: 0, recv: 0, conns: 0, dns: 0, flows: 0 };
    h.dns = Number(r.d);
    hosts.set(String(r.src_ip), h);
  }
  for (const r of flowRows) {
    const h = hosts.get(String(r.src_ip)) ?? { sent: 0, recv: 0, conns: 0, dns: 0, flows: 0 };
    h.flows = Number(r.f);
    hosts.set(String(r.src_ip), h);
  }
  const out: PcrFinding[] = [];
  for (const [host, h] of hosts) {
    const total = h.sent + h.recv;
    if (total >= minBytes) {
      const pcr = (h.sent - h.recv) / total;
      if (pcr >= threshold) {
        const score = Math.min(90, 50 + Math.round(pcr * 30) + (h.sent >= 50_000_000 ? 10 : 0) + (h.recv === 0 ? 10 : 0));
        out.push({
          host,
          pcr,
          sent: h.sent,
          recv: h.recv,
          conns: h.conns,
          form: 'network',
          score,
          detail: `PCR +${pcr.toFixed(2)} across ${h.conns} flows (${formatBytes(h.sent)} out vs ${formatBytes(h.recv)} in) - upload-dominant host (T1041)`,
        });
      }
      continue;
    }
    if (h.dns >= minDns && h.flows > 0 && h.dns >= dnsRatio * h.flows) {
      const pcr = (h.dns - h.flows) / (h.dns + h.flows);
      const score = Math.min(85, 40 + (h.dns >= 100 ? 10 : 0) + (h.flows <= 2 ? 10 : 0) + (pcr >= 0.5 ? 15 : 0));
      out.push({
        host,
        pcr,
        sent: h.sent,
        recv: h.recv,
        conns: h.dns + h.flows,
        form: 'dns',
        score,
        detail: `${h.dns} DNS queries vs ${h.flows} outbound flows - DNS-dominant host, possible exfil over DNS (T1048.003)`,
      });
    }
  }
  out.sort((a, b) => b.score - a.score || b.pcr - a.pcr);
  return out.slice(0, limit);
}

export function renderPcr(f: PcrFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`pushed-connection-remote (PCR) outliers: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.form.padEnd(7)} ${x.host}  PCR ${x.pcr >= 0 ? '+' : ''}${x.pcr.toFixed(2)}`);
    console.log(`     ${x.form === 'network' ? `${formatBytes(x.sent)} out vs ${formatBytes(x.recv)} in` : `${x.conns} events`}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- external remote-services ingress ----------

const REMOTE_PORTS: ReadonlySet<number> = new Set([22, 3389, 5985, 5986, 5900]);

export interface IngressFinding {
  src_ip: string;
  dsts: number;
  conns: number;
  ports: number[];
  bytes: number;
  firstSeenMs: number | null;
  score: number;
  detail: string;
}

/** External remote-services ingress (T1133): outside sources reaching internal SSH/RDP/WinRM/VNC - exposed remote access is the classic way in (Bianco #21, conn-level variant). */
export function huntIngress(db: DatabaseSync, datasetId: number, opts: { limit?: number } = {}): IngressFinding[] {
  const limit = opts.limit ?? 25;
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_port, COUNT(*) AS conns, SUM(COALESCE(bytes_sent,0)+COALESCE(bytes_recv,0)) AS bytes, MIN(ts) AS first
       FROM events
       WHERE dataset_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL
       GROUP BY src_ip, dst_ip, dst_port`,
    )
    .all(datasetId) as Row[];
  const acc = new Map<string, { dsts: Set<string>; conns: number; ports: Set<number>; bytes: number; first: number | null }>();
  for (const e of rows) {
    const port = Number(e.dst_port);
    if (!REMOTE_PORTS.has(port)) continue;
    if (isPrivateV4(String(e.src_ip)) || !isPrivateV4(String(e.dst_ip))) continue; // external -> internal only
    const st = acc.get(String(e.src_ip)) ?? { dsts: new Set<string>(), conns: 0, ports: new Set<number>(), bytes: 0, first: null as number | null };
    st.dsts.add(String(e.dst_ip));
    st.ports.add(port);
    st.conns += Number(e.conns);
    st.bytes += Number(e.bytes);
    if (e.first !== null && (st.first === null || Number(e.first) < st.first)) st.first = Number(e.first);
    acc.set(String(e.src_ip), st);
  }
  const findings: IngressFinding[] = [];
  for (const [src, st] of acc) {
    const ports = [...st.ports].sort((a, b) => a - b);
    const score = Math.min(95, 45 + Math.min(25, 10 * (st.dsts.size - 1)) + (st.ports.has(3389) ? 15 : 5) + (st.conns >= 10 ? 10 : 0));
    findings.push({
      src_ip: src,
      dsts: st.dsts.size,
      conns: st.conns,
      ports,
      bytes: st.bytes,
      firstSeenMs: st.first,
      score,
      detail: `${st.dsts.size} internal host(s) on remote-service port(s) ${ports.join('/')} across ${st.conns} session(s) - exposed remote access from outside (T1133)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.conns - a.conns);
  return findings.slice(0, limit);
}

export function renderIngress(f: IngressFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`external remote-services ingress: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.src_ip}  ${x.dsts} host(s), ${x.conns} session(s)`);
    console.log(`     ports ${x.ports.join('/')} - first seen ${x.firstSeenMs === null ? 'unknown' : new Date(x.firstSeenMs).toISOString()}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- rare URIs (stack counting) ----------

const STATIC_URI_RE = /\.(js|css|png|jpe?g|gif|ico|svg|woff2?|ttf|map)(\?|$)/i;
const SENSITIVE_URI_RE = /admin|config|backup|\.env|\.sql|\.bak|phpmyadmin|xmlrpc|setup|install|actuator|debug|credentials|token|secret|shadow|passwd|id_rsa/i;

export interface RareUriFinding {
  uri: string;
  srcs: number;
  reqs: number;
  sampleSrc: string;
  sensitive: boolean;
  score: number;
  detail: string;
}

/** Rare-URI stack counting (T1190-adjacent): URIs requested at most rareMax times dataset-wide from a single source - one-off probes, forgotten admin endpoints, data drops (Bianco #10). Static assets excluded; exploit-pattern URIs are huntWeb's job. */
export function huntRareUri(db: DatabaseSync, datasetId: number, opts: { limit?: number; rareMax?: number } = {}): RareUriFinding[] {
  const limit = opts.limit ?? 25;
  const rareMax = opts.rareMax ?? 2;
  const groups = httpGroups(db, datasetId);
  const acc = new Map<string, { srcs: Set<string>; reqs: number }>();
  for (const g of groups) {
    if (STATIC_URI_RE.test(g.uri.split(/[?#]/)[0])) continue;
    const st = acc.get(g.uri) ?? { srcs: new Set<string>(), reqs: 0 };
    st.srcs.add(g.src);
    st.reqs += g.n;
    acc.set(g.uri, st);
  }
  const findings: RareUriFinding[] = [];
  for (const [uri, st] of acc) {
    if (st.reqs > rareMax || st.srcs.size > 1) continue;
    const sensitive = SENSITIVE_URI_RE.test(uri);
    const score = Math.min(80, 40 + (st.reqs === 1 ? 10 : 0) + (sensitive ? 15 : 0) + (/[?#]/.test(uri) ? 5 : 0));
    findings.push({
      uri,
      srcs: st.srcs.size,
      reqs: st.reqs,
      sampleSrc: [...st.srcs][0],
      sensitive,
      score,
      detail: `requested ${st.reqs} time(s) dataset-wide from ${st.srcs.size} source(s) - rare endpoint: one-off probe, forgotten admin path, or data drop (T1190)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || a.reqs - b.reqs);
  return findings.slice(0, limit);
}

export function renderRareUri(f: RareUriFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`rare URIs: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.uri}${x.sensitive ? c('yellow', '  [sensitive path]') : ''}`);
    console.log(`     ${x.reqs} request(s) from ${x.sampleSrc}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- per-src DNS noise (DGA-shaped) ----------

export interface DgaFinding {
  src_ip: string;
  queries: number;
  nxDomains: number;
  uniqueQnames: number;
  nxShare: number;
  uniqueShare: number;
  score: number;
  detail: string;
}

/** Per-src DNS hardening: one source asking mostly unique names that mostly fail to resolve is the DGA beacon tell (T1568.002) - also catches failed-resolution scanning and misconfigured churn. Resolver caches make legit traffic repeat names; DGA never does. */
export function huntDga(db: DatabaseSync, datasetId: number, opts: { limit?: number; minQueries?: number; minNxShare?: number; minUniqueShare?: number } = {}): DgaFinding[] {
  const limit = opts.limit ?? 25;
  const minQueries = opts.minQueries ?? 50;
  const minNxShare = opts.minNxShare ?? 0.5;
  const minUniqueShare = opts.minUniqueShare ?? 0.8;
  const rows = db
    .prepare(
      `SELECT src_ip, COUNT(*) AS queries, SUM(CASE WHEN rcode = 'NXDOMAIN' THEN 1 ELSE 0 END) AS nx, COUNT(DISTINCT dst_host) AS uniq
       FROM events
       WHERE dataset_id = ? AND qtype IS NOT NULL AND src_ip IS NOT NULL
       GROUP BY src_ip`,
    )
    .all(datasetId) as Row[];
  const findings: DgaFinding[] = [];
  for (const r of rows) {
    const queries = Number(r.queries);
    if (queries < minQueries) continue;
    const nx = Number(r.nx);
    const uniq = Number(r.uniq);
    const nxShare = nx / queries;
    const uniqueShare = uniq / queries;
    if (nxShare < minNxShare || uniqueShare < minUniqueShare) continue;
    const score = Math.min(90, 45 + Math.round(nxShare * 25) + (queries >= 200 ? 10 : 0) + (uniqueShare >= 0.95 ? 10 : 0));
    findings.push({
      src_ip: String(r.src_ip),
      queries,
      nxDomains: nx,
      uniqueQnames: uniq,
      nxShare,
      uniqueShare,
      score,
      detail: `${queries} queries, ${nx} NXDOMAIN (${Math.round(nxShare * 100)}%), ${uniq} unique names - one source churning mostly-unique failing lookups: DGA beacon or failed-resolution scan (T1568.002)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.queries - a.queries);
  return findings.slice(0, limit);
}

export function renderDga(f: DgaFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`per-src DNS noise (DGA-shaped): ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.src_ip}  ${x.queries} queries, ${x.nxDomains} NXDOMAIN`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- HTTP auth brute / spray ----------

export interface AuthBruteFinding {
  src: string;
  host: string;
  failures: number;
  successes: number;
  total: number;
  share: number;
  score: number;
  detail: string;
}

/** HTTP auth brute/spraying (T1110): one source getting mostly 401/403 from one server - password spraying and credential-stuffing look like failure floods with few or no successes; real users fail occasionally and succeed. */
export function huntAuthBrute(db: DatabaseSync, datasetId: number, opts: { limit?: number; minFailures?: number; minShare?: number } = {}): AuthBruteFinding[] {
  const limit = opts.limit ?? 25;
  const minFailures = opts.minFailures ?? 15;
  const minShare = opts.minShare ?? 0.5;
  const rows = db
    .prepare(
      `SELECT src_ip, dst_host, COUNT(*) AS total,
              SUM(CASE WHEN status IN (401, 403) THEN 1 ELSE 0 END) AS failures,
              SUM(CASE WHEN status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS successes
       FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND src_ip IS NOT NULL AND dst_host IS NOT NULL
       GROUP BY src_ip, dst_host`,
    )
    .all(datasetId) as Row[];
  const findings: AuthBruteFinding[] = [];
  for (const r of rows) {
    const total = Number(r.total);
    const failures = Number(r.failures);
    if (failures < minFailures) continue;
    const successes = Number(r.successes);
    const share = failures / total;
    if (share < minShare) continue;
    const score = Math.min(90, 45 + (failures >= 50 ? 15 : 0) + (successes === 0 ? 15 : 0) + (share >= 0.9 ? 10 : 0));
    findings.push({
      src: String(r.src_ip),
      host: String(r.dst_host),
      failures,
      successes,
      total,
      share,
      score,
      detail: `${failures} auth failures (401/403) of ${total} requests vs ${successes} success${successes === 1 ? '' : 'es'} - failure-flood against one server: brute force or credential stuffing (T1110)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.failures - a.failures);
  return findings.slice(0, limit);
}

export function renderAuthBrute(f: AuthBruteFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`HTTP auth brute/spray: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.src} -> ${x.host}  ${x.failures} failures`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- lookalike domains (T1583.001) ----------

export type LookalikeKind = 'homoglyph' | 'typosquat' | 'combosquat' | 'punycode';

export interface LookalikeFinding {
  domain: string;
  brand: string;
  kind: LookalikeKind;
  queries: number;
  sources: number;
  sampleSrc: string;
  score: number;
  detail: string;
}

const BRAND_LABELS = [
  'microsoft', 'google', 'apple', 'amazon', 'paypal', 'netflix', 'facebook', 'dropbox', 'github',
  'office', 'outlook', 'adobe', 'linkedin', 'instagram', 'whatsapp', 'docusign', 'okta', 'cloudflare',
  'zoom', 'stripe', 'salesforce', 'oracle', 'citrix', 'vmware', 'cisco', 'sap', 'slack', 'twilio', 'icloud',
];
const LEGIT_BASE_DOMAINS = new Set([
  ...BRAND_LABELS.map((b) => `${b}.com`),
  'zoom.us', 'microsoftonline.com', 'office365.com', 'live.com', 'amazonaws.com', 'githubusercontent.com',
  'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'icloud.com', 'me.com', 'paypalobjects.com',
  'docusign.net', 'cloudfront.net',
]);
const CONFUSABLES: Record<string, string> = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g', '$': 's', l: 'i' };
const SUSPICIOUS_WORDS = /(login|signin|sign-in|secure|verify|account|update|support|billing|auth|portal|service|recovery|help|sso|mfa|password|wallet|payment|invoice|confirm)/;
const LOOKALIKE_KIND_LABEL: Record<LookalikeKind, string> = {
  homoglyph: 'homoglyph spelling',
  typosquat: 'typosquatting',
  combosquat: 'brand plus lure keyword',
  punycode: 'Punycode/IDN lookalike',
};

function foldLookalike(input: string): { folded: string; changed: boolean } {
  const norm = input.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  let changed = false;
  let out = '';
  for (const ch of norm) {
    const mapped = CONFUSABLES[ch];
    if (mapped !== undefined) {
      if (mapped !== ch) changed = true;
      out += mapped;
    } else out += ch;
  }
  const rn = out.replace(/rn/g, 'm');
  if (rn !== out) changed = true;
  return { folded: rn, changed };
}

function levenshtein(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min((prev[j] ?? 0) + 1, (cur[j - 1] ?? 0) + 1, (prev[j - 1] ?? 0) + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length] ?? 0;
}

/** Classify a base domain (last two labels) as a brand lookalike, or null when it is a real brand domain or unrelated. */
export function classifyLookalike(base: string): { brand: string; kind: LookalikeKind } | null {
  const clean = base.toLowerCase().replace(/\.$/, '');
  if (!clean || !clean.includes('.') || LEGIT_BASE_DOMAINS.has(clean)) return null;
  const labels = clean.split('.');
  let label = labels.length >= 2 ? labels[labels.length - 2] ?? '' : labels[0] ?? '';
  let kindHint: LookalikeKind | null = null;
  if (label.startsWith('xn--')) {
    const decoded = domainToUnicode(clean).toLowerCase().split('.');
    label = decoded.length >= 2 ? decoded[decoded.length - 2] ?? '' : decoded[0] ?? '';
    kindHint = 'punycode';
  }
  if (!label) return null;
  const { folded, changed } = foldLookalike(label);
  for (const brand of BRAND_LABELS) {
    const brandFolded = foldLookalike(brand).folded;
    if (folded === brandFolded) {
      if (label === brand) return { brand, kind: 'typosquat' }; // real brand name parked on an unofficial domain
      return { brand, kind: kindHint ?? (changed ? 'homoglyph' : 'typosquat') };
    }
  }
  for (const brand of BRAND_LABELS) {
    if (brand.length < 6) continue;
    const brandFolded = foldLookalike(brand).folded;
    if (Math.abs(folded.length - brandFolded.length) <= 1 && levenshtein(folded, brandFolded) === 1) {
      return { brand, kind: kindHint ?? (changed ? 'homoglyph' : 'typosquat') };
    }
  }
  for (const brand of BRAND_LABELS) {
    const brandFolded = foldLookalike(brand).folded;
    if (folded !== brandFolded && folded.includes(brandFolded) && SUSPICIOUS_WORDS.test(folded)) {
      return { brand, kind: kindHint ?? 'combosquat' };
    }
  }
  return null;
}

/** DNS lookalike/homoglyph domains (T1583.001): queried base domains that imitate a brand through digit-for-letter spelling, script mixing, Punycode, edit distance, or a brand name plus a lure keyword. Real brand domains are allow-listed; unrelated names stay quiet. */
export function huntDnsLookalike(db: DatabaseSync, datasetId: number, opts: { limit?: number } = {}): LookalikeFinding[] {
  const limit = opts.limit ?? 25;
  const rows = db
    .prepare(`SELECT dst_host, src_ip, COUNT(*) AS queries FROM events WHERE dataset_id = ? AND dst_host IS NOT NULL GROUP BY dst_host, src_ip`)
    .all(datasetId) as Row[];
  const byDomain = new Map<string, { brand: string; kind: LookalikeKind; queries: number; srcs: Set<string> }>();
  for (const r of rows) {
    const host = String(r.dst_host).trim().toLowerCase().replace(/\.$/, '');
    if (!host || host.length > 253) continue;
    const base = baseDomain(host);
    const hit = classifyLookalike(base);
    if (!hit) continue;
    const src = r.src_ip === null || r.src_ip === undefined ? '' : String(r.src_ip);
    const queries = Number(r.queries);
    const cur = byDomain.get(base);
    if (cur) {
      cur.queries += queries;
      if (src) cur.srcs.add(src);
    } else {
      byDomain.set(base, { brand: hit.brand, kind: hit.kind, queries, srcs: new Set(src ? [src] : []) });
    }
  }
  const findings: LookalikeFinding[] = [];
  for (const [domain, st] of byDomain) {
    const sources = st.srcs.size;
    const baseScore = st.kind === 'punycode' ? 82 : st.kind === 'homoglyph' ? 80 : st.kind === 'typosquat' ? 72 : 66;
    const score = Math.min(95, baseScore + (sources > 1 ? 5 : 0) + (st.queries >= 5 ? 3 : 0));
    findings.push({
      domain,
      brand: st.brand,
      kind: st.kind,
      queries: st.queries,
      sources,
      sampleSrc: [...st.srcs].sort()[0] ?? '',
      score,
      detail: `${st.queries} lookup(s) from ${sources} source(s); base domain impersonates '${st.brand}' (${LOOKALIKE_KIND_LABEL[st.kind]}) - lookalike domain for phishing or C2 (T1583.001)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.queries - a.queries || a.domain.localeCompare(b.domain));
  return findings.slice(0, limit);
}

export function renderDnsLookalike(f: LookalikeFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`lookalike domains: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.domain}  [${x.kind}] brand=${x.brand}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- identity logs (Entra sign-in, O365 UAL, CloudTrail ConsoleLogin) ----------

type JsonValue = string | number | boolean | null | { [k: string]: JsonValue } | JsonValue[];
type JsonRec = { [k: string]: JsonValue };

function parseRawJson(raw: unknown): JsonRec | null {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!t.startsWith('{')) return null;
  try {
    const v = JSON.parse(t) as unknown;
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as JsonRec) : null;
  } catch {
    return null;
  }
}

function getStr(v: unknown): string | null {
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : null;
}

function getObj(v: unknown): JsonRec | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as JsonRec) : null;
}

function ciGet(obj: JsonRec, name: string): JsonValue | undefined {
  if (name in obj) return obj[name];
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(obj)) if (k.toLowerCase() === lower) return v;
  return undefined;
}

function identityIp(rec: JsonRec): string | null {
  for (const k of ['ipAddress', 'ClientIP', 'sourceIPAddress', 'callerIp', 'RemoteIP']) {
    const v = getStr(ciGet(rec, k));
    if (v) return v;
  }
  const pp = getObj(ciGet(rec, 'protoPayload'));
  const meta = pp ? getObj(ciGet(pp, 'requestMetadata')) : null;
  return meta ? getStr(ciGet(meta, 'callerIp')) : null;
}

interface IdentityAuth {
  user: string;
  failed: boolean;
}

/** Extract a sign-in outcome from an Entra sign-in record, an O365 UAL login operation, or an AWS CloudTrail ConsoleLogin. */
function identityAuth(rec: JsonRec): IdentityAuth | null {
  const upn = getStr(ciGet(rec, 'userPrincipalName'));
  if (upn) {
    const status = getObj(ciGet(rec, 'status'));
    const codeRaw = status ? ciGet(status, 'errorCode') : ciGet(rec, 'errorCode');
    const code = typeof codeRaw === 'number' ? codeRaw : typeof codeRaw === 'string' && /^\d+$/.test(codeRaw) ? Number(codeRaw) : null;
    if (code === null) return null;
    return { user: upn.toLowerCase(), failed: code !== 0 };
  }
  const op = getStr(ciGet(rec, 'Operation'));
  const uid = getStr(ciGet(rec, 'UserId'));
  if (op && uid && /log(?:in|on)/i.test(op)) {
    return { user: uid.toLowerCase(), failed: /fail|denied|error/i.test(op) };
  }
  const ev = getStr(ciGet(rec, 'eventName'));
  if (ev && ev.toLowerCase() === 'consolelogin') {
    const actor = cloudActor(rec) ?? 'unknown';
    const resp = getObj(ciGet(rec, 'responseElements'));
    const result = resp ? getStr(ciGet(resp, 'ConsoleLogin')) : null;
    return { user: actor, failed: result !== null && result.toLowerCase() === 'failure' };
  }
  return null;
}

function cloudActor(rec: JsonRec): string | null {
  const ui = getObj(ciGet(rec, 'userIdentity'));
  if (ui) {
    const type = getStr(ciGet(ui, 'type'))?.toLowerCase() ?? null;
    if (type === 'root') return 'root';
    const un = getStr(ciGet(ui, 'userName'));
    if (un) return un;
    const arn = getStr(ciGet(ui, 'arn'));
    if (arn) return arn;
    const principalId = getStr(ciGet(ui, 'principalId'));
    if (principalId) return principalId;
  }
  const pp = getObj(ciGet(rec, 'protoPayload'));
  const ai = pp ? getObj(ciGet(pp, 'authenticationInfo')) : null;
  const pe = ai ? getStr(ciGet(ai, 'principalEmail')) : null;
  if (pe) return pe.toLowerCase();
  return getStr(ciGet(rec, 'UserId')) ?? getStr(ciGet(rec, 'userPrincipalName')) ?? null;
}

function cloudAction(rec: JsonRec): string | null {
  const ev = getStr(ciGet(rec, 'eventName'));
  if (ev) return ev;
  const pp = getObj(ciGet(rec, 'protoPayload'));
  if (pp) {
    const mn = getStr(ciGet(pp, 'methodName'));
    if (mn) return mn.split('.').pop() ?? mn;
  }
  const op = getStr(ciGet(rec, 'Operation'));
  if (op) return op;
  const on = ciGet(rec, 'operationName');
  if (typeof on === 'string') return on;
  const onObj = getObj(on);
  return onObj ? getStr(ciGet(onObj, 'value')) : null;
}

const CLOUD_AUDIT_TAMPER = new Set([
  'stoplogging', 'deletetrail', 'updatedtrail', 'deletedetector', 'disablesecurityhub', 'stopconfigurationrecorder',
  'deleteconfigurationrecorder', 'deleteflowlogs', 'deleteloggroup', 'deletelogstream', 'set-adminauditlogconfig',
  'removeaccountfromorganization', 'deleteguardrail',
]);
const CLOUD_IDENTITY_CHANGE = new Set([
  'createuser', 'createaccesskey', 'createloginprofile', 'updateloginprofile', 'attachuserpolicy', 'attachrolepolicy',
  'attachgrouppolicy', 'putuserpolicy', 'putrolepolicy', 'putgrouppolicy', 'addusertogroup', 'createpolicyversion',
  'setdefaultpolicyversion', 'updateassumerolepolicy', 'createrole', 'createservicespecificcredential',
  'createvirtualmfadevice', 'deactivatemfadevice', 'deletevirtualmfadevice', 'removeuserfromgroup',
  'createserviceaccountkey', 'add-mailboxpermission',
]);

function publicMatch(payload: string): string | null {
  if (payload.includes('allusers')) return 'AllUsers';
  if (payload.includes('authenticatedusers')) return 'AuthenticatedUsers';
  if (/"principal"\s*:\s*"\*"/.test(payload) || /"aws"\s*:\s*"\*"/.test(payload)) return 'wildcard principal';
  return null;
}

interface CloudControlHit {
  category: 'root-activity' | 'audit-tamper' | 'identity-change' | 'public-exposure';
  reason: string;
  score: number;
}

function cloudControlHit(rec: JsonRec, action: string): CloudControlHit | null {
  const lower = action.toLowerCase();
  const ui = getObj(ciGet(rec, 'userIdentity'));
  const uidType = ui ? getStr(ciGet(ui, 'type'))?.toLowerCase() ?? null : null;
  const errorCode = getStr(ciGet(rec, 'errorCode'));
  const resp = getObj(ciGet(rec, 'responseElements'));
  const consoleResult = resp ? getStr(ciGet(resp, 'ConsoleLogin')) : null;
  if (errorCode !== null || (consoleResult !== null && consoleResult.toLowerCase() === 'failure')) return null;
  const pp = getObj(ciGet(rec, 'protoPayload'));
  const protoReq = pp ? ciGet(pp, 'request') : undefined;
  const protoStatus = pp ? ciGet(pp, 'status') : undefined;
  if (protoStatus && typeof protoStatus === 'object') {
    const code = ciGet(protoStatus as JsonRec, 'code');
    if (typeof code === 'number' && code !== 0) return null;
  }
  const payload = JSON.stringify([
    ciGet(rec, 'requestParameters'),
    protoReq,
    ciGet(rec, 'request'),
    ciGet(rec, 'bucketPolicy'),
    ciGet(rec, 'acl'),
    ciGet(rec, 'Policy'),
  ]).toLowerCase();
  if (uidType === 'root' || (ui && getStr(ciGet(ui, 'arn'))?.toLowerCase().endsWith(':root') === true)) {
    return { category: 'root-activity', reason: `root account performed ${action}`, score: 90 };
  }
  if (CLOUD_AUDIT_TAMPER.has(lower)) {
    return { category: 'audit-tamper', reason: `${action} weakens or disables audit logging`, score: 85 };
  }
  if (CLOUD_IDENTITY_CHANGE.has(lower)) {
    return { category: 'identity-change', reason: `${action} grants credentials or permissions`, score: 72 };
  }
  if (lower === 'deletepublicaccessblock' || lower === 'deletepublicaccessblockconfiguration') {
    return { category: 'public-exposure', reason: `${action} removes the public-access block`, score: 85 };
  }
  if (['putbucketacl', 'putbucketpolicy', 'putobjectacl', 'setiampolicy'].includes(lower)) {
    const m = publicMatch(payload);
    if (m) return { category: 'public-exposure', reason: `${action} grants public access (${m})`, score: 85 };
  }
  if (lower === 'authorizesecuritygroupingress' || lower === 'authorizesecuritygroupingressrules') {
    const cidr = payload.match(/0\.0\.0\.0\/0|::\/0/)?.[0];
    if (cidr) return { category: 'public-exposure', reason: `${action} opens ingress to the internet (${cidr})`, score: 85 };
  }
  return null;
}

// ---------- identity password spray (T1110.003) ----------

export interface AuthSprayFinding {
  src_ip: string;
  attempts: number;
  failures: number;
  successes: number;
  distinctUsers: number;
  share: number;
  sampleUsers: string[];
  score: number;
  detail: string;
}

/** Identity password spraying (T1110.003): one source failing many identity sign-ins against a spread of different users - spray tools rotate usernames and mostly fail, while a real user retries one account and succeeds. Reads Entra sign-in, O365 UAL and CloudTrail ConsoleLogin rows from raw_line. */
export function huntAuthSpray(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number; minFailures?: number; minDistinctUsers?: number; minShare?: number } = {},
): AuthSprayFinding[] {
  const limit = opts.limit ?? 25;
  const minFailures = opts.minFailures ?? 10;
  const minDistinctUsers = opts.minDistinctUsers ?? 5;
  const minShare = opts.minShare ?? 0.6;
  const rows = db
    .prepare(
      `SELECT src_ip, ts, raw_line FROM events
       WHERE dataset_id = ? AND raw_line IS NOT NULL
         AND (raw_line LIKE '%userPrincipalName%' OR raw_line LIKE '%Operation%' OR raw_line LIKE '%ConsoleLogin%')
       ORDER BY ts`,
    )
    .all(datasetId) as Row[];
  const bySrc = new Map<string, { attempts: number; failures: number; successes: number; failUsers: Set<string> }>();
  for (const r of rows) {
    const rec = parseRawJson(r.raw_line);
    if (!rec) continue;
    const auth = identityAuth(rec);
    if (!auth) continue;
    const src = String(r.src_ip ?? '').trim() || identityIp(rec);
    if (!src) continue;
    let st = bySrc.get(src);
    if (!st) {
      st = { attempts: 0, failures: 0, successes: 0, failUsers: new Set() };
      bySrc.set(src, st);
    }
    st.attempts++;
    if (auth.failed) {
      st.failures++;
      st.failUsers.add(auth.user);
    } else st.successes++;
  }
  const findings: AuthSprayFinding[] = [];
  for (const [src, st] of bySrc) {
    const distinctUsers = st.failUsers.size;
    if (st.failures < minFailures || distinctUsers < minDistinctUsers) continue;
    const share = st.failures / st.attempts;
    if (share < minShare) continue;
    const score = Math.min(95, 70 + (distinctUsers >= 10 ? 8 : 0) + (st.failures >= 30 ? 5 : 0) + (share >= 0.95 ? 5 : 0));
    const sampleUsers = [...st.failUsers].sort().slice(0, 3);
    findings.push({
      src_ip: src,
      attempts: st.attempts,
      failures: st.failures,
      successes: st.successes,
      distinctUsers,
      share,
      sampleUsers,
      score,
      detail: `${st.attempts} sign-in attempt(s) from one source failed ${st.failures} time(s) (${Math.round(share * 100)}%) against ${distinctUsers} account(s); ${st.successes} success(es) - password spray across accounts (T1110.003)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.failures - a.failures || a.src_ip.localeCompare(b.src_ip));
  return findings.slice(0, limit);
}

export function renderAuthSpray(f: AuthSprayFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`identity password spray: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.src_ip}  ${x.failures} failures across ${x.distinctUsers} accounts`);
    console.log(`     ${c('gray', x.detail)}`);
    if (x.sampleUsers.length) console.log(`     ${c('gray', `sample users: ${x.sampleUsers.join(', ')}`)}`);
  }
}

// ---------- cloud control-plane (CloudTrail / GCP audit / O365 UAL / Entra) ----------

export interface CloudControlFinding {
  category: CloudControlHit['category'];
  actor: string;
  action: string;
  src_ip: string;
  count: number;
  score: number;
  detail: string;
}

/** Cloud control-plane abuse (T1078.004 / T1098 / T1562.008 / T1530): root actions, audit-log tampering, credential and permission changes, and public exposure - read from JSON raw_line of CloudTrail, GCP audit, O365 UAL and Entra records. Failed calls are ignored because they changed nothing. */
export function huntCloudControl(db: DatabaseSync, datasetId: number, opts: { limit?: number } = {}): CloudControlFinding[] {
  const limit = opts.limit ?? 25;
  const rows = db
    .prepare(
      `SELECT ts, src_ip, raw_line FROM events
       WHERE dataset_id = ? AND raw_line IS NOT NULL
         AND (raw_line LIKE '%eventName%' OR raw_line LIKE '%protoPayload%' OR raw_line LIKE '%Operation%' OR raw_line LIKE '%operationName%')
       ORDER BY ts`,
    )
    .all(datasetId) as Row[];
  const groups = new Map<string, { category: CloudControlHit['category']; actor: string; action: string; srcs: Set<string>; count: number; score: number; reason: string }>();
  for (const r of rows) {
    const rec = parseRawJson(r.raw_line);
    if (!rec) continue;
    const action = cloudAction(rec);
    if (!action) continue;
    const hit = cloudControlHit(rec, action);
    if (!hit) continue;
    const actor = cloudActor(rec) ?? 'unknown';
    const src = String(r.src_ip ?? '').trim() || identityIp(rec) || '';
    const key = `${hit.category}\u0000${actor}\u0000${action}`;
    let g = groups.get(key);
    if (!g) {
      g = { category: hit.category, actor, action, srcs: new Set(), count: 0, score: hit.score, reason: hit.reason };
      groups.set(key, g);
    }
    g.count++;
    if (src) g.srcs.add(src);
    g.score = Math.max(g.score, hit.score);
  }
  const findings: CloudControlFinding[] = [];
  for (const g of groups.values()) {
    const score = Math.min(95, g.score + (g.count > 1 ? 5 : 0));
    findings.push({
      category: g.category,
      actor: g.actor,
      action: g.action,
      src_ip: [...g.srcs].sort().join(', '),
      count: g.count,
      score,
      detail: `${g.reason} by '${g.actor}'${g.count > 1 ? ` (${g.count} times)` : ''} - ${g.category} (T1078.004 / T1098 / T1562.008 / T1530)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.count - a.count || a.action.localeCompare(b.action) || a.actor.localeCompare(b.actor));
  return findings.slice(0, limit);
}

export function renderCloudControl(f: CloudControlFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`cloud control-plane: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  [${x.category}] ${x.actor}  ${x.action}${x.src_ip ? `  from ${x.src_ip}` : ''}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- impossible travel (T1078) ----------

export interface ImpossibleTravelFinding {
  user: string;
  fromCountry: string;
  toCountry: string;
  fromCity: string;
  toCity: string;
  gapMinutes: number;
  distanceKm: number | null;
  speedKmh: number | null;
  score: number;
  detail: string;
}

interface GeoLoc {
  country: string;
  city: string;
  lat: number | null;
  lon: number | null;
}

function identityGeo(rec: JsonRec): GeoLoc | null {
  const loc = getObj(ciGet(rec, 'location')) ?? rec;
  const country = getStr(ciGet(loc, 'countryOrRegion')) ?? getStr(ciGet(loc, 'country')) ?? getStr(ciGet(rec, 'countryOrRegion'));
  const city = getStr(ciGet(loc, 'city')) ?? '';
  const coords = getObj(ciGet(loc, 'geoCoordinates')) ?? getObj(ciGet(rec, 'geoCoordinates'));
  const lat = coords ? Number(ciGet(coords, 'latitude')) : NaN;
  const lon = coords ? Number(ciGet(coords, 'longitude')) : NaN;
  const hasCoords = Number.isFinite(lat) && Number.isFinite(lon);
  if (!country && !hasCoords) return null;
  return { country: (country ?? '').toUpperCase(), city, lat: hasCoords ? lat : null, lon: hasCoords ? lon : null };
}

function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const rad = (d: number) => (d * Math.PI) / 180;
  const dLat = rad(lat2 - lat1);
  const dLon = rad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(rad(lat1)) * Math.cos(rad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 6371 * 2 * Math.asin(Math.sqrt(a));
}

/** Impossible travel (T1078): the same account succeeding at sign-ins from different countries faster than commercial travel allows. Uses the location country/city and geoCoordinates from Entra sign-in style records; failed attempts and same-country sign-ins stay quiet. Without coordinates a country change within the window is reported at lower confidence. */
export function huntImpossibleTravel(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number; maxHours?: number; minSpeedKmh?: number } = {},
): ImpossibleTravelFinding[] {
  const limit = opts.limit ?? 25;
  const maxGapMs = (opts.maxHours ?? 6) * 3600_000;
  const minSpeedKmh = opts.minSpeedKmh ?? 900;
  const rows = db
    .prepare(
      `SELECT src_ip, ts, raw_line FROM events
       WHERE dataset_id = ? AND ts IS NOT NULL AND raw_line IS NOT NULL
         AND (raw_line LIKE '%userPrincipalName%' OR raw_line LIKE '%Operation%' OR raw_line LIKE '%ConsoleLogin%')
       ORDER BY ts`,
    )
    .all(datasetId) as Row[];
  const byUser = new Map<string, { ts: number; ip: string; geo: GeoLoc }[]>();
  for (const r of rows) {
    const rec = parseRawJson(r.raw_line);
    if (!rec) continue;
    const auth = identityAuth(rec);
    if (!auth || auth.failed) continue;
    const geo = identityGeo(rec);
    if (!geo) continue;
    const ts = Number(r.ts);
    if (!Number.isFinite(ts)) continue;
    const ip = String(r.src_ip ?? '').trim() || identityIp(rec) || '';
    let list = byUser.get(auth.user);
    if (!list) {
      list = [];
      byUser.set(auth.user, list);
    }
    list.push({ ts, ip, geo });
  }
  const findings: ImpossibleTravelFinding[] = [];
  for (const [user, list] of byUser) {
    let best: { prev: (typeof list)[number]; cur: (typeof list)[number]; gapMs: number; dist: number | null; speed: number | null; score: number } | null = null;
    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1];
      const cur = list[i];
      const gapMs = cur.ts - prev.ts;
      if (gapMs < 0 || gapMs > maxGapMs) continue;
      const a = prev.geo;
      const b = cur.geo;
      const countryChanged = a.country !== '' && b.country !== '' && a.country !== b.country;
      if (!countryChanged) continue;
      let dist: number | null = null;
      let speed: number | null = null;
      if (a.lat !== null && a.lon !== null && b.lat !== null && b.lon !== null) {
        dist = haversineKm(a.lat, a.lon, b.lat, b.lon);
        if (dist < 300) continue;
        speed = gapMs > 0 ? dist / (gapMs / 3600_000) : Infinity;
        if (speed < minSpeedKmh) continue;
      }
      const score = Math.min(95, (speed === null ? 68 : 80) + (speed !== null && speed >= 2000 ? 8 : 0) + (gapMs <= 30 * 60_000 ? 5 : 0));
      if (!best || score > best.score || (score === best.score && (speed ?? 0) > (best.speed ?? 0))) best = { prev, cur, gapMs, dist, speed, score };
    }
    if (!best) continue;
    const { prev, cur, gapMs, dist, speed, score } = best;
    const loc = (g: GeoLoc) => [g.city, g.country].filter(Boolean).join(', ') || 'unknown location';
    const gapMinutes = gapMs / 60_000;
    const gapText = gapMinutes >= 60 ? `${(gapMinutes / 60).toFixed(1)}h` : `${Math.round(gapMinutes)}m`;
    const travelText = distanceKmText(dist) + (speed === null ? '' : speed === Infinity ? ' with zero elapsed time' : ` at ${Math.round(speed).toLocaleString()} km/h`);
    findings.push({
      user,
      fromCountry: prev.geo.country,
      toCountry: cur.geo.country,
      fromCity: prev.geo.city,
      toCity: cur.geo.city,
      gapMinutes: Math.round(gapMinutes),
      distanceKm: dist === null ? null : Math.round(dist),
      speedKmh: speed === null || speed === Infinity ? null : Math.round(speed),
      score,
      detail: `${user} signed in from ${loc(prev.geo)} then ${loc(cur.geo)} ${gapText} apart${travelText ? ` (${travelText})` : ''} - impossible travel (T1078)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.gapMinutes - a.gapMinutes || a.user.localeCompare(b.user));
  return findings.slice(0, limit);
}

function distanceKmText(km: number | null): string {
  return km === null ? '' : `${Math.round(km).toLocaleString()} km`;
}

export function renderImpossibleTravel(f: ImpossibleTravelFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`impossible travel: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.user}  ${x.fromCountry || '?'} -> ${x.toCountry || '?'} in ${x.gapMinutes}m`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- TLS posture (weak protocol / self-signed cert) ----------

export interface TlsWeakFinding {
  dst_ip: string;
  dst_port: number | null;
  host: string;
  weakVersions: string[];
  selfSigned: boolean;
  sessions: number;
  sources: number;
  sampleSrc: string;
  score: number;
  detail: string;
}

const WEAK_TLS_VERSIONS: Record<string, number> = {
  sslv2: 88, ssl2: 88,
  sslv3: 85, ssl3: 85,
  tlsv10: 78, tlsv1: 78, tls1: 78, 'tls1.0': 78, tls10: 78,
  tlsv11: 70, 'tls1.1': 70, tls11: 70,
};

/** Score a legacy TLS/SSL version name (Zeek TLSv10, OpenSSL TLSv1, 'TLS 1.0'), or null for current TLS. */
export function weakTlsVersionScore(version: string): number | null {
  const key = version.toLowerCase().replace(/[\s_-]+/g, '');
  return WEAK_TLS_VERSIONS[key] ?? null;
}

function selfSignedCert(subject: string | null, issuer: string | null): boolean {
  const s = (subject ?? '').trim();
  if (!s) return false;
  const i = (issuer ?? '').trim();
  if (!i) return true;
  const norm = (v: string) => v.toLowerCase().replace(/\s+/g, ' ').trim();
  return norm(s) === norm(i);
}

/** Weak TLS posture on external endpoints: legacy protocol versions (SSLv2/SSLv3/TLS 1.0/TLS 1.1) or self-signed server certificates. Internal destinations are skipped because legacy internal TLS is asset hygiene, not a hunt signal. */
export function huntTlsWeak(db: DatabaseSync, datasetId: number, opts: { limit?: number } = {}): TlsWeakFinding[] {
  const limit = opts.limit ?? 25;
  const rows = db
    .prepare(
      `SELECT dst_ip, dst_port, dst_host, src_ip, tls_version, tls_cert_subject, tls_cert_issuer
       FROM events
       WHERE dataset_id = ? AND dst_ip IS NOT NULL
         AND (tls_version IS NOT NULL OR tls_cert_subject IS NOT NULL OR tls_cert_issuer IS NOT NULL)`,
    )
    .all(datasetId) as Row[];
  const groups = new Map<
    string,
    { dst_ip: string; dst_port: number | null; host: string; versions: Set<string>; maxProtoScore: number; selfSigned: boolean; sessions: number; srcs: Set<string> }
  >();
  for (const r of rows) {
    const dst = String(r.dst_ip ?? '').trim();
    if (!dst || isPrivateV4(dst)) continue;
    const rawPort = r.dst_port === null || r.dst_port === undefined ? null : Number(r.dst_port);
    const port = rawPort !== null && Number.isFinite(rawPort) ? rawPort : null;
    const host = String(r.dst_host ?? '').trim().toLowerCase();
    const key = `${dst}\u0000${port ?? ''}\u0000${host}`;
    let g = groups.get(key);
    if (!g) {
      g = { dst_ip: dst, dst_port: port, host, versions: new Set(), maxProtoScore: 0, selfSigned: false, sessions: 0, srcs: new Set() };
      groups.set(key, g);
    }
    g.sessions++;
    const src = String(r.src_ip ?? '').trim();
    if (src) g.srcs.add(src);
    const ver = String(r.tls_version ?? '').trim();
    if (ver) {
      const s = weakTlsVersionScore(ver);
      if (s !== null) {
        g.versions.add(ver);
        g.maxProtoScore = Math.max(g.maxProtoScore, s);
      }
    }
    if (selfSignedCert(r.tls_cert_subject == null ? null : String(r.tls_cert_subject), r.tls_cert_issuer == null ? null : String(r.tls_cert_issuer))) {
      g.selfSigned = true;
    }
  }
  const findings: TlsWeakFinding[] = [];
  for (const g of groups.values()) {
    const weakVersions = [...g.versions].sort();
    if (!weakVersions.length && !g.selfSigned) continue;
    const base = weakVersions.length ? g.maxProtoScore : 60;
    const score = Math.min(95, base + (g.selfSigned ? 8 : 0) + (g.sessions >= 10 ? 5 : 0));
    const endpoint = `${g.dst_ip}${g.dst_port !== null ? `:${g.dst_port}` : ''}`;
    const problems = [weakVersions.length ? `legacy protocol ${weakVersions.join('/')}` : null, g.selfSigned ? 'self-signed certificate' : null]
      .filter(Boolean)
      .join(' and ');
    findings.push({
      dst_ip: g.dst_ip,
      dst_port: g.dst_port,
      host: g.host,
      weakVersions,
      selfSigned: g.selfSigned,
      sessions: g.sessions,
      sources: g.srcs.size,
      sampleSrc: [...g.srcs].sort()[0] ?? '',
      score,
      detail: `external endpoint ${endpoint}${g.host ? ` (SNI ${g.host})` : ''} presented ${problems} across ${g.sessions} session(s) from ${g.srcs.size} source(s) - weak TLS posture`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.sessions - a.sessions || a.dst_ip.localeCompare(b.dst_ip) || (a.dst_port ?? 0) - (b.dst_port ?? 0) || a.host.localeCompare(b.host));
  return findings.slice(0, limit);
}

export function renderTlsWeak(f: TlsWeakFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`weak TLS endpoints: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.dst_ip}${x.dst_port !== null ? `:${x.dst_port}` : ''}${x.host ? `  ${x.host}` : ''}${x.weakVersions.length ? `  ${x.weakVersions.join(',')}` : ''}${x.selfSigned ? c('yellow', '  [self-signed]') : ''}`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- TLS on non-standard ports (T1571) ----------

export interface TlsNonStdPortFinding {
  dst_ip: string;
  dst_port: number;
  host: string;
  sessions: number;
  sources: number;
  sampleSrc: string;
  score: number;
  detail: string;
}

// Ports that legitimately carry TLS in routine enterprise traffic; excluded so the hunt surfaces TLS on unusual ports.
const COMMON_TLS_PORTS = new Set([443, 8443, 9443, 4443, 993, 995, 465, 587, 636, 853, 3389, 5986, 6443, 2376, 5222, 5061, 8883, 5671]);

/** TLS on non-standard ports (T1571): external endpoints speaking TLS on ports not normally used for it, with at least minSessions connections to suppress one-off browsing noise. Internal services and standard TLS ports stay quiet. */
export function huntTlsNonStdPort(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number; minSessions?: number } = {},
): TlsNonStdPortFinding[] {
  const limit = opts.limit ?? 25;
  const minSessions = opts.minSessions ?? 3;
  const rows = db
    .prepare(
      `SELECT dst_ip, dst_port, dst_host, src_ip
       FROM events
       WHERE dataset_id = ? AND dst_ip IS NOT NULL AND dst_port IS NOT NULL
         AND (lower(proto) = 'tls' OR tls_version IS NOT NULL OR tls_cipher IS NOT NULL OR tls_ja3 IS NOT NULL OR tls_cert_subject IS NOT NULL)`,
    )
    .all(datasetId) as Row[];
  const groups = new Map<string, { dst_ip: string; dst_port: number; srcs: Set<string>; hosts: Map<string, number>; sessions: number }>();
  for (const r of rows) {
    const dst = String(r.dst_ip ?? '').trim();
    if (!dst || isPrivateV4(dst)) continue;
    const port = Number(r.dst_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || COMMON_TLS_PORTS.has(port)) continue;
    const key = `${dst}\u0000${port}`;
    let g = groups.get(key);
    if (!g) {
      g = { dst_ip: dst, dst_port: port, srcs: new Set(), hosts: new Map(), sessions: 0 };
      groups.set(key, g);
    }
    g.sessions++;
    const src = String(r.src_ip ?? '').trim();
    if (src) g.srcs.add(src);
    const host = String(r.dst_host ?? '').trim().toLowerCase();
    if (host) g.hosts.set(host, (g.hosts.get(host) ?? 0) + 1);
  }
  const findings: TlsNonStdPortFinding[] = [];
  for (const g of groups.values()) {
    if (g.sessions < minSessions) continue;
    const host = [...g.hosts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? '';
    const score = Math.min(80, 55 + (g.sessions >= 10 ? 10 : 0) + (g.srcs.size <= 2 ? 5 : 0));
    findings.push({
      dst_ip: g.dst_ip,
      dst_port: g.dst_port,
      host,
      sessions: g.sessions,
      sources: g.srcs.size,
      sampleSrc: [...g.srcs].sort()[0] ?? '',
      score,
      detail: `external endpoint ${g.dst_ip}:${g.dst_port}${host ? ` (SNI ${host})` : ''} spoke TLS on a non-standard port across ${g.sessions} session(s) from ${g.srcs.size} source(s) - T1571 Non-Standard Port`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.sessions - a.sessions || a.dst_ip.localeCompare(b.dst_ip) || a.dst_port - b.dst_port);
  return findings.slice(0, limit);
}

export function renderTlsNonStdPort(f: TlsNonStdPortFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`TLS on non-standard ports: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.dst_ip}:${x.dst_port}  ${x.host || '-'}  ${x.sessions} session(s)`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- HTTP on non-standard ports (T1571) ----------

export interface HttpNonStdPortFinding {
  dst_ip: string;
  dst_port: number;
  host: string;
  requests: number;
  sources: number;
  sampleSrc: string;
  score: number;
  detail: string;
}

// Ports that legitimately carry HTTP in routine enterprise traffic; excluded so the hunt surfaces HTTP on unusual ports.
const COMMON_HTTP_PORTS = new Set([80, 443, 3000, 5000, 8000, 8001, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090]);

/** HTTP on non-standard ports (T1571): external endpoints receiving HTTP requests on ports not normally used for the web, with at least minConns requests to suppress one-off noise. Internal services and standard web ports stay quiet. */
export function huntHttpNonStdPort(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number; minConns?: number } = {},
): HttpNonStdPortFinding[] {
  const limit = opts.limit ?? 25;
  const minConns = opts.minConns ?? 3;
  const rows = db
    .prepare(
      `SELECT dst_ip, dst_port, dst_host, src_ip
       FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND dst_ip IS NOT NULL AND dst_port IS NOT NULL`,
    )
    .all(datasetId) as Row[];
  const groups = new Map<string, { dst_ip: string; dst_port: number; srcs: Set<string>; hosts: Map<string, number>; requests: number }>();
  for (const r of rows) {
    const dst = String(r.dst_ip ?? '').trim();
    if (!dst || isPrivateV4(dst)) continue;
    const port = Number(r.dst_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || COMMON_HTTP_PORTS.has(port)) continue;
    const key = `${dst}\u0000${port}`;
    let g = groups.get(key);
    if (!g) {
      g = { dst_ip: dst, dst_port: port, srcs: new Set(), hosts: new Map(), requests: 0 };
      groups.set(key, g);
    }
    g.requests++;
    const src = String(r.src_ip ?? '').trim();
    if (src) g.srcs.add(src);
    const host = String(r.dst_host ?? '').trim().toLowerCase();
    if (host) g.hosts.set(host, (g.hosts.get(host) ?? 0) + 1);
  }
  const findings: HttpNonStdPortFinding[] = [];
  for (const g of groups.values()) {
    if (g.requests < minConns) continue;
    const host = [...g.hosts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? '';
    const score = Math.min(80, 55 + (g.requests >= 10 ? 10 : 0) + (g.srcs.size <= 2 ? 5 : 0));
    findings.push({
      dst_ip: g.dst_ip,
      dst_port: g.dst_port,
      host,
      requests: g.requests,
      sources: g.srcs.size,
      sampleSrc: [...g.srcs].sort()[0] ?? '',
      score,
      detail: `external endpoint ${g.dst_ip}:${g.dst_port}${host ? ` (${host})` : ''} served HTTP on a non-standard port across ${g.requests} request(s) from ${g.srcs.size} source(s) - T1571 Non-Standard Port`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.requests - a.requests || a.dst_ip.localeCompare(b.dst_ip) || a.dst_port - b.dst_port);
  return findings.slice(0, limit);
}

export function renderHttpNonStdPort(f: HttpNonStdPortFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`HTTP on non-standard ports: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.dst_ip}:${x.dst_port}  ${x.host || '-'}  ${x.requests} request(s)`);
    console.log(`     ${c('gray', x.detail)}`);
  }
}

// ---------- base64-shaped URI payloads (T1132.001 / T1027) ----------

export interface HttpEncodedUriFinding {
  src_ip: string;
  dst_ip: string;
  host: string;
  requests: number;
  uris: number;
  maxLen: number;
  sampleUri: string;
  sampleSegment: string;
  score: number;
  detail: string;
}

// A base64-shaped URI token: long, base64 charset, mixed case plus a digit or padding, and high entropy. Plain slugs, lowercase hex IDs and dotted JWTs (dots fail the charset) stay quiet.
function isBase64Shaped(tok: string): boolean {
  if (tok.length < 32 || tok.length > 4096) return false;
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(tok)) return false;
  const upper = /[A-Z]/.test(tok);
  const lower = /[a-z]/.test(tok);
  if (!upper || !lower) return false;
  if (!/[0-9]/.test(tok) && !tok.endsWith('=')) return false;
  return entropy(tok) >= 3.5;
}

/** Return the base64-shaped payload tokens found in a URI path or query string. */
export function encodedUriSegments(uri: string): string[] {
  const clean = uri.split('#')[0];
  const qIdx = clean.indexOf('?');
  const path = qIdx === -1 ? clean : clean.slice(0, qIdx);
  const query = qIdx === -1 ? '' : clean.slice(qIdx + 1);
  const tokens: string[] = [];
  for (const seg of path.split(/[/;]/)) tokens.push(seg);
  for (const pair of query.split('&')) {
    const eq = pair.indexOf('=');
    if (eq === -1) tokens.push(pair);
    else {
      tokens.push(pair.slice(0, eq));
      tokens.push(pair.slice(eq + 1));
    }
  }
  return [...new Set(tokens.filter(isBase64Shaped))];
}

/** Base64-shaped payloads in HTTP URIs (T1132.001/T1027): encoded C2 check-ins and chunked data exfiltration carried in URL paths or query strings, aggregated per source/destination pair. Static assets, internal-only pairs, plain slugs, hex IDs and JWTs stay quiet. */
export function huntHttpEncodedUri(
  db: DatabaseSync,
  datasetId: number,
  opts: { limit?: number; minRequests?: number } = {},
): HttpEncodedUriFinding[] {
  const limit = opts.limit ?? 25;
  const minRequests = opts.minRequests ?? 2;
  const rows = db
    .prepare(
      `SELECT src_ip, dst_ip, dst_host, uri, COUNT(*) AS n
       FROM events
       WHERE dataset_id = ? AND uri IS NOT NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
       GROUP BY src_ip, dst_ip, dst_host, uri`,
    )
    .all(datasetId) as Row[];
  const groups = new Map<
    string,
    { src_ip: string; dst_ip: string; hosts: Map<string, number>; requests: number; uris: Set<string>; maxLen: number; sampleUri: string; sampleSegment: string }
  >();
  for (const r of rows) {
    const src = String(r.src_ip ?? '').trim();
    const dst = String(r.dst_ip ?? '').trim();
    if (!src || !dst || (isPrivateV4(src) && isPrivateV4(dst))) continue;
    const uri = String(r.uri ?? '');
    if (STATIC_URI_RE.test(uri.split(/[?#]/)[0])) continue;
    const segments = encodedUriSegments(uri);
    if (!segments.length) continue;
    const key = `${src}\u0000${dst}`;
    let g = groups.get(key);
    if (!g) {
      g = { src_ip: src, dst_ip: dst, hosts: new Map(), requests: 0, uris: new Set(), maxLen: 0, sampleUri: '', sampleSegment: '' };
      groups.set(key, g);
    }
    const n = Number(r.n);
    g.requests += n;
    g.uris.add(uri);
    const host = String(r.dst_host ?? '').trim().toLowerCase();
    if (host) g.hosts.set(host, (g.hosts.get(host) ?? 0) + n);
    const longest = segments.reduce((a, b) => (b.length > a.length ? b : a));
    if (longest.length > g.maxLen) {
      g.maxLen = longest.length;
      g.sampleUri = uri.length > 120 ? `${uri.slice(0, 117)}...` : uri;
      g.sampleSegment = longest.length > 60 ? `${longest.slice(0, 57)}...` : longest;
    }
  }
  const findings: HttpEncodedUriFinding[] = [];
  for (const g of groups.values()) {
    if (g.requests < minRequests) continue;
    const host = [...g.hosts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? '';
    const score = Math.min(85, 55 + (g.requests >= 5 ? 10 : 0) + (g.maxLen >= 64 ? 8 : 0) + (g.uris.size >= 3 ? 5 : 0));
    findings.push({
      src_ip: g.src_ip,
      dst_ip: g.dst_ip,
      host,
      requests: g.requests,
      uris: g.uris.size,
      maxLen: g.maxLen,
      sampleUri: g.sampleUri,
      sampleSegment: g.sampleSegment,
      score,
      detail: `${g.src_ip} -> ${g.dst_ip}${host ? ` (${host})` : ''} carried base64-shaped URI payloads across ${g.requests} request(s) and ${g.uris.size} URI(s), longest segment ${g.maxLen} chars - data encoded in URL (T1132.001)`,
    });
  }
  findings.sort((a, b) => b.score - a.score || b.requests - a.requests || b.maxLen - a.maxLen || a.src_ip.localeCompare(b.src_ip) || a.dst_ip.localeCompare(b.dst_ip));
  return findings.slice(0, limit);
}

export function renderHttpEncodedUri(f: HttpEncodedUriFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`HTTP URIs with encoded payloads: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.src_ip} -> ${x.dst_ip}${x.host ? `  ${x.host}` : ''}  ${x.requests} request(s), ${x.uris} URI(s)`);
    console.log(`     ${c('gray', x.detail)}`);
    console.log(`     ${c('gray', x.sampleUri)}`);
  }
}

// ---------- isolation forest host outliers (ml) ----------
export interface IsoFinding {
  ip: string;
  score: number; // 10-95, scaled by distance below the best score (comparative only)
  conns: number;
  topDeviations: { feature: string; z: number }[]; // strongest |z| dims vs the population
}
/**
 * Unsupervised host outliers: an isolation forest over the same per-host
 * behavior vectors the autoencoder uses, but with no trained model required.
 * Needs >= minHosts hosts to form a population; flags hosts whose average
 * isolation path is much shorter than the population's (raw score > 0.5,
 * the same cutoff sklearn's 'auto' contamination uses).
 */
export function huntIsoForest(db: DatabaseSync, datasetId: number, opts: { limit?: number; minHosts?: number } = {}): IsoFinding[] {
  const limit = opts.limit ?? 25;
  const minHosts = opts.minHosts ?? 12;
  const hosts = extractHostProfiles(db, datasetId);
  if (hosts.length < minHosts) return [];
  const { data } = standardizeRows(hosts.map((h) => h.vector));
  const raw = isolationForest(data, { seed: 0 });
  const ranked = hosts
    .map((h, i) => ({ host: h, raw: raw[i] }))
    .filter((x) => x.raw > 0.5)
    .sort((a, b) => b.raw - a.raw)
    .slice(0, limit);
  const best = ranked[0]?.raw ?? 1;
  const byIp = new Map(hosts.map((h, i) => [h.ip, i]));
  return ranked.map((x) => {
    const z = data[byIp.get(x.host.ip) as number];
    const devs = PROFILE_FEATURES.map((feature, i) => ({ feature, z: Math.round(z[i] * 100) / 100 }))
      .sort((a, b) => Math.abs(b.z) - Math.abs(a.z))
      .slice(0, 2);
    return {
      ip: x.host.ip,
      score: Math.round(Math.max(10, Math.min(95, (x.raw / best) * 95))),
      conns: x.host.vector[0], // raw conns (vector[0] is pre-standardization)
      topDeviations: devs,
    };
  });
}
export function renderIsoForest(f: IsoFinding[], o: HuntOpts): void {
  if (o.json) return void console.log(JSON.stringify(f, null, 2));
  console.log(`isolation forest host outliers: ${f.length}\n`);
  for (const x of f) {
    const sev = x.score >= 70 ? c('red', `score ${x.score}`) : x.score >= 50 ? c('yellow', `score ${x.score}`) : c('gray', `score ${x.score}`);
    console.log(`${sev}  ${x.ip}`);
    console.log(`     ${c('gray', x.topDeviations.map((d) => `${d.feature} z=${d.z.toFixed(2)}`).join(', '))}`);
  }
}
