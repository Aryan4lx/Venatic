import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, EventWriter, type EventRow } from '../src/store.js';
import { queryEvents, eventQueryPlan, type EventQueryOptions } from '../src/events.js';

function arg(name: string, fallback: number): number {
  const flag = `--${name}`;
  const eq = process.argv.find((a) => a.startsWith(`${flag}=`));
  const index = process.argv.findIndex((a) => a === flag);
  const raw = eq ? eq.slice(flag.length + 1) : index >= 0 ? process.argv[index + 1] : undefined;
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) throw new Error(`invalid --${name} '${raw}'`);
  return Math.floor(n);
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function time(fn: () => void, runs: number): { medianMs: number; minMs: number; runs: number[] } {
  const times: number[] = [];
  for (let i = 0; i < runs; i++) {
    const start = performance.now();
    fn();
    times.push(performance.now() - start);
  }
  return { medianMs: Number(median(times).toFixed(2)), minMs: Number(Math.min(...times).toFixed(2)), runs: times.map((t) => Number(t.toFixed(2))) };
}

const rows = arg('rows', 1_000_000);
const runs = arg('runs', 15);
const dir = mkdtempSync(join(tmpdir(), 'venatic-bench-'));
const dbPath = join(dir, 'bench.db');
const started = performance.now();
const db = openDb(dbPath);
try {
  const ds = createDataset(db, 'bench', `events-${rows}`, 'events');
  const writer = new EventWriter(db, ds.id);
  writer.suspendSearchIndex();
  const addStarted = performance.now();
  for (let i = 0; i < rows; i++) {
    const src = `10.0.${i % 200}.${(i >> 8) % 200}`;
    const dst = `198.51.${(i >> 8) % 250}.${i % 250}`;
    const host = `h${i % 1000}.example`;
    const line = `GET /api/${i % 100} 200 tag=beacon-${i % 1000} id=${i}`;
    writer.add({
      id: 0, dataset_id: ds.id, ts: 1_700_000_000_000 + i * 1000,
      src_ip: src, src_port: 40000 + (i % 1000), dst_ip: dst, dst_port: [80, 443, 53, 22][i % 4],
      dst_host: host, proto: ['tcp', 'udp'][i % 2], duration_ms: i % 500, bytes_sent: i % 10000, bytes_recv: i % 5000,
      rcode: i % 3 === 0 ? 'NOERROR' : null, qtype: i % 3 === 0 ? 'A' : null,
      dns_answers: i % 10 === 0 ? [host] : null, method: 'GET', uri: `/api/${i % 100}`,
      status: 200, user_agent: 'bench-agent/1.0', src_zone: 'LAN', dst_zone: 'WAN', raw_line: line,
    } as EventRow);
  }
  const addMs = performance.now() - addStarted;
  const flushStarted = performance.now();
  writer.flush();
  const flushMs = performance.now() - flushStarted;
  const ftsStarted = performance.now();
  writer.resumeSearchIndex();
  const ftsRebuildMs = performance.now() - ftsStarted;
  const insertMs = performance.now() - started;
  db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').all();
  const dbBytes = statSync(dbPath).size;

  const probes: Record<'search' | 'searchIp' | 'searchRare' | 'dst' | 'port' | 'proto' | 'action' | 'app' | 'rule' | 'user' | 'fileHash', EventQueryOptions> = {
    search: { label: ds.label, q: 'beacon-42' },
    searchIp: { label: ds.label, q: '198.51.100' },
    searchRare: { label: ds.label, q: `id=${rows - 1}` },
    dst: { label: ds.label, dst: '198.51.100.7' },
    port: { label: ds.label, port: 443 },
    proto: { label: ds.label, proto: 'tcp' },
    action: { label: ds.label, action: 'deny' },
    app: { label: ds.label, app: 'ssl' },
    rule: { label: ds.label, rule: '10' },
    user: { label: ds.label, user: 'jsmith' },
    fileHash: { label: ds.label, fileHash: 'a'.repeat(64) },
  };
  const plans = Object.fromEntries(Object.entries(probes).map(([name, opts]) => [name, eventQueryPlan(db, 'bench', opts)]));
  for (const [name, plan] of Object.entries(plans)) {
    if (plan.some((line) => /^SCAN events\b/.test(line))) throw new Error(`${name} query plan full-scans events: ${plan.join(' | ')}`);
  }

  const resultCounts: Record<string, number> = {};
  const measure = (name: string, opts: EventQueryOptions) => {
    const first = queryEvents(db, 'bench', { ...opts, limit: 50 });
    resultCounts[name] = first.events.length;
    return time(() => { queryEvents(db, 'bench', { ...opts, limit: 50 }); }, runs);
  };
  const timings = Object.fromEntries(Object.entries(probes).map(([name, opts]) => [name, measure(name, opts)]));

  const pattern = '%beacon-42%';
  const likeSql =
    "SELECT * FROM events WHERE dataset_id = ? AND (src_ip LIKE ? ESCAPE '!' OR dst_ip LIKE ? ESCAPE '!' OR dst_host LIKE ? ESCAPE '!' OR uri LIKE ? ESCAPE '!' OR user_agent LIKE ? ESCAPE '!' OR dns_answers LIKE ? ESCAPE '!' OR raw_line LIKE ? ESCAPE '!') ORDER BY ts DESC LIMIT 50";
  const likePlan = (db.prepare(`EXPLAIN QUERY PLAN ${likeSql}`).all(ds.id, pattern, pattern, pattern, pattern, pattern, pattern, pattern) as { detail: string }[]).map((r) => r.detail);
  const likeTiming = time(() => { db.prepare(likeSql).all(ds.id, pattern, pattern, pattern, pattern, pattern, pattern, pattern); }, Math.min(runs, 5));
  const rarePattern = `%${probes.searchRare.q}%`;
  const rareLikeTiming = time(() => { db.prepare(likeSql).all(ds.id, rarePattern, rarePattern, rarePattern, rarePattern, rarePattern, rarePattern, rarePattern); }, Math.min(runs, 5));

  console.log(JSON.stringify({
    sqlite: (db.prepare('SELECT sqlite_version() AS v').get() as { v: string }).v,
    node: process.version,
    rows,
    insertMs: Number(insertMs.toFixed(1)),
    rowsPerSec: Math.round(rows / (insertMs / 1000)),
    totalSeconds: Number((insertMs / 1000).toFixed(1)),
    phasesMs: { addMs: Number(addMs.toFixed(1)), finalFlushMs: Number(flushMs.toFixed(1)), ftsRebuildMs: Number(ftsRebuildMs.toFixed(1)) },
    dbBytes,
    probes: { search: probes.search.q, searchIp: probes.searchIp.q, searchRare: probes.searchRare.q, dst: probes.dst.dst, port: probes.port.port, proto: probes.proto.proto },
    plans,
    resultCounts,
    timings,
    baselineLike: { plan: likePlan, timing: likeTiming, rareTiming: rareLikeTiming },
  }, null, 2));
} finally {
  db.close();
  rmSync(dir, { recursive: true, force: true });
}
