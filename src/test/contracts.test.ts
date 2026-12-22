import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset, HostWriter, EventWriter, refreshRowCount } from '../store.js';
import { startServe } from '../web/server.js';
import { assembleAppHtml } from '../web/app-assembler.js';
import {
  API_ERROR_CODES, API_ROUTES, QUEUE_CSV_COLUMNS, apiContracts, diffCsvColumns,
  errorCodeForStatus, toFinding, type ApiErrorCode, type ApiRoute,
} from '../contracts.js';
import { EVENT_CSV_COLUMNS } from '../events.js';

const root = join(import.meta.dirname, '..', '..');
const dir = mkdtempSync(join(tmpdir(), 'th-contracts-'));
const dbPath = join(dir, 'contracts.db');
const db = openDb(dbPath);

const week1 = createDataset(db, 'acme', 'week1');
const w1 = new HostWriter(db, week1.id);
for (const [h, c] of [['alpha.com', 10], ['beta.com', 5]] as [string, number][]) w1.add(h, c);
w1.flush();
refreshRowCount(db, week1.id);

const week2 = createDataset(db, 'acme', 'week2');
const w2 = new HostWriter(db, week2.id);
for (const [h, c] of [['alpha.com', 30], ['new-c2.evil.net', 99]] as [string, number][]) w2.add(h, c);
w2.flush();
refreshRowCount(db, week2.id);

const ev = createDataset(db, 'acme', 'zeek-test', 'events');
const ew = new EventWriter(db, ev.id);
const start = Date.parse('2026-10-31T10:00:00Z');
for (let i = 0; i < 45; i++) {
  ew.add({ ts: start + i * 60000 + (i % 2) * 500, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 500, bytes_recv: 5000 });
}
ew.add({ ts: start, src_ip: '10.0.0.9', dst_ip: '10.0.0.2', dst_port: 22, proto: 'tcp', duration_ms: 7200000, bytes_sent: 1, bytes_recv: 1 });
ew.flush();
refreshRowCount(db, ev.id);

const server = await startServe({ db: dbPath, port: 0, open: false });
const base = `http://127.0.0.1:${server.port}`;

const get = (path: string): Promise<Response> => fetch(base + path);
const jsonPost = (path: string, body: unknown): Promise<Response> =>
  fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

function contentTypeFor(response: ApiRoute['response']): RegExp {
  if (response === 'csv') return /text\/csv/;
  if (response === 'html') return /text\/html/;
  if (response === 'js') return /javascript/;
  return /application\/json/;
}

interface ProbeCtx {
  stageDir?: string;
  suppressionId?: number;
  feedbackId?: number;
  queryId?: number;
  playbookId?: number;
  iobId?: number;
  intelId?: number;
  scheduleId?: number;
}

interface Probe {
  status: number;
  code?: ApiErrorCode;
  type?: RegExp;
  run: (ctx: ProbeCtx) => Promise<Response>;
}

async function createWithId(path: string, body: unknown, ctx: ProbeCtx, pick: (data: any) => number | undefined): Promise<Response> {
  const res = await jsonPost(path, body);
  const data = await res.clone().json() as any;
  const id = pick(data);
  if (typeof id === 'number') {
    if (path.startsWith('/api/suppressions')) ctx.suppressionId = id;
    else if (path.startsWith('/api/feedback')) ctx.feedbackId = id;
    else if (path.startsWith('/api/book/queries')) ctx.queryId = id;
    else if (path.startsWith('/api/playbooks')) ctx.playbookId = id;
    else if (path === '/api/iobs') ctx.iobId = id;
    else if (path.startsWith('/api/intel')) ctx.intelId = id;
    else if (path.startsWith('/api/schedules')) ctx.scheduleId = id;
  }
  return res;
}

const probes: Record<string, Probe> = {
  'POST /api/stage': {
    status: 200,
    run: async (ctx) => {
      const res = await fetch(`${base}/api/stage?name=contract-stage.txt`, { method: 'POST', body: 'hello' });
      const data = await res.clone().json() as { dir?: string };
      if (typeof data.dir === 'string') ctx.stageDir = data.dir;
      return res;
    },
  },
  'POST /api/import': { status: 400, code: 'bad_request', run: () => jsonPost('/api/import', { tenant: 'acme' }) },
  'POST /api/import-preview': { status: 400, code: 'bad_request', run: () => jsonPost('/api/import-preview', { tenant: 'acme' }) },
  'POST /api/import-sample': { status: 200, run: () => jsonPost('/api/import-sample', { tenant: 'contract-sample' }) },
  'POST /api/demo-tenant': { status: 200, run: () => jsonPost('/api/demo-tenant', {}) },
  'POST /api/ml-train': { status: 400, code: 'bad_request', run: () => jsonPost('/api/ml-train', { tenant: 'acme', epochs: 0 }) },
  'POST /api/ml-lines-train': { status: 400, code: 'bad_request', run: () => jsonPost('/api/ml-lines-train', { tenant: 'acme', epochs: 0 }) },
  'POST /api/ml-proto-train': { status: 400, code: 'bad_request', run: () => jsonPost('/api/ml-proto-train', { tenant: 'acme', epochs: 0 }) },
  'GET /api/proto-scan': { status: 400, code: 'bad_request', run: () => get('/api/proto-scan?tenant=acme') },
  'POST /api/evidence': { status: 400, code: 'bad_request', run: () => jsonPost('/api/evidence', { tenant: 'acme', kind: 'nope' }) },
  'POST /api/brief/preview': { status: 400, code: 'bad_request', run: () => jsonPost('/api/brief/preview', {}) },
  'POST /api/brief': { status: 400, code: 'bad_request', run: () => jsonPost('/api/brief', {}) },
  'GET /': { status: 200, run: () => get('/') },
  'GET /chart.umd.js': { status: 200, run: () => get('/chart.umd.js') },
  'GET /api/tenants': { status: 200, run: () => get('/api/tenants') },
  'GET /api/datasets': { status: 200, run: () => get('/api/datasets?tenant=acme') },
  'GET /api/models': { status: 200, run: () => get('/api/models?tenant=acme') },
  'POST /api/datasets/delete': { status: 400, code: 'bad_request', run: () => jsonPost('/api/datasets/delete', {}) },
  'GET /api/diff': { status: 200, run: () => get('/api/diff?tenant=acme&from=week1&to=week2') },
  'GET /api/diff-csv': { status: 200, run: () => get('/api/diff-csv?tenant=acme&from=week1&to=week2') },
  'GET /api/suppressions': { status: 200, run: () => get('/api/suppressions?tenant=contract-x') },
  'POST /api/suppressions': {
    status: 200,
    run: (ctx) => createWithId('/api/suppressions', { tenant: 'contract-x', hunt: 'beaconing', pattern: 'nomatch\\.invalid', note: 'contract' }, ctx, (d) => d?.rule?.id),
  },
  'POST /api/suppressions/delete': {
    status: 200,
    run: (ctx) => jsonPost('/api/suppressions/delete', { tenant: 'contract-x', id: ctx.suppressionId }),
  },
  'GET /api/correlation': { status: 200, run: () => get('/api/correlation?tenant=acme&label=zeek-test') },
  'GET /api/attack-coverage': { status: 200, run: () => get('/api/attack-coverage?tenant=acme&label=zeek-test') },
  'GET /api/quality': { status: 200, run: () => get('/api/quality?tenant=contract-x') },
  'GET /api/feedback': { status: 200, run: () => get('/api/feedback?tenant=contract-x') },
  'POST /api/feedback': {
    status: 200,
    run: (ctx) => createWithId('/api/feedback', { tenant: 'contract-x', hunt: 'beaconing', pattern: 'nomatch\\.invalid', verdict: 'confirmed' }, ctx, (d) => d?.rule?.id),
  },
  'POST /api/feedback/delete': {
    status: 200,
    run: (ctx) => jsonPost('/api/feedback/delete', { tenant: 'contract-x', id: ctx.feedbackId }),
  },
  'GET /api/thresholds': { status: 200, run: () => get('/api/thresholds?tenant=contract-x') },
  'POST /api/thresholds': { status: 200, run: () => jsonPost('/api/thresholds', { tenant: 'contract-x', hunt: 'beaconing', minScore: 1 }) },
  'POST /api/thresholds/delete': { status: 200, run: () => jsonPost('/api/thresholds/delete', { tenant: 'contract-x', hunt: 'beaconing' }) },
  'GET /api/book': { status: 200, run: () => get('/api/book?tenant=contract-x') },
  'POST /api/book/notes': { status: 200, run: () => jsonPost('/api/book/notes', { tenant: 'contract-x', hunt: 'beaconing', subject: 'x.test', detail: 'contract detail', note: 'contract note' }) },
  'POST /api/book/notes/delete': { status: 200, run: () => jsonPost('/api/book/notes/delete', { tenant: 'contract-x', hunt: 'beaconing', subject: 'x.test' }) },
  'POST /api/book/queries': {
    status: 200,
    run: (ctx) => createWithId('/api/book/queries', { tenant: 'contract-x', name: 'contract view', sev: 'high', detector: 'beaconing', sort: 'score', search: '', grouped: false }, ctx, (d) => d?.query?.id),
  },
  'POST /api/book/queries/delete': {
    status: 200,
    run: (ctx) => jsonPost('/api/book/queries/delete', { tenant: 'contract-x', id: ctx.queryId }),
  },
  'GET /api/playbooks': { status: 200, run: () => get('/api/playbooks?tenant=contract-x') },
  'POST /api/playbooks': {
    status: 200,
    run: (ctx) => createWithId('/api/playbooks', { tenant: 'contract-x', name: 'contract playbook', steps: [{ hunt: 'beaconing', note: 'contract step' }] }, ctx, (d) => d?.playbook?.id),
  },
  'POST /api/playbooks/progress': {
    status: 200,
    run: (ctx) => jsonPost('/api/playbooks/progress', { tenant: 'contract-x', id: ctx.playbookId, datasetLabel: 'week1', stepIndex: 1 }),
  },
  'POST /api/playbooks/export': {
    status: 400,
    code: 'bad_request',
    run: (ctx) => jsonPost('/api/playbooks/export', { tenant: 'contract-x', id: ctx.playbookId }),
  },
  'POST /api/playbooks/import': {
    status: 200,
    run: () => jsonPost('/api/playbooks/import', { tenant: 'contract-x', doc: { schema: 'venatic.playbook.v1', playbook: { name: 'imported playbook', steps: [{ hunt: 'scan' }] } } }),
  },
  'POST /api/playbooks/delete': {
    status: 200,
    run: (ctx) => jsonPost('/api/playbooks/delete', { tenant: 'contract-x', id: ctx.playbookId }),
  },
  'GET /api/iobs': { status: 200, run: () => get('/api/iobs?tenant=contract-x') },
  'POST /api/iobs': {
    status: 200,
    run: (ctx) => createWithId('/api/iobs', { tenant: 'acme', name: 'contract iob', hunt: 'beaconing', params: { 'min-conns': 10 }, description: 'contract indicator' }, ctx, (d) => d?.iob?.id),
  },
  'POST /api/iobs/evaluate': {
    status: 200,
    run: (ctx) => jsonPost('/api/iobs/evaluate', { tenant: 'acme', label: 'zeek-test', id: ctx.iobId }),
  },
  'POST /api/iobs/export': { status: 200, run: () => jsonPost('/api/iobs/export', { tenant: 'contract-x' }) },
  'POST /api/iobs/import': {
    status: 200,
    run: () => jsonPost('/api/iobs/import', {
      tenant: 'contract-x',
      doc: {
        type: 'bundle', spec_version: '2.1', id: 'bundle--00000000-0000-5000-8000-000000000000',
        objects: [{
          type: 'x-oca-detection', spec_version: '2.1', id: 'x-oca-detection--00000000-0000-5000-8000-000000000001',
          name: 'contract imported iob', description: 'contract indicator',
          analytic: { type: 'venatic hunt - base64 encoded JSON', rule: Buffer.from(JSON.stringify({ engine: 'venatic', version: 1, hunt: 'scan', params: {}, minScore: null, enabled: true })).toString('base64') },
        }],
      },
    }),
  },
  'POST /api/iobs/delete': { status: 200, run: (ctx) => jsonPost('/api/iobs/delete', { tenant: 'acme', id: ctx.iobId }) },
  'GET /api/intel': { status: 200, run: () => get('/api/intel?tenant=contract-x') },
  'POST /api/intel': {
    status: 200,
    run: (ctx) => createWithId('/api/intel', { tenant: 'contract-x', value: '198.51.100.7' }, ctx, (d) => d?.indicator?.id),
  },
  'POST /api/intel/delete': { status: 200, run: (ctx) => jsonPost('/api/intel/delete', { tenant: 'contract-x', id: ctx.intelId }) },
  'GET /api/schedules': { status: 200, run: () => get('/api/schedules?tenant=acme') },
  'GET /api/schedule-runs': { status: 200, run: () => get('/api/schedule-runs?tenant=acme') },
  'POST /api/schedules': {
    status: 200,
    run: (ctx) => createWithId('/api/schedules', { tenant: 'acme', hunt: 'beaconing', everyMinutes: 60 }, ctx, (d) => d?.schedule?.id),
  },
  'POST /api/schedules/delete': {
    status: 200,
    run: (ctx) => jsonPost('/api/schedules/delete', { tenant: 'acme', id: ctx.scheduleId }),
  },
  'POST /api/schedules/run': { status: 400, code: 'bad_request', run: () => jsonPost('/api/schedules/run', { tenant: 'acme', id: 999999 }) },
  'POST /api/run-all': { status: 400, code: 'bad_request', run: () => jsonPost('/api/run-all', {}) },
  'GET /api/diagnostics': { status: 200, run: () => get('/api/diagnostics') },
  'GET /api/activity': { status: 200, run: () => get('/api/activity?tenant=acme&limit=5') },
  'GET /api/jobs': { status: 400, code: 'bad_request', run: () => get('/api/jobs') },
  'GET /api/job': { status: 400, code: 'bad_request', run: () => get('/api/job') },
  'POST /api/jobs/cancel': { status: 400, code: 'bad_request', run: () => jsonPost('/api/jobs/cancel', {}) },
  'POST /api/jobs/retry': { status: 400, code: 'bad_request', run: () => jsonPost('/api/jobs/retry', {}) },
  'GET /api/hunts': { status: 200, run: () => get('/api/hunts?tenant=acme') },
  'GET /api/hunt-catalog': { status: 200, run: () => get('/api/hunt-catalog') },
  'GET /api/contracts': { status: 200, run: () => get('/api/contracts') },
  'GET /api/hunt': { status: 200, run: () => get('/api/hunt?tenant=acme&label=zeek-test&hunt=ensemble&limit=10') },
  'GET /api/inventory': { status: 200, run: () => get('/api/inventory?tenant=acme&label=zeek-test') },
  'GET /api/netmap': { status: 200, run: () => get('/api/netmap?tenant=acme&label=zeek-test') },
  'POST /api/import-inventory': { status: 400, code: 'bad_request', run: () => jsonPost('/api/import-inventory', {}) },
  'GET /api/zeek-assets': { status: 200, run: () => get('/api/zeek-assets?tenant=acme') },
  'GET /api/assets': { status: 200, run: () => get('/api/assets?tenant=acme') },
  'GET /api/profile': { status: 200, run: () => get('/api/profile?tenant=acme') },
  'GET /api/host': { status: 200, run: () => get('/api/host?tenant=acme&ip=10.0.0.5') },
  'GET /api/events-csv': { status: 200, run: () => get('/api/events-csv?tenant=acme&label=zeek-test') },
  'GET /api/events': { status: 200, run: () => get('/api/events?tenant=acme&label=zeek-test&limit=5') },
};

test('API_ROUTES registry matches every route in server.ts', () => {
  const src = readFileSync(join(root, 'src', 'web', 'server.ts'), 'utf8');
  const found: { method: string; path: string }[] = [];
  const re = /url\.pathname === '([^']+)'/g;
  let m = re.exec(src);
  while (m) {
    const lineStart = src.lastIndexOf('\n', m.index) + 1;
    const next = src.indexOf('\n', m.index);
    const line = src.slice(lineStart, next < 0 ? undefined : next);
    const method = /req\.method === '(GET|POST)' &&/.exec(line);
    found.push({ method: method ? method[1] : 'ANY', path: m[1] });
    m = re.exec(src);
  }
  assert.deepEqual(API_ROUTES.map((r) => ({ method: r.method, path: r.path })), found);
});

test('every API route returns the documented envelope and content type', async () => {
  const keys = API_ROUTES.map((r) => `${r.method === 'ANY' ? 'GET' : r.method} ${r.path}`);
  assert.deepEqual(Object.keys(probes).sort(), [...keys].sort(), 'probe table covers every registered route exactly once');
  const ctx: ProbeCtx = {};
  try {
    for (const route of API_ROUTES) {
      const key = `${route.method === 'ANY' ? 'GET' : route.method} ${route.path}`;
      const probe = probes[key];
      const res = await probe.run(ctx);
      assert.equal(res.status, probe.status, `${key} status`);
      if (probe.status >= 400) {
        assert.match(res.headers.get('content-type') ?? '', /application\/json/, `${key} error content-type`);
        const body = await res.json() as { error?: unknown; code?: unknown };
        assert.equal(typeof body.error, 'string', `${key} error string`);
        assert.ok(String(body.error).length > 0, `${key} error non-empty`);
        assert.ok(API_ERROR_CODES.includes(body.code as ApiErrorCode), `${key} code in contract (${String(body.code)})`);
        if (probe.code) assert.equal(body.code, probe.code, `${key} expected code`);
      } else if (route.response === 'json') {
        assert.match(res.headers.get('content-type') ?? '', /application\/json/, `${key} json content-type`);
        const body = await res.json() as Record<string, unknown>;
        assert.ok(body !== null && typeof body === 'object', `${key} JSON body`);
        assert.equal('error' in body, false, `${key} success body is not an error envelope`);
      } else {
        assert.match(res.headers.get('content-type') ?? '', probe.type ?? contentTypeFor(route.response), `${key} content-type`);
        await res.text();
      }
    }
  } finally {
    if (ctx.stageDir) rmSync(ctx.stageDir, { recursive: true, force: true });
  }
});

test('error envelope carries stable codes for auth, missing routes and missing input', async () => {
  const notFound = await get('/api/does-not-exist');
  assert.equal(notFound.status, 404);
  assert.deepEqual(await notFound.json(), { error: 'not found', code: 'not_found' });

  const missing = await get('/api/models');
  assert.equal(missing.status, 400);
  const missingBody = await missing.json() as { error: string; code: string };
  assert.match(missingBody.error, /tenant is required/);
  assert.equal(missingBody.code, 'bad_request');

  const crossSite = await fetch(`${base}/api/import-sample`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
    body: '{}',
  });
  assert.equal(crossSite.status, 403);
  assert.equal((await crossSite.json() as { code: string }).code, 'forbidden');

  const locked = await startServe({ db: dbPath, port: 0, open: false, password: 'contract-pw' });
  try {
    const unauthorized = await fetch(`http://127.0.0.1:${locked.port}/api/tenants`);
    assert.equal(unauthorized.status, 401);
    const body = await unauthorized.json() as { code: string };
    assert.equal(body.code, 'unauthorized');
  } finally {
    locked.close();
  }

  assert.equal(errorCodeForStatus(409), 'conflict');
  assert.equal(errorCodeForStatus(413), 'payload_too_large');
  assert.equal(errorCodeForStatus(500), 'internal_error');
  assert.equal(errorCodeForStatus(502), 'bad_gateway');
  assert.deepEqual(apiContracts().errors.codes, [...API_ERROR_CODES]);
});

test('CSV columns are shared by contracts, server, CLI and UI', async () => {
  const contracts = apiContracts();
  assert.deepEqual(contracts.csv.queue, [...QUEUE_CSV_COLUMNS]);
  assert.deepEqual(contracts.csv.events, [...EVENT_CSV_COLUMNS]);
  assert.deepEqual(contracts.csv.diff.dns, [...diffCsvColumns('dns')]);
  assert.deepEqual(contracts.csv.diff.events, [...diffCsvColumns('events')]);

  const served = await get('/api/contracts');
  assert.equal(served.status, 200);
  assert.deepEqual(await served.json(), JSON.parse(JSON.stringify(contracts)));

  const app = assembleAppHtml();
  assert.equal(app.includes('score,detector,subject,why'), false, 'queue CSV header is not hardcoded in the UI');
  assert.ok(app.includes('state.contracts.csv.queue'), 'UI reads queue columns from /api/contracts');
  const serverSrc = readFileSync(join(root, 'src', 'web', 'server.ts'), 'utf8');
  const indexSrc = readFileSync(join(root, 'src', 'index.ts'), 'utf8');
  assert.equal(serverSrc.includes("'count_baseline'"), false, 'server diff CSV header comes from contracts.ts');
  assert.equal(indexSrc.includes("'count_baseline'"), false, 'CLI diff CSV header comes from contracts.ts');

  const diffCsv = await get('/api/diff-csv?tenant=acme&from=week1&to=week2');
  const diffText = (await diffCsv.text()).replace(/^\uFEFF/, '');
  assert.ok(diffText.startsWith(`${diffCsvColumns('dns').join(',')}\r\n`), 'diff CSV header matches contract');

  const eventsCsv = await get('/api/events-csv?tenant=acme&label=zeek-test');
  const eventsText = (await eventsCsv.text()).replace(/^\uFEFF/, '');
  assert.ok(eventsText.startsWith(`${EVENT_CSV_COLUMNS.join(',')}\r\n`), 'events CSV header matches contract');
});

test('ensemble findings expose detector version and evidence references', async () => {
  const res = await get('/api/hunt?tenant=acme&label=zeek-test&hunt=ensemble&limit=10');
  assert.equal(res.status, 200);
  const payload = await res.json() as { findings: { rows: Array<Record<string, unknown>> } };
  const rows = payload.findings.rows;
  assert.ok(rows.length > 0, 'ensemble returned findings');
  for (const row of rows) {
    assert.equal(typeof row.hunt, 'string');
    assert.equal(typeof row.subject, 'string');
    assert.equal(typeof row.score, 'number');
    assert.equal(typeof row.detail, 'string');
    assert.match(String(row.detectorVersion), /^.+\@\d+$/, 'detectorVersion has detector@version form');
    const evidence = row.evidence as Array<Record<string, unknown>>;
    assert.ok(Array.isArray(evidence) && evidence.length === 1, 'finding includes one evidence reference');
    assert.deepEqual(evidence[0], { dataset: 'zeek-test', datasetKind: 'events', hunt: row.hunt, subject: row.subject });
  }
  const beacon = rows.find((r) => r.hunt === 'beaconing');
  assert.ok(beacon, 'beaconing finding present');
  assert.equal(beacon.detectorVersion, 'beaconing@1');

  const unit = toFinding({ hunt: 'beaconing', subject: 'a -> b:443', score: 80, detail: 'x' }, { label: 'ev1', kind: 'events' });
  assert.deepEqual(unit, {
    hunt: 'beaconing', subject: 'a -> b:443', score: 80, detail: 'x',
    detectorVersion: 'beaconing@1',
    evidence: [{ dataset: 'ev1', datasetKind: 'events', hunt: 'beaconing', subject: 'a -> b:443' }],
  });
});

test('evidence packs carry detector version and evidence references through', async () => {
  const queueRes = await jsonPost('/api/evidence', { tenant: 'acme', label: 'zeek-test', kind: 'queue', format: 'json', rawLimit: 0 });
  assert.equal(queueRes.status, 200);
  const queuePack = await queueRes.json() as { findings: Array<Record<string, any>> };
  const beacon = queuePack.findings.find((f) => f.hunt === 'beaconing');
  assert.ok(beacon, 'queue evidence pack includes beaconing');
  assert.equal(beacon.detectorVersion, 'beaconing@1');
  assert.equal(beacon.evidence[0].dataset, 'zeek-test');
  assert.equal(beacon.evidence[0].datasetKind, 'events');
  assert.equal(beacon.evidence[0].subject, beacon.subject);

  const findingRes = await jsonPost('/api/evidence', { tenant: 'acme', label: 'zeek-test', kind: 'finding', format: 'json', rawLimit: 0, finding: beacon });
  assert.equal(findingRes.status, 200);
  const findingPack = await findingRes.json() as { findings: Array<Record<string, any>> };
  assert.equal(findingPack.findings[0].detectorVersion, 'beaconing@1');
  assert.deepEqual(findingPack.findings[0].evidence, beacon.evidence);

  const mdRes = await jsonPost('/api/evidence', { tenant: 'acme', label: 'zeek-test', kind: 'finding', format: 'md', rawLimit: 0, finding: beacon });
  assert.equal(mdRes.status, 200);
  assert.match(await mdRes.text(), /detector version: beaconing@1/);

  const badEvidence = await jsonPost('/api/evidence', {
    tenant: 'acme', label: 'zeek-test', kind: 'finding', format: 'html', rawLimit: 0,
    finding: { hunt: 'beaconing', subject: 'x', score: 1, evidence: [{ dataset: 'x' }] },
  });
  assert.equal(badEvidence.status, 400);
  assert.match((await badEvidence.json() as { error: string }).error, /datasetKind is required/);
});

after(() => {
  server.close();
  db.close();
  rmSync(dir, { recursive: true, force: true });
});
