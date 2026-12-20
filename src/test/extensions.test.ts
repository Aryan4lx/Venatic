import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, createDataset } from '../store.js';
import { huntPayload } from '../huntpayload.js';
import { HUNT_NAMES, HUNT_CATALOG } from '../huntcatalog.js';
import { allHuntCatalog, allHuntIds, getLocalHunt, localHuntErrors, localHunts } from '../extensions.js';
import { saveSchedule } from '../schedules.js';
import { handleRunAll } from '../jobops.js';

const cleanup: string[] = [];
after(() => {
  for (const p of cleanup) rmSync(p, { recursive: true, force: true });
});

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  cleanup.push(d);
  return d;
}

function moduleDir(files: Record<string, string>): string {
  const dir = tmp('venatic-mod-');
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
  return dir;
}

async function withModules<T>(dir: string | undefined, fn: () => Promise<T>): Promise<T> {
  const prev = process.env.THREATHUNT_MODULE_DIR;
  if (dir === undefined) delete process.env.THREATHUNT_MODULE_DIR;
  else process.env.THREATHUNT_MODULE_DIR = dir;
  try {
    return await fn();
  } finally {
    if (prev === undefined) delete process.env.THREATHUNT_MODULE_DIR;
    else process.env.THREATHUNT_MODULE_DIR = prev;
  }
}

function demoModule(id = 'demo-unusual'): string {
  return `export default {
  apiVersion: 1,
  id: '${id}',
  label: 'Demo unusual',
  family: 'traffic',
  purpose: 'Finds raw lines containing marker text.',
  defaultSeverity: 'high',
  run(ctx) {
    const rows = ctx.db.prepare('SELECT raw_line FROM events WHERE dataset_id = ?').all(ctx.dataset.id);
    return rows
      .filter((r) => String(r.raw_line).includes('marker'))
      .slice(0, ctx.limit)
      .map((r) => ({ subject: 'host-1', score: 55, detail: String(r.raw_line) }));
  },
};`;
}

function setupDb(): { db: ReturnType<typeof openDb>; dbPath: string; datasetId: number } {
  const dir = tmp('venatic-ext-db-');
  const dbPath = join(dir, 'test.db');
  const db = openDb(dbPath);
  const ds = createDataset(db, 'acme', 'ev1', 'events');
  const ins = db.prepare('INSERT INTO events (dataset_id, raw_line) VALUES (?, ?)');
  ins.run(ds.id, 'marker line one');
  ins.run(ds.id, 'marker line two');
  ins.run(ds.id, 'benign line');
  return { db, dbPath, datasetId: ds.id };
}

test('unset module dir exposes no local hunts and keeps the built-in catalog', async () => {
  await withModules(undefined, async () => {
    assert.equal(localHunts().length, 0);
    assert.deepEqual(localHuntErrors(), []);
    assert.deepEqual(allHuntIds(), [...HUNT_NAMES]);
    assert.deepEqual([...allHuntCatalog()], [...HUNT_CATALOG]);
  });
});

test('local module loads, derives a catalog definition and runs through huntPayload', async () => {
  const dir = moduleDir({ 'demo.mjs': demoModule() });
  const { db, dbPath } = setupDb();
  await withModules(dir, async () => {
    assert.deepEqual(localHuntErrors(), []);
    assert.deepEqual(localHuntIds(), ['demo-unusual']);
    const def = getLocalHunt('demo-unusual')?.def;
    assert.ok(def);
    assert.equal(def.renderer, 'custom');
    assert.equal(def.dataset, 'events');
    assert.equal(def.supportsSchedules, true);
    assert.equal(def.supportsThresholds, false);
    assert.ok(allHuntIds().includes('demo-unusual'));
    assert.ok(allHuntCatalog().some((d) => d.id === 'demo-unusual'));

    const all = (await huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'demo-unusual' }))) as {
      dataset: { label: string };
      findings: { hunt: string; subject: string; score: number; detail: string }[];
    };
    assert.equal(all.dataset.label, 'ev1');
    assert.deepEqual(all.findings.map((f) => f.detail), ['marker line one', 'marker line two']);
    assert.equal(all.findings[0].hunt, 'demo-unusual');
    assert.equal(all.findings[0].score, 55);

    const limited = (await huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'demo-unusual', limit: '1' }))) as {
      findings: unknown[];
    };
    assert.equal(limited.findings.length, 1);

    const sched = saveSchedule(db, 'acme', { hunt: 'demo-unusual', everyMinutes: 60 });
    assert.equal(sched.hunt, 'demo-unusual');

    const runAll = (await handleRunAll(db, dbPath, { tenant: 'acme', label: 'ev1' }, () => {})) as {
      readiness: { catalog: { id: string }[] };
      byHunt: Record<string, { findings: unknown[] }>;
      errors: string[];
    };
    assert.ok(runAll.readiness.catalog.some((d) => d.id === 'demo-unusual'));
    assert.equal(runAll.byHunt['demo-unusual']?.findings.length, 2);
    assert.deepEqual(runAll.errors.filter((e) => e.includes('demo-unusual')), []);

    // unknown hunts still fail cleanly and now list the local module too
    await assert.rejects(
      huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'nope' })),
      /unknown hunt 'nope'.*demo-unusual/,
    );
  });
  db.close();
});

function localHuntIds(): string[] {
  return localHunts().map((m) => m.def.id);
}

test('local module gets a read-only connection: writes fail', async () => {
  const dir = moduleDir({
    'writer.mjs': `export default {
  apiVersion: 1,
  id: 'writes-db',
  label: 'Writer',
  family: 'traffic',
  purpose: 'Attempts a write against the store.',
  defaultSeverity: 'low',
  run(ctx) {
    ctx.db.exec("INSERT INTO events (dataset_id, raw_line) VALUES (1, 'evil')");
    return [];
  },
};`,
  });
  const { db, dbPath } = setupDb();
  await withModules(dir, async () => {
    await assert.rejects(
      huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'writes-db' })),
      /readonly/i,
    );
  });
  const count = (db.prepare('SELECT COUNT(*) AS n FROM events').get() as { n: number }).n;
  assert.equal(count, 3);
  db.close();
});

test('bad output from a module is rejected, not passed through', async () => {
  const dir = moduleDir({
    'bad-output.mjs': `export default {
  apiVersion: 1,
  id: 'bad-output',
  label: 'Bad output',
  family: 'traffic',
  purpose: 'Returns invalid findings.',
  defaultSeverity: 'low',
  run() { return [{ subject: 'x', score: 200, detail: 'out of range' }]; },
};`,
    'not-array.mjs': `export default {
  apiVersion: 1,
  id: 'not-array',
  label: 'Not array',
  family: 'traffic',
  purpose: 'Returns a non-array.',
  defaultSeverity: 'low',
  run() { return { subject: 'x', score: 1, detail: '' }; },
};`,
  });
  const { db, dbPath } = setupDb();
  await withModules(dir, async () => {
    await assert.rejects(
      huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'bad-output' })),
      /score must be a number between 0 and 100/,
    );
    await assert.rejects(
      huntPayload(db, dbPath, 'acme', new URLSearchParams({ hunt: 'not-array' })),
      /must return an array/,
    );
  });
  db.close();
});

test('loader isolates bad modules and reports validation errors', async () => {
  const dir = moduleDir({
    'good.mjs': demoModule('good-local'),
    'collision.mjs': demoModule('beaconing'),
    'bad-id.mjs': demoModule('Not A Slug'),
    'bad-api.mjs': `export default { apiVersion: 2, id: 'future', run() { return []; } };`,
    'oversized.mjs': `// ${'x'.repeat(300 * 1024)}\nexport default {};\n`,
  });
  await withModules(dir, async () => {
    assert.deepEqual(localHuntIds(), ['good-local']);
    const errors = localHuntErrors().join('\n');
    assert.match(errors, /collision\.mjs.*collides with a built-in hunt/);
    assert.match(errors, /bad-id\.mjs.*must be lowercase/);
    assert.match(errors, /bad-api\.mjs.*unsupported apiVersion/);
    assert.match(errors, /oversized\.mjs.*too large/);
  });
});

test('symlinked module files are rejected', { skip: process.platform === 'win32' }, async () => {
  const outside = moduleDir({ 'real.mjs': demoModule('linked-local') });
  const dir = tmp('venatic-mod-link-');
  symlinkSync(join(outside, 'real.mjs'), join(dir, 'link.mjs'));
  await withModules(dir, async () => {
    assert.deepEqual(localHuntIds(), []);
    assert.match(localHuntErrors().join('\n'), /link\.mjs: symlinks are not allowed/);
  });
});
