import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { HUNT_CATALOG, HUNT_NAMES, THRESHOLD_HUNTS, getHunt } from '../huntcatalog.js';
import { assembleAppHtml } from '../web/app-assembler.js';

const root = join(import.meta.dirname, '..', '..');

test('hunt catalog is the single source of hunt ids and capabilities', () => {
  const ids = HUNT_CATALOG.map((h) => h.id);
  assert.equal(new Set(ids).size, ids.length, 'hunt ids are unique');
  assert.deepEqual([...HUNT_NAMES], ids);
  assert.deepEqual([...THRESHOLD_HUNTS], HUNT_CATALOG.filter((h) => h.supportsThresholds).map((h) => h.id));
  for (const h of HUNT_CATALOG) {
    assert.ok(h.id && h.label && h.family && h.purpose, `${h.id} has descriptive metadata`);
    assert.equal(typeof h.optionsHelp, 'string', `${h.id} options help is present`);
    assert.ok(h.dataset === 'events' || h.dataset === 'events-or-dns' || h.dataset === 'any');
    assert.ok(h.defaultSeverity === 'high' || h.defaultSeverity === 'medium' || h.defaultSeverity === 'low' || h.defaultSeverity === 'info');
    assert.ok(h.supportsSchedules === true, 'every catalog hunt can be scheduled');
    assert.equal(typeof h.tenantOnly, 'boolean');
    assert.equal(typeof h.supportsSuppressions, 'boolean');
    assert.equal(typeof h.supportsThresholds, 'boolean');
  }
  assert.equal(getHunt('nope'), undefined);
  assert.equal(getHunt('inventory')?.dataset, 'any');
  assert.equal(getHunt('intel')?.dataset, 'events-or-dns');
  assert.equal(getHunt('ml-anomaly')?.requiredModel, 'host');
  assert.equal(getHunt('ml-lines')?.requiredModel, 'logline');
  assert.equal(getHunt('long-conns')?.supportsThresholds, false);
  assert.equal(getHunt('beaconing')?.supportsThresholds, true);
  assert.equal(getHunt('coverage')?.renderer, 'queue-only');
});

test('app.html derives hunt selectors and renderers from the catalog', () => {
  const app = assembleAppHtml();
  for (const legacy of ['SUPPRESSION_HUNTS', 'THRESHOLD_HUNTS', 'SCHEDULE_HUNTS']) {
    assert.equal(app.includes(`const ${legacy}`), false, `${legacy} must not be hardcoded in app.html`);
  }
  assert.ok(app.includes("api('/api/hunt-catalog')"), 'app loads the catalog endpoint');
  assert.ok(app.includes('function applyHuntCatalog('), 'app populates selectors from the catalog');
  const block = app.match(/const HUNT_RENDERERS = \{([\s\S]*?)\n\};/)?.[1] ?? '';
  assert.ok(block, 'HUNT_RENDERERS map exists');
  for (const h of HUNT_CATALOG) {
    if (h.renderer === 'queue-only' || h.renderer === 'ensemble') continue;
    assert.ok(block.includes(`${h.renderer}:`) || block.includes(`'${h.renderer}':`), `renderer key ${h.renderer} for ${h.id} is registered`);
  }
  assert.ok(app.includes('defs.filter((h) => h.renderer !== \'ensemble\''), 'runAll renders in catalog order');
});

test('CLI hunt choices come from the catalog', () => {
  const index = readFileSync(join(root, 'src', 'index.ts'), 'utf8');
  assert.ok(index.includes('choices([...allHuntIds()])'), 'CLI argument choices use catalog ids');
  assert.equal(index.includes("const TENANT_ONLY = new Set("), false, 'tenant-only rules come from the catalog');
});
