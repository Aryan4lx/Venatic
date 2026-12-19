import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../store.js';
import { huntPayload } from '../huntpayload.js';
import { HUNT_CATALOG } from '../huntcatalog.js';
import { EVAL_FIXTURES } from './evals/fixtures.js';

const GOLDEN_URL = new URL('./evals/golden.json', import.meta.url);

function extractFindings(hunt: string, payload: unknown): unknown[] {
  const p = payload as { findings?: unknown; rows?: unknown };
  if (hunt === 'dns-clusters') {
    const r = p.findings as { clusters?: unknown[] } | undefined;
    return r?.clusters ?? [];
  }
  if (Array.isArray(p.findings)) return p.findings;
  const nested = p.findings as { rows?: unknown } | undefined;
  if (nested && Array.isArray(nested.rows)) return nested.rows;
  if (Array.isArray(p.rows)) return p.rows;
  return p.findings == null ? [] : [p.findings];
}

function containsMarker(finding: unknown, markers: string[]): boolean {
  const text = JSON.stringify(finding);
  return markers.some((m) => text.includes(m));
}

test('every hunt catalog entry has one labeled fixture with benign and adversarial cases', () => {
  const catalogIds = HUNT_CATALOG.map((h) => h.id);
  const fixtureIds = EVAL_FIXTURES.map((f) => f.hunt);
  assert.deepEqual([...fixtureIds].sort(), [...catalogIds].sort(), 'fixtures must match HUNT_CATALOG exactly');
  assert.equal(new Set(fixtureIds).size, fixtureIds.length, 'duplicate fixture hunts');
  for (const fixture of EVAL_FIXTURES) {
    assert.ok(fixture.explanation.length > 10, `${fixture.hunt}: explanation is missing`);
    assert.ok(fixture.adversarial.length > 0, `${fixture.hunt}: needs adversarial markers`);
    assert.ok(fixture.benign.length > 0, `${fixture.hunt}: needs benign markers`);
  }
});

test('hunt fixtures meet precision/recall budgets and match golden outputs', async () => {
  const update = process.env.UPDATE_EVAL_GOLDENS === '1';
  let golden: Record<string, { findings: unknown[]; tp: number; fp: number }> = {};
  if (!update) golden = JSON.parse(readFileSync(GOLDEN_URL, 'utf8')) as typeof golden;
  const next: typeof golden = {};

  for (const fixture of EVAL_FIXTURES) {
    const dir = mkdtempSync(join(tmpdir(), `venatic-eval-${fixture.hunt}-`));
    const dbPath = join(dir, 'test.db');
    const db = openDb(dbPath);
    try {
      // Ranked hunts return the whole population; evaluate the top decision by default.
      const q = new URLSearchParams({ hunt: fixture.hunt, limit: '1' });
      for (const [k, v] of Object.entries(fixture.params ?? {})) q.set(k, v);
      let payload: unknown;
      try {
        await fixture.setup({ db, dbPath, tenant: 't1' });
        payload = await huntPayload(db, dbPath, 't1', q);
      } catch (e) {
        throw new Error(`${fixture.hunt}: ${(e as Error).message}`, { cause: e });
      }
      const findings = extractFindings(fixture.hunt, payload);

      for (const marker of fixture.adversarial) {
        assert.ok(
          findings.some((f) => containsMarker(f, [marker])),
          `${fixture.hunt}: adversarial marker '${marker}' not found in findings:\n${JSON.stringify(findings, null, 2)}`,
        );
      }
      for (const marker of fixture.benign) {
        assert.ok(
          !findings.some((f) => containsMarker(f, [marker])),
          `${fixture.hunt}: benign marker '${marker}' appeared in findings:\n${JSON.stringify(findings, null, 2)}`,
        );
      }
      const tp = findings.filter((f) => containsMarker(f, fixture.adversarial)).length;
      const fp = findings.filter((f) => !containsMarker(f, fixture.adversarial)).length;
      assert.ok(
        fp <= (fixture.fpBudget ?? 0),
        `${fixture.hunt}: false-positive budget exceeded (${fp} > ${fixture.fpBudget ?? 0}):\n${JSON.stringify(findings, null, 2)}`,
      );
      const goldenFindings = fixture.golden ? fixture.golden(findings) : findings;
      next[fixture.hunt] = { findings: goldenFindings, tp, fp };
      if (!update) {
        assert.equal(
          JSON.stringify(next[fixture.hunt], null, 2),
          JSON.stringify(golden[fixture.hunt] ?? null, null, 2),
          `${fixture.hunt}: golden output changed (set UPDATE_EVAL_GOLDENS=1 to refresh after reviewing)`,
        );
      }
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }

  if (update) writeFileSync(GOLDEN_URL, `${JSON.stringify(next, null, 2)}\n`);
});
