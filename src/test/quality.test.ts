import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../store.js';
import { setFeedback } from '../feedback.js';
import { addSuppression } from '../suppressions.js';
import { setThreshold } from '../thresholds.js';
import { qualityReport } from '../quality.js';

function withDb<T>(fn: (db: ReturnType<typeof openDb>) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'th-quality-'));
  const db = openDb(join(dir, 'quality.db'));
  try {
    return fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

test('quality: empty tenant returns zero rates and no suggestions', () => {
  withDb((db) => {
    const r = qualityReport(db, 'acme', { now: new Date('2026-12-19T12:00:00Z') });
    assert.equal(r.tenant, 'acme');
    assert.deepEqual(r.totals, { confirmed: 0, falsePositive: 0, needsFollowUp: 0, total: 0 });
    assert.deepEqual(r.byHunt, []);
    assert.deepEqual(r.byPattern, []);
    assert.deepEqual(r.suggestions, []);
    assert.deepEqual(r.digest.counts, r.totals);
    assert.equal(r.digest.days, 7);
    assert.throws(() => qualityReport(db, '  '), /tenant is required/);
  });
});

test('quality: aggregates per hunt and pattern with decided-set rates', () => {
  withDb((db) => {
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.5 -> 203.0.113.66', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.6 -> 203.0.113.67', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.7 -> 203.0.113.68', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.8 -> 203.0.113.69', verdict: 'confirmed' });
    setFeedback(db, 'acme', { hunt: 'scan', pattern: '10.0.0.9', verdict: 'confirmed' });
    setFeedback(db, 'acme', { hunt: 'scan', pattern: '10.0.0.10', verdict: 'needs-follow-up', note: 'check ticket' });
    setFeedback(db, 'other', { hunt: 'beaconing', pattern: 'x', verdict: 'false-positive' });

    const r = qualityReport(db, 'acme', { now: new Date('2026-12-19T12:00:00Z') });
    assert.deepEqual(r.totals, { confirmed: 2, falsePositive: 3, needsFollowUp: 1, total: 6 });
    const beacon = r.byHunt.find((h) => h.hunt === 'beaconing');
    assert.deepEqual(beacon, { hunt: 'beaconing', confirmed: 1, falsePositive: 3, needsFollowUp: 0, total: 4, falsePositiveRate: 75, confirmRate: 25 });
    const scan = r.byHunt.find((h) => h.hunt === 'scan');
    assert.deepEqual(scan, { hunt: 'scan', confirmed: 1, falsePositive: 0, needsFollowUp: 1, total: 2, falsePositiveRate: 0, confirmRate: 100 });
    assert.equal(r.byPattern.length, 6);
    assert.equal(r.byPattern.find((p) => p.pattern === '10.0.0.10')?.note, 'check ticket');
  });
});

test('quality: suggests suppression and threshold tuning without applying anything', () => {
  withDb((db) => {
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.5 -> 203.0.113.66', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.6 -> 203.0.113.67', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.7 -> 203.0.113.68', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'scan', pattern: '198.51.100.7', verdict: 'false-positive' });
    addSuppression(db, 'acme', { hunt: 'scan', pattern: '198.51.100.7', note: 'known scanner' });
    setThreshold(db, 'acme', 'beaconing', 60);

    const r = qualityReport(db, 'acme', { now: new Date('2026-12-19T12:00:00Z') });
    const threshold = r.suggestions.find((s) => s.kind === 'threshold');
    assert.ok(threshold, 'threshold suggestion present');
    assert.equal(threshold.hunt, 'beaconing');
    assert.equal(threshold.currentMinScore, 60);
    assert.equal(threshold.suggestedMinScore, 70);
    assert.match(threshold.reason, /3 of 3 decided dispositions/);
    const suppress = r.suggestions.filter((s) => s.kind === 'suppress');
    assert.equal(suppress.length, 3, 'only uncovered false-positive patterns are suggested');
    assert.ok(suppress.every((s) => s.hunt === 'beaconing'));
    assert.ok(suppress.some((s) => s.pattern === '10.0.0.5 -> 203.0.113.66'));

    // suggestions never mutate tenant state
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM suppressions WHERE tenant = 'acme'").get()!.n, 1);
    assert.equal(db.prepare("SELECT min_score FROM hunt_thresholds WHERE tenant = 'acme' AND hunt = 'beaconing'").get()!.min_score, 60);
  });
});

test('quality: wildcard feedback and threshold edge cases', () => {
  withDb((db) => {
    setFeedback(db, 'acme', { hunt: '*', pattern: '203.0.113.*', verdict: 'false-positive' });
    addSuppression(db, 'acme', { hunt: 'beaconing', pattern: '203.0.113.*', note: 'partial only' });
    const r = qualityReport(db, 'acme', { now: new Date('2026-12-19T12:00:00Z') });
    assert.equal(r.suggestions.filter((s) => s.kind === 'suppress').length, 1, 'hunt-scoped suppression does not cover wildcard feedback');
    assert.equal(r.suggestions.filter((s) => s.kind === 'threshold').length, 0, 'wildcard feedback has no single hunt to threshold');

    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.1', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.2', verdict: 'false-positive' });
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.3', verdict: 'false-positive' });
    setThreshold(db, 'acme', 'beaconing', 100);
    const capped = qualityReport(db, 'acme', { now: new Date('2026-12-19T12:00:00Z') });
    assert.equal(capped.suggestions.filter((s) => s.kind === 'threshold').length, 0, 'no raise above 100');
  });
});

test('quality: digest covers the trailing window only', () => {
  withDb((db) => {
    setFeedback(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.5', verdict: 'confirmed' });
    setFeedback(db, 'acme', { hunt: 'scan', pattern: '10.0.0.6', verdict: 'needs-follow-up', note: 'open' });
    db.prepare("UPDATE finding_feedback SET updated_at = '2026-12-18 10:00:00' WHERE pattern = '10.0.0.5'").run();
    db.prepare("UPDATE finding_feedback SET updated_at = '2026-12-10 10:00:00' WHERE pattern = '10.0.0.6'").run();
    const r = qualityReport(db, 'acme', { days: 7, now: new Date('2026-12-19T12:00:00Z') });
    assert.deepEqual(r.digest.counts, { confirmed: 1, falsePositive: 0, needsFollowUp: 0, total: 1 });
    assert.deepEqual(r.digest.hunts, ['beaconing']);
    assert.deepEqual(r.digest.needsFollowUp, []);
    assert.equal(r.digest.since, '2026-12-12T12:00:00.000Z');

    const all = qualityReport(db, 'acme', { days: 30, now: new Date('2026-12-19T12:00:00Z') });
    assert.equal(all.digest.counts.total, 2);
    assert.equal(all.digest.needsFollowUp.length, 1);
    assert.equal(all.digest.needsFollowUp[0].pattern, '10.0.0.6');
  });
});
