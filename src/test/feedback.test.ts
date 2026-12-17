import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../store.js';
import {
  adjustFeedbackScore,
  applyFeedbackDnsClusterResult,
  applyFeedbackEnsembleRows,
  applyFeedbackRows,
  listFeedback,
  removeFeedback,
  setFeedback,
  type FindingFeedback,
} from '../feedback.js';

function withDb<T>(fn: (db: ReturnType<typeof openDb>) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'th-feedback-'));
  const db = openDb(join(dir, 'feedback.db'));
  try {
    return fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

function rule(id: number, hunt: string, pattern: string, verdict: FindingFeedback['verdict'] = 'confirmed'): FindingFeedback {
  return {
    id,
    tenant: 'acme',
    hunt,
    pattern,
    verdict,
    note: '',
    createdAt: '2026-12-17 00:00:00',
    updatedAt: '2026-12-17 00:00:00',
  };
}

test('feedback: upsert, list ordering, tenant isolation and validation errors', () => {
  withDb((db) => {
    assert.deepEqual(listFeedback(db, 'acme'), []);
    const first = setFeedback(db, 'acme', { pattern: ' 203.0.113.66 ', verdict: ' CONFIRMED ', note: 'known C2 lab fixture' });
    assert.equal(first.hunt, '*');
    assert.equal(first.pattern, '203.0.113.66');
    assert.equal(first.verdict, 'confirmed');
    assert.equal(first.note, 'known C2 lab fixture');
    assert.ok(first.createdAt);

    const updated = setFeedback(db, 'acme', { pattern: '203.0.113.66', verdict: 'false-positive' });
    assert.equal(updated.id, first.id);
    assert.equal(updated.note, 'known C2 lab fixture');
    assert.equal(updated.verdict, 'false-positive');

    const followUp = setFeedback(db, 'acme', { pattern: '203.0.113.66', verdict: 'needs-follow-up' });
    assert.equal(followUp.id, first.id);
    assert.equal(followUp.verdict, 'needs-follow-up');
    assert.equal(followUp.note, 'known C2 lab fixture');

    const beacon = setFeedback(db, 'acme', { hunt: 'beacon', pattern: '203.0.113.66', verdict: 'confirmed' });
    assert.notEqual(beacon.id, first.id);
    setFeedback(db, 'acme', { hunt: 'scan', pattern: '10.0.0.0/24', verdict: 'confirmed', note: 'internal' });
    assert.deepEqual(listFeedback(db, 'acme').map((r) => `${r.hunt}:${r.pattern}`), ['scan:10.0.0.0/24', 'beacon:203.0.113.66', '*:203.0.113.66']);
    assert.deepEqual(listFeedback(db, 'other'), []);

    assert.throws(() => setFeedback(db, '  ', { pattern: 'x', verdict: 'confirmed' }), /tenant is required/);
    assert.throws(() => setFeedback(db, 'acme', { pattern: '  ', verdict: 'confirmed' }), /pattern is required/);
    assert.throws(() => setFeedback(db, 'acme', { pattern: 'x'.repeat(513), verdict: 'confirmed' }), /pattern is too long/);
    assert.throws(() => setFeedback(db, 'acme', { pattern: 'x', verdict: 'maybe' }), /invalid verdict/);
    assert.throws(() => setFeedback(db, 'acme', { hunt: 'bad hunt', pattern: 'x', verdict: 'confirmed' }), /invalid hunt/);
    assert.throws(() => setFeedback(db, 'acme', { pattern: 'x', verdict: 'confirmed', note: 'n'.repeat(513) }), /note is too long/);

    assert.equal(removeFeedback(db, 'other', first.id), false);
    assert.equal(removeFeedback(db, 'acme', first.id), true);
    assert.equal(removeFeedback(db, 'acme', first.id), false);
    assert.throws(() => removeFeedback(db, 'acme', 0), /positive integer/);
    assert.equal(listFeedback(db, 'acme').length, 2);
  });
});

test('feedback: score adjustments clamp and round', () => {
  assert.equal(adjustFeedbackScore(95, 'confirmed'), 100);
  assert.equal(adjustFeedbackScore(72, 'confirmed'), 82);
  assert.equal(adjustFeedbackScore(72, 'false-positive'), 36);
  assert.equal(adjustFeedbackScore(1, 'false-positive'), 1);
  assert.equal(adjustFeedbackScore(0, 'false-positive'), 0);
  assert.equal(adjustFeedbackScore(72, 'needs-follow-up'), 72);
});

test('feedback: legacy two-verdict table migrates without losing rules', () => {
  withDb((db) => {
    db.exec(`CREATE TABLE finding_feedback (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tenant TEXT NOT NULL,
      hunt TEXT NOT NULL DEFAULT '*',
      pattern TEXT NOT NULL,
      verdict TEXT NOT NULL CHECK (verdict IN ('confirmed', 'false-positive')),
      note TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`);
    db.exec('CREATE UNIQUE INDEX idx_finding_feedback_rule ON finding_feedback(tenant, hunt, pattern COLLATE NOCASE)');
    db.prepare("INSERT INTO finding_feedback (tenant, hunt, pattern, verdict, note) VALUES ('acme', '*', '198.51.100.7', 'confirmed', 'legacy')").run();
    const migrated = listFeedback(db, 'acme');
    assert.equal(migrated.length, 1);
    assert.equal(migrated[0].verdict, 'confirmed');
    assert.equal(migrated[0].note, 'legacy');
    const followUp = setFeedback(db, 'acme', { pattern: '198.51.100.7', verdict: 'needs-follow-up' });
    assert.equal(followUp.verdict, 'needs-follow-up');
    assert.equal(followUp.note, 'legacy');
  });
});

test('feedback: rows are annotated without mutating inputs, honoring aliases and specificity', () => {
  const rules = [
    rule(1, '*', '203.0.113.*', 'false-positive'),
    rule(2, 'dns-cluster', '203.0.113.66', 'confirmed'),
  ];
  assert.equal(rules[0].hunt, '*');
  interface Row { dst_ip?: string; host?: string; score?: number; baseScore?: number; feedback?: string; feedbackPattern?: string }
  const rows: Row[] = [
    { dst_ip: '203.0.113.66', score: 76, host: 'a' },
    { dst_ip: '198.51.100.7', score: 60, host: 'b' },
    { dst_ip: '203.0.113.66', host: 'c' },
    { host: 'd' },
  ];
  const out = applyFeedbackRows(rules, 'dns-clusters', rows);
  assert.equal(out[0].score, 86);
  assert.equal(out[0].baseScore, 76);
  assert.equal(out[0].feedback, 'confirmed');
  assert.equal(out[0].feedbackPattern, '203.0.113.66');
  assert.equal(out[1].score, 60);
  assert.equal(out[1].feedback, undefined);
  assert.deepEqual(out[2], { dst_ip: '203.0.113.66', host: 'c', feedback: 'confirmed', feedbackPattern: '203.0.113.66' });
  assert.ok(!('score' in out[2]));
  assert.deepEqual(out[3], { host: 'd' });
  assert.equal(rows[0].score, 76);
  assert.equal(rows[0].feedback, undefined);
  const scanOnly = [{ ...rule(3, 'scan', '198.51.100.7', 'confirmed'), tenant: 'acme' }];
  assert.deepEqual(applyFeedbackRows(scanOnly, 'beaconing', rows), rows);
  assert.notEqual(applyFeedbackRows(scanOnly, 'beaconing', rows), rows);
});

test('feedback: ensemble and dns-cluster adapters match their finding shapes', () => {
  const rules = [
    rule(1, 'beaconing', '203.0.113.66', 'confirmed'),
    rule(2, 'dns-clusters', 'tunnel.example', 'false-positive'),
  ];
  interface EnsRow { hunt: string; subject: string; detail: string; score: number; baseScore?: number; feedback?: string; feedbackPattern?: string }
  const ensInput: EnsRow[] = [
    { hunt: 'beaconing', subject: '203.0.113.66', detail: 'periodic', score: 80 },
    { hunt: 'scan', subject: '198.51.100.7', detail: 'many ports', score: 50 },
  ];
  const ens = applyFeedbackEnsembleRows(rules, ensInput);
  assert.equal(ens[0].score, 90);
  assert.equal(ens[0].baseScore, 80);
  assert.equal(ens[0].feedback, 'confirmed');
  assert.equal(ens[1].feedback, undefined);
  assert.equal(ens[0].subject, '203.0.113.66');

  const clusters = applyFeedbackDnsClusterResult(rules, {
    clusters: [{ domain: 'tunnel.example', score: 70 }, { domain: 'ok.example', score: 20 }],
    outliers: [{ domain: 'tunnel.example', score: 40 }],
  });
  assert.equal(clusters.clusters[0].score, 35);
  assert.equal((clusters.clusters[0] as { feedback?: string }).feedback, 'false-positive');
  assert.equal(clusters.clusters[1].score, 20);
  assert.equal(clusters.outliers[0].score, 20);
});
