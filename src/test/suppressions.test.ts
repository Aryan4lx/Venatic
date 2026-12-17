import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../store.js';
import {
  addSuppression,
  listSuppressions,
  removeSuppression,
  filterSuppressed,
  filterEnsembleRows,
  filterDnsClusterResult,
  filterReportFindings,
  type SuppressionRule,
} from '../suppressions.js';

function withDb<T>(fn: (db: ReturnType<typeof openDb>) => T): T {
  const dir = mkdtempSync(join(tmpdir(), 'th-supp-'));
  const db = openDb(join(dir, 'supp.db'));
  try {
    return fn(db);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

function rule(id: number, hunt: string, pattern: string): SuppressionRule {
  return { id, tenant: 'acme', hunt, pattern, note: '', createdAt: '2026-12-16 00:00:00' };
}

test('suppression rules: add, list, tenant isolation, duplicate and validation errors', () => {
  withDb((db) => {
    assert.deepEqual(listSuppressions(db, 'acme'), []);
    const a = addSuppression(db, 'acme', { hunt: 'Beaconing', pattern: ' 10.0.0.5 ', note: 'known scanner' });
    assert.equal(a.hunt, 'beaconing');
    assert.equal(a.pattern, '10.0.0.5');
    assert.equal(a.note, 'known scanner');
    assert.ok(a.createdAt);
    const b = addSuppression(db, 'acme', { pattern: '*.corp.example' });
    assert.equal(b.hunt, '*');
    assert.equal(listSuppressions(db, 'acme').length, 2);
    assert.deepEqual(listSuppressions(db, 'other'), []);

    assert.throws(() => addSuppression(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.5' }), /already covers/);
    assert.throws(() => addSuppression(db, 'acme', { hunt: 'beaconing', pattern: '10.0.0.5'.toUpperCase() }), /already covers/);
    assert.throws(() => addSuppression(db, 'acme', { pattern: '  ' }), /pattern is required/);
    assert.throws(() => addSuppression(db, 'acme', { pattern: 'x', hunt: 'bad hunt' }), /invalid hunt/);
    assert.throws(() => addSuppression(db, '   ', { pattern: 'x' }), /tenant is required/);
    assert.throws(() => removeSuppression(db, 'acme', 0), /positive integer/);

    assert.equal(removeSuppression(db, 'other', a.id), false);
    assert.equal(removeSuppression(db, 'acme', a.id), true);
    assert.deepEqual(listSuppressions(db, 'acme').map((r) => r.pattern), ['*.corp.example']);
  });
});

test('filterSuppressed matches hunt scoping, globs, pairs, nested arrays and case-insensitively', () => {
  const rules = [
    rule(1, '*', '10.0.0.5'),
    rule(2, 'scan', '*.Example.com'),
    rule(3, 'beaconing', '10.0.0.5 -> 203.0.113.9:443'),
    rule(4, 'dga', 'prod?'),
  ];
  const rows = [
    { src_ip: '10.0.0.5', dst_ip: '198.51.100.1', dst_port: 80 },
    { host: 'WEB.EXAMPLE.COM' }, // web hunt, rule 2 is scan-only -> kept
    { samples: ['a.evil.test', 'b.example.com'] }, // scan hunt, nested array match
    { src_ip: '10.0.0.5', dst_ip: '203.0.113.9', dst_port: 443 }, // beaconing pair
    { subject: 'prod7' },
  ];
  const global = filterSuppressed(rules, 'web', [rows[0]]);
  assert.equal(global.suppressed, 1);
  assert.deepEqual(global.byRule, { 1: 1 });
  assert.deepEqual(global.kept, []);

  const unscoped = filterSuppressed(rules, 'web', [rows[1]]);
  assert.equal(unscoped.suppressed, 0);
  assert.deepEqual(unscoped.kept, [rows[1]]);

  const keepScan = { subject: 'safe.test' };
  const scan = filterSuppressed(rules, 'scan', [rows[1], rows[2], keepScan]);
  assert.equal(scan.suppressed, 2);
  assert.deepEqual(scan.byRule, { 2: 2 });
  assert.deepEqual(scan.kept, [keepScan]);

  const beacon = filterSuppressed(rules, 'beaconing', [rows[3]]);
  assert.equal(beacon.suppressed, 1);
  assert.deepEqual(beacon.byRule, { 1: 1, 3: 1 });
  assert.deepEqual(beacon.kept, []);

  const dga = filterSuppressed(rules, 'dga', [rows[4], { subject: 'production' }]);
  assert.equal(dga.suppressed, 1);
  assert.deepEqual(dga.kept, [{ subject: 'production' }]);

  const none = filterSuppressed([], 'scan', [rows[1]]);
  assert.equal(none.suppressed, 0);
  assert.equal(none.byRule, undefined);
  assert.deepEqual(none.kept, [rows[1]]);
});

test('filterSuppressed matches src -> dst and host:port composites', () => {
  const pair = { src_ip: '10.1.1.1', dst_ip: '10.2.2.2', dst_port: 445 };
  assert.equal(filterSuppressed([rule(1, 'lateral', '10.1.1.1 -> 10.2.2.2')], 'lateral', [pair]).suppressed, 1);
  assert.equal(filterSuppressed([rule(1, 'lateral', '10.2.2.2:445')], 'lateral', [pair]).suppressed, 1);
  assert.equal(filterSuppressed([rule(1, 'lateral', '10.1.1.1 -> 10.2.2.2:445')], 'lateral', [pair]).suppressed, 1);
  const web = { ip: '10.3.3.3', port: 8080 };
  assert.equal(filterSuppressed([rule(1, '*', '10.3.3.3:8080')], 'web', [web]).suppressed, 1);
});

test('filterEnsembleRows respects detector slugs, dns-cluster aliases and ensemble wildcard rules', () => {
  const rows = [
    { hunt: 'beaconing', subject: '10.0.0.5 -> 203.0.113.9:443', score: 90, detail: '45 conns' },
    { hunt: 'scan', subject: '10.0.0.5', score: 60, detail: 'many ports' },
    { hunt: 'dns-cluster', subject: 'abc.evil.test', score: 70, detail: '2 odd names clustered' },
    { hunt: 'web', subject: 'noise.example.com', score: 50, detail: 'routine response' },
  ];
  const rules = [rule(1, 'dns-clusters', '*.evil.test'), rule(2, 'beaconing', '203.0.113.9'), rule(3, 'ensemble', 'routine')];
  const res = filterEnsembleRows(rules, rows);
  assert.equal(res.suppressed, 3);
  assert.deepEqual(res.byRule, { 1: 1, 2: 1, 3: 1 });
  assert.deepEqual(res.kept, [rows[1]]);
});

test('filterDnsClusterResult filters clusters and outliers by qname and keeps result identity when clean', () => {
  const rules = [rule(1, 'dns-clusters', '*.evil.test')];
  const result = {
    uniqueQnames: 10,
    clustered: 2,
    noise: 1,
    clusters: [
      { cluster: 1, size: 2, samples: ['a.evil.test', 'b.good.test'] },
      { cluster: 2, size: 1, samples: ['c.good.test'] },
    ],
    outliers: [
      { qname: 'out.evil.test', rarity: 0.1, entropy: 3 },
      { qname: 'ok.test', rarity: 0.2, entropy: 2 },
    ],
  };
  const filtered = filterDnsClusterResult(rules, result);
  assert.equal(filtered.suppressed, 2);
  assert.deepEqual(filtered.byRule, { 1: 2 });
  assert.equal(filtered.result.uniqueQnames, 10);
  assert.deepEqual(filtered.result.clusters.map((c) => c.cluster), [2]);
  assert.deepEqual(filtered.result.outliers.map((o) => o.qname), ['ok.test']);

  const clean = filterDnsClusterResult([rule(2, 'scan', 'nope')], result);
  assert.equal(clean.suppressed, 0);
  assert.equal(clean.byRule, undefined);
  assert.equal(clean.result, result);
});

test('filterReportFindings keeps summary fields and does not mutate the original report', () => {
  const rules = [rule(1, 'inventory', '10.0.0.5')];
  const report = {
    summary: { hosts: 2, undeclared: 2 },
    findings: [
      { kind: 'undeclared-ip', subject: '10.0.0.5', detail: 'unknown' },
      { kind: 'undeclared-ip', subject: '10.0.0.6', detail: 'unknown' },
    ],
  };
  const res = filterReportFindings(rules, 'inventory', report);
  assert.equal(res.suppressed, 1);
  assert.deepEqual(res.byRule, { 1: 1 });
  assert.equal(res.report.summary.hosts, 2);
  assert.deepEqual(res.report.findings.map((f) => f.subject), ['10.0.0.6']);
  assert.equal(report.findings.length, 2);

  const untouched = filterReportFindings(rules, 'coverage', report);
  assert.equal(untouched.suppressed, 0);
  assert.equal(untouched.report, report);
});
