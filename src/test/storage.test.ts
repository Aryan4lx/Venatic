import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset, deleteDataset, cleanupDatasets, SCHEMA_VERSION } from '../store.js';
import { queryEvents, eventQueryPlan } from '../events.js';

function tempDir(t: test.TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'venatic-storage-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('openDb migrates legacy databases to the current schema and backfills the event search index', (t) => {
  const dir = tempDir(t);
  const path = join(dir, 'legacy.db');
  const old = new DatabaseSync(path);
  old.exec(`
    CREATE TABLE datasets (
      id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, label TEXT NOT NULL,
      imported_at TEXT NOT NULL, row_count INTEGER NOT NULL DEFAULT 0, UNIQUE(tenant, label)
    );
    CREATE TABLE events (
      id INTEGER PRIMARY KEY, dataset_id INTEGER NOT NULL, ts INTEGER,
      src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, dst_host TEXT,
      proto TEXT, duration_ms INTEGER, bytes_sent INTEGER, bytes_recv INTEGER,
      rcode TEXT, qtype TEXT, method TEXT, uri TEXT, status INTEGER, user_agent TEXT
    );
    INSERT INTO datasets (id, tenant, label, imported_at, row_count) VALUES (1, 'old', 'legacy', '2026-01-01T00:00:00.000Z', 1);
    INSERT INTO events (dataset_id, ts, dst_host) VALUES (1, 1767225600000, 'legacy-beacon.example');
  `);
  old.close();

  const db = openDb(path);
  try {
    assert.equal((db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, SCHEMA_VERSION);
    const cols = db.prepare('PRAGMA table_info(events)').all() as { name: string }[];
    for (const name of ['src_zone', 'dst_zone', 'dns_answers', 'raw_line', 'tls_version', 'tls_cipher', 'tls_ja3', 'tls_cert_subject', 'tls_cert_issuer']) assert.ok(cols.some((c) => c.name === name), name);
    assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events_fts WHERE events_fts MATCH '\"legacy\"'").get() as { n: number }).n, 1);
    db.prepare("UPDATE datasets SET kind = 'events' WHERE id = 1").run();
    const found = queryEvents(db, 'old', { label: 'legacy', q: 'legacy' });
    assert.equal(found.events.length, 1);
  } finally {
    db.close();
  }

  const reopened = openDb(path);
  try {
    assert.equal((reopened.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, SCHEMA_VERSION);
    assert.equal(queryEvents(reopened, 'old', { label: 'legacy', q: 'legacy' }).events.length, 1);
  } finally {
    reopened.close();
  }
});

test('event search index stays in sync through inserts, updates, deletes and dataset deletion', (t) => {
  const db = openDb(join(tempDir(t), 'fts.db'));
  try {
    const ds = createDataset(db, 'acme', 'ev', 'events');
    const ins = db.prepare('INSERT INTO events (dataset_id, ts, dst_host, raw_line) VALUES (?, ?, ?, ?)');
    const row = ins.run(ds.id, 1767225600000, 'Beacon.example', 'UniqueTokenAlpha');
    const id = Number(row.lastInsertRowid);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'uniquetoken' }).events.length, 1);
    db.prepare('UPDATE events SET raw_line = ? WHERE id = ?').run('UniqueTokenOmega', id);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'alpha' }).events.length, 0);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'omega' }).events.length, 1);
    db.prepare('DELETE FROM events WHERE id = ?').run(id);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'omega' }).events.length, 0);

    ins.run(ds.id, 1767225601000, null, '100% legitimate "quoted" marker');
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: '100%' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'ma' }).events.length, 1); // short queries fall back to LIKE
    deleteDataset(db, ds.id);
    assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events_fts WHERE events_fts MATCH '\"100\"'").get() as { n: number }).n, 0);
  } finally {
    db.close();
  }
});

test('event query plans use FTS for normal searches and indexes for destination/filter queries', (t) => {
  const db = openDb(join(tempDir(t), 'plan.db'));
  try {
    const ds = createDataset(db, 'acme', 'ev', 'events');
    const ins = db.prepare('INSERT INTO events (dataset_id, ts, src_ip, dst_ip, dst_port, dst_host, proto, raw_line) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    for (let i = 0; i < 20; i++) ins.run(ds.id, 1767225600000 + i, '10.0.0.1', '198.51.100.7', 443, `srv${i}.example.com`, 'TCP', `beacon event ${i}`);

    const searchPlan = eventQueryPlan(db, 'acme', { label: 'ev', q: 'beacon' });
    assert.ok(searchPlan.some((line) => line.includes('events_fts')), searchPlan.join('\n'));
    assert.ok(!searchPlan.some((line) => /^SCAN events\b/.test(line)), searchPlan.join('\n'));

    const dstPlan = eventQueryPlan(db, 'acme', { label: 'ev', dst: '198.51.100.7' });
    assert.ok(dstPlan.some((line) => line.includes('idx_events_dst_ts')), dstPlan.join('\n'));
    assert.ok(!dstPlan.some((line) => /^SCAN events\b/.test(line)), dstPlan.join('\n'));

    const portPlan = eventQueryPlan(db, 'acme', { label: 'ev', port: 443 });
    assert.ok(portPlan.some((line) => line.includes('idx_events_port_ts')), portPlan.join('\n'));
    assert.ok(!portPlan.some((line) => /^SCAN events\b/.test(line)), portPlan.join('\n'));

    const protoPlan = eventQueryPlan(db, 'acme', { label: 'ev', proto: 'tcp' });
    assert.ok(protoPlan.some((line) => line.includes('idx_events_proto_lower_ts')), protoPlan.join('\n'));
    assert.ok(!protoPlan.some((line) => /^SCAN events\b/.test(line)), protoPlan.join('\n'));
  } finally {
    db.close();
  }
});

test('cleanupDatasets removes expired datasets, keeps the newest per tenant/kind, and supports dry runs', (t) => {
  const db = openDb(join(tempDir(t), 'retention.db'));
  try {
    const oldEvents = createDataset(db, 'acme', 'old-events', 'events');
    createDataset(db, 'acme', 'old-dns', 'dns');
    const keep = createDataset(db, 'acme', 'new-events', 'events');
    const other = createDataset(db, 'other', 'old-events', 'events');
    db.prepare('UPDATE datasets SET imported_at = ? WHERE id = ?').run('2026-01-01T00:00:00.000Z', oldEvents.id);
    db.prepare('UPDATE datasets SET imported_at = ? WHERE id = ?').run('2026-01-01T00:00:00.000Z', oldEvents.id + 1);
    db.prepare('UPDATE datasets SET imported_at = ? WHERE id = ?').run('2026-12-01T00:00:00.000Z', keep.id);
    db.prepare('UPDATE datasets SET imported_at = ? WHERE id = ?').run('2026-01-01T00:00:00.000Z', other.id);
    db.prepare('INSERT INTO events (dataset_id, ts, raw_line) VALUES (?, ?, ?)').run(oldEvents.id, 1, 'expired-token');
    db.prepare('INSERT INTO events (dataset_id, ts, raw_line) VALUES (?, ?, ?)').run(keep.id, 2, 'kept-token');

    const now = Date.parse('2026-12-18T00:00:00.000Z');
    const dry = cleanupDatasets(db, { olderThanDays: 30, now, dryRun: true });
    assert.deepEqual(dry.deleted.map((d) => d.id), [oldEvents.id]);
    assert.equal(queryEvents(db, 'acme', { label: 'old-events', q: 'expired' }).events.length, 1);

    const result = cleanupDatasets(db, { olderThanDays: 30, now });
    assert.deepEqual(result.deleted.map((d) => d.id), [oldEvents.id]);
    assert.equal((db.prepare('SELECT COUNT(*) AS n FROM datasets WHERE id = ?').get(oldEvents.id) as { n: number }).n, 0);
    assert.equal((db.prepare('SELECT COUNT(*) AS n FROM datasets WHERE id = ?').get(keep.id) as { n: number }).n, 1);
    assert.equal((db.prepare('SELECT COUNT(*) AS n FROM datasets WHERE id = ?').get(other.id) as { n: number }).n, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'new-events', q: 'kept' }).events.length, 1);
    assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events_fts WHERE events_fts MATCH '\"expired\"'").get() as { n: number }).n, 0);

    const tenantOnly = cleanupDatasets(db, { tenant: 'other', olderThanDays: 0, keepLatest: 0, now });
    assert.deepEqual(tenantOnly.deleted.map((d) => d.id), [other.id]);
    assert.equal((db.prepare('SELECT COUNT(*) AS n FROM datasets WHERE tenant = ?').get('acme') as { n: number }).n, 2);
  } finally {
    db.close();
  }
});
