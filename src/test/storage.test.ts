import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDb, createDataset, deleteDataset, cleanupDatasets, EventWriter, SCHEMA_VERSION, pruneBackups } from '../store.js';
import { queryEvents, eventQueryPlan, eventsCsv, EVENT_CSV_COLUMNS } from '../events.js';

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
    for (const name of NETWORK_TEST_COLUMNS) assert.ok(cols.some((c) => c.name === name), name);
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

const NETWORK_TEST_COLUMNS = [
  'action', 'rule_id', 'rule_name', 'app', 'app_category', 'src_zone_role', 'dst_zone_role', 'user_name',
  'session_id', 'threat_name', 'threat_type', 'severity', 'flow_uid', 'community_id', 'conn_state', 'history',
  'src_pkts', 'dst_pkts', 'nat_src_ip', 'nat_dst_ip', 'nat_src_port', 'nat_dst_port', 'file_hash', 'file_name',
  'mime_type', 'tls_ja3s', 'tls_validation', 'tls_sni_match', 'http_referrer', 'http_status_msg', 'dns_ttls',
  'dns_rejected', 'auth_result', 'error_msg',
];

function seedV3Database(path: string, version = 3): void {
  const old = new DatabaseSync(path);
  old.exec(`
    CREATE TABLE datasets (
      id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, label TEXT NOT NULL,
      imported_at TEXT NOT NULL, row_count INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'dns',
      UNIQUE(tenant, label)
    );
    CREATE TABLE events (
      id INTEGER PRIMARY KEY, dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
      ts INTEGER, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, dst_host TEXT,
      proto TEXT, duration_ms INTEGER, bytes_sent INTEGER, bytes_recv INTEGER, rcode TEXT, qtype TEXT,
      dns_answers TEXT, method TEXT, uri TEXT, status INTEGER, user_agent TEXT,
      tls_version TEXT, tls_cipher TEXT, tls_ja3 TEXT, tls_cert_subject TEXT, tls_cert_issuer TEXT,
      src_zone TEXT, dst_zone TEXT, raw_line TEXT
    );
    CREATE INDEX idx_events_pair ON events(dataset_id, src_ip, dst_ip);
    CREATE INDEX idx_events_host ON events(dataset_id, dst_host);
    CREATE INDEX idx_events_ts ON events(dataset_id, ts);
    CREATE VIRTUAL TABLE events_fts USING fts5(
      src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line,
      content='events', content_rowid='id', tokenize='trigram'
    );
    CREATE TRIGGER events_fts_ai AFTER INSERT ON events BEGIN
      INSERT INTO events_fts(rowid, src_ip, dst_ip, dst_host, uri, user_agent, dns_answers, tls_ja3, tls_cert_subject, tls_cert_issuer, raw_line)
      VALUES (new.id, new.src_ip, new.dst_ip, new.dst_host, new.uri, new.user_agent, new.dns_answers, new.tls_ja3, new.tls_cert_subject, new.tls_cert_issuer, new.raw_line);
    END;
    INSERT INTO datasets (id, tenant, label, imported_at, row_count, kind) VALUES (1, 'acme', 'v3-events', '2026-01-01T00:00:00.000Z', 2, 'events');
    INSERT INTO events (id, dataset_id, ts, src_ip, dst_ip, dst_host) VALUES (1, 1, 1767225600000, '10.0.0.1', '198.51.100.7', 'one.example');
    INSERT INTO events (id, dataset_id, ts, src_ip, dst_ip, dst_host) VALUES (2, 1, 1767225601000, '10.0.0.2', '198.51.100.8', 'two.example');
    PRAGMA user_version = ${version};
  `);
  old.close();
}

test('openDb backs up an existing database before migrating it', (t) => {
  const dir = tempDir(t);
  const path = join(dir, 'app.db');
  seedV3Database(path);
  const db = openDb(path);
  db.close();
  const backups = readdirSync(dir).filter((n) => n.startsWith('app.db.backup-v3-'));
  assert.equal(backups.length, 1);
  assert.match(backups[0], /^app\.db\.backup-v3-\d{8}-\d{6}$/);
  const backup = new DatabaseSync(join(dir, backups[0]), { readOnly: true });
  try {
    assert.equal((backup.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, 3);
    assert.equal((backup.prepare('SELECT COUNT(*) AS n FROM events').get() as { n: number }).n, 2);
  } finally { backup.close(); }
  const main = new DatabaseSync(path, { readOnly: true });
  try { assert.equal((main.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, SCHEMA_VERSION); } finally { main.close(); }

  const old1 = join(dir, 'old1.db');
  seedV3Database(old1, 1);
  const db1 = openDb(old1);
  db1.close();
  assert.equal(readdirSync(dir).filter((n) => n.startsWith('old1.db.backup-v1-')).length, 1);

  const fresh = join(dir, 'fresh.db');
  const dbFresh = openDb(fresh);
  dbFresh.close();
  assert.equal(readdirSync(dir).filter((n) => n.startsWith('fresh.db.backup-')).length, 0);
});

test('openDb keeps only the three newest pre-migration backups', (t) => {
  const dir = tempDir(t);
  const path = join(dir, 'rot.db');
  seedV3Database(path);
  for (let i = 0; i < 4; i++) {
    if (i > 0) {
      const raw = new DatabaseSync(path);
      raw.exec('PRAGMA user_version = 3');
      raw.close();
    }
    const db = openDb(path);
    db.close();
  }
  assert.equal(readdirSync(dir).filter((n) => n.startsWith('rot.db.backup-v3-')).length, 3);
});

test('pruneBackups keeps the newest three matching files and leaves others alone', (t) => {
  const dir = tempDir(t);
  const names = ['x.db.backup-v1-20260101-000001', 'x.db.backup-v1-20260102-000001', 'x.db.backup-v1-20260103-000001', 'x.db.backup-v1-20260104-000001'];
  for (const n of names) writeFileSync(join(dir, n), 'x');
  writeFileSync(join(dir, 'other.db.backup-v1-20200101-000001'), 'keep');
  writeFileSync(join(dir, 'x.db'), 'keep-main');
  const removed = pruneBackups(dir, 'x.db', 3);
  assert.equal(removed.length, 1);
  assert.equal(existsSync(join(dir, names[0])), false);
  assert.equal(existsSync(join(dir, 'other.db.backup-v1-20200101-000001')), true);
  assert.equal(existsSync(join(dir, 'x.db')), true);
});

test('openDb aborts before migrating when the pre-migration backup fails', { skip: process.platform === 'win32' ? 'chmod read-only directory semantics are unreliable on Windows' : false }, (t) => {
  const dir = tempDir(t);
  const path = join(dir, 'locked.db');
  seedV3Database(path);
  chmodSync(dir, 0o555);
  try {
    assert.throws(() => openDb(path), /pre-migration backup failed/);
  } finally { chmodSync(dir, 0o755); }
  const raw = new DatabaseSync(path, { readOnly: true });
  try { assert.equal((raw.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, 3); } finally { raw.close(); }
});

test('openDb creates schema v4 with the network columns and filter indexes', (t) => {
  const db = openDb(join(tempDir(t), 'fresh.db'));
  try {
    assert.equal((db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, 4);
    const cols = (db.prepare('PRAGMA table_info(events)').all() as { name: string }[]).map((c) => c.name);
    for (const name of NETWORK_TEST_COLUMNS) assert.ok(cols.includes(name), name);
    const indexes = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'events'").all() as { name: string }[]).map((r) => r.name);
    for (const name of ['idx_events_action_ts', 'idx_events_app_ts', 'idx_events_rule_ts', 'idx_events_file_hash', 'idx_events_user', 'idx_events_flow_uid']) {
      assert.ok(indexes.includes(name), name);
    }
  } finally {
    db.close();
  }
});

test('openDb migrates v3 databases to v4, keeps rows and rebuilds FTS over the new columns', (t) => {
  const path = join(tempDir(t), 'v3.db');
  seedV3Database(path);
  const hash = 'a'.repeat(64);
  const db = openDb(path);
  try {
    assert.equal((db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, 4);
    assert.equal((db.prepare('SELECT COUNT(*) AS n FROM events').get() as { n: number }).n, 2);
    db.prepare("UPDATE events SET rule_name = 'deny-default', file_hash = ?, user_name = 'jsmith' WHERE id = 1").run(hash);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: 'deny-default' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: hash.slice(0, 12) }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: 'one.example' }).events.length, 1);

    const newHash = 'b'.repeat(64);
    const writer = new EventWriter(db, 1);
    writer.add({
      ts: 1767225602000, src_ip: '10.0.0.9', rule_name: 'fresh-rule', file_name: 'drop.bin', file_hash: newHash,
      action: 'deny', dns_ttls: [60, 300], dns_rejected: 0, tls_sni_match: 1, user_name: 'bob', src_pkts: 3,
    });
    writer.flush();
    const row = db.prepare('SELECT * FROM events WHERE file_hash = ?').get(newHash) as Record<string, unknown>;
    assert.equal(row.action, 'deny');
    assert.equal(row.dns_ttls, '[60,300]');
    assert.equal(row.dns_rejected, 0);
    assert.equal(row.tls_sni_match, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: 'fresh-rule' }).events.length, 1);
    db.prepare('UPDATE events SET rule_name = ? WHERE file_hash = ?').run('changed-rule', newHash);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: 'fresh-rule' }).events.length, 0);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: 'changed-rule' }).events.length, 1);
    db.prepare('DELETE FROM events WHERE file_hash = ?').run(newHash);
    assert.equal(queryEvents(db, 'acme', { label: 'v3-events', q: 'changed-rule' }).events.length, 0);
  } finally {
    db.close();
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

test('EventWriter bulk search-index suspend rebuilds FTS and restores triggers', (t) => {
  const db = openDb(join(tempDir(t), 'bulk-fts.db'));
  try {
    const ds = createDataset(db, 'acme', 'ev', 'events');
    const writer = new EventWriter(db, ds.id);
    writer.suspendSearchIndex();
    writer.add({ id: 0, dataset_id: ds.id, ts: 1767225600000, raw_line: 'BulkTokenOne' } as never);
    writer.add({ id: 0, dataset_id: ds.id, ts: 1767225601000, raw_line: 'BulkTokenTwo' } as never);
    writer.flush();
    writer.resumeSearchIndex();
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'bulktokentwo' }).events.length, 1);
    db.prepare('INSERT INTO events (dataset_id, ts, raw_line) VALUES (?, ?, ?)').run(ds.id, 1767225602000, 'BulkTokenThree');
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'bulktokenthree' }).events.length, 1);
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

test('queryEvents filters by verdict, app, rule, user and file hash, with FTS and short-q LIKE fallback', (t) => {
  const db = openDb(join(tempDir(t), 'filters.db'));
  try {
    const ds = createDataset(db, 'acme', 'ev', 'events');
    const hash = 'abcdef0123456789'.repeat(4);
    const writer = new EventWriter(db, ds.id);
    writer.add({
      ts: 1767225600000, src_ip: '10.0.0.1', dst_ip: '198.51.100.7', proto: 'tcp',
      action: 'deny', app: 'ssl', rule_id: '0', rule_name: 'default-deny', user_name: 'jsmith',
      file_hash: hash, file_name: 'report.pdf', threat_name: 'C2 beacon', raw_line: 'line',
    });
    writer.add({ ts: 1767225601000, src_ip: '10.0.0.2', proto: 'tcp', action: 'allow', app: 'dns', raw_line: 'other' });
    writer.flush();

    assert.equal(queryEvents(db, 'acme', { label: 'ev', action: 'deny' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', app: 'ssl' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', rule: 'default-deny' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', rule: '0' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', user: 'jsmith' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', fileHash: hash.toUpperCase() }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'default-deny' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'js' }).events.length, 1);
    assert.equal(queryEvents(db, 'acme', { label: 'ev', q: 'beacon' }).events.length, 1);
    assert.throws(() => queryEvents(db, 'acme', { label: 'ev', action: 'deny; drop' }), /invalid action/);
    assert.throws(() => queryEvents(db, 'acme', { label: 'ev', fileHash: 'abc123' }), /invalid fileHash/);

    const plan = eventQueryPlan(db, 'acme', { label: 'ev', action: 'deny' });
    assert.ok(plan.some((line) => line.includes('idx_events_action_ts')), plan.join('\n'));

    const header = eventsCsv([]).split('\r\n')[0].split(',');
    assert.equal(header[header.length - 1], 'raw_line');
    for (const col of ['action', 'rule_id', 'rule_name', 'app', 'app_category', 'user_name', 'file_hash', 'dns_ttls', 'error_msg']) {
      assert.ok(header.includes(col), col);
    }
    assert.deepEqual(EVENT_CSV_COLUMNS, header);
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
