import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDb, createDataset } from '../store.js';
import { huntPayload } from '../huntpayload.js';
import { normalizeLogLine, trainLineAutoencoder, scoreLogLines } from '../loglines.js';

const GOOD = 'type="traffic" action="accept" srcip=10.0.0.1 dstip=198.51.100.1 policyid=1 msg="session started ok"';
const BAD = 'type="traffic" action="deny" srcip=172.20.21.40 dstip=198.51.100.9 policyid=0 msg="unknown operand kernel rejection audit failure"';

function withDb<T>(fn: (db: ReturnType<typeof openDb>, dbPath: string, dsId: number) => Promise<T>): Promise<T> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'venatic-lines-'));
  const dbPath = path.join(dir, 'data.db');
  const db = openDb(dbPath);
  const ds = createDataset(db, 't1', 'events1', 'events');
  return fn(db, dbPath, ds.id).finally(() => db.close());
}

test('normalizeLogLine removes timestamps but keeps payload text', () => {
  const fw = '<188>date=2026-10-31 time=20:14:00 tz="+0330" type="traffic" action="accept"';
  const n = normalizeLogLine(fw);
  assert.ok(!n.includes('2026-10-31'));
  assert.ok(!n.includes('20:14:00'));
  assert.ok(!n.includes('+0330'));
  assert.ok(n.includes('type="traffic"') && n.includes('action="accept"'));
  assert.equal(normalizeLogLine('Oct 31 20:14:00 host sshd[1]: message'), 'host sshd[1]: message');
  assert.equal(normalizeLogLine('2026-10-31T20:14:00Z host app: hi'), 'host app: hi');
});

test('ml-lines requires enough retained raw lines and a trained model', async () => {
  await withDb(async (db, dbPath, ds) => {
    const ins = db.prepare('INSERT INTO events (dataset_id, raw_line) VALUES (?, ?)');
    ins.run(ds, GOOD);
    ins.run(ds, BAD);
    await assert.rejects(() => trainLineAutoencoder(db, ds, dbPath, 't1', 'events1'), /only 2 retained raw log lines/);
    await assert.rejects(() => scoreLogLines(db, ds, dbPath, 't1'), /no trained log-line model/);
  });
});

test('log-line autoencoder trains, persists and ranks the outlier line first', async () => {
  await withDb(async (db, dbPath, ds) => {
    const ins = db.prepare('INSERT INTO events (dataset_id, raw_line) VALUES (?, ?)');
    for (let i = 0; i < 20; i++) ins.run(ds, GOOD);
    ins.run(ds, BAD);
    const trained = await trainLineAutoencoder(db, ds, dbPath, 't1', 'events1', 15);
    assert.equal(trained.lines, 21);
    assert.ok(trained.vocab > 2 && trained.vocab <= 160);
    assert.ok(Number.isFinite(trained.finalLoss));
    const found = await scoreLogLines(db, ds, dbPath, 't1', 5);
    assert.equal(found.length, 5);
    assert.ok(found[0].line.includes('unknown operand'), found.map((f) => f.line).join('\n'));
    assert.ok(found[0].score > found[found.length - 1].score);
    assert.ok(found[0].topTokens.length >= 1);

    const res = await huntPayload(db, dbPath, 't1', new URLSearchParams({ hunt: 'ml-lines' })) as { findings: { line: string }[] };
    assert.ok(res.findings[0].line.includes('unknown operand'));
  });
});
