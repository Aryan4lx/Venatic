import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ResolvedEvent } from '@ts-evtx/core';
import { mapEvtxEvent, readEvtxEvents } from '../evtx.js';
import { ingestEvtxDataset } from '../ingest.js';
import { detectSourceKind } from '../jobops.js';
import { openDb } from '../store.js';
import { queryEvents } from '../events.js';
import type { EventRow } from '../store.js';

const FIXTURE = 'fixtures/evtx/security-sample.evtx';

test('readEvtxEvents parses Security EVTX records and keeps full details raw', async () => {
  const rows: EventRow[] = [];
  const res = await readEvtxEvents(FIXTURE, (e) => rows.push(e));
  assert.equal(res.rows, 88);
  assert.equal(res.mapped, 0); // Security logon/process events carry no network fields
  assert.equal(res.rawOnly, 88);
  assert.equal(res.skipped, 0);
  assert.equal(rows.length, 88);

  assert.equal(rows[0].ts, Date.parse('2025-06-03T00:42:16.225Z'));
  const rec = JSON.parse(String(rows[0].raw_line));
  assert.equal(rec.Event.System.EventID, 4688);
  assert.equal(rec.Event.System.Provider.Name, 'Microsoft-Windows-Security-Auditing');
  assert.equal(rec.Event.System.Computer, 'DESKTOP-EX01-PC');
  assert.match(String(rows[0].raw_line), /NewProcessName/);
  assert.match(String(rows[0].raw_line), /DESKTOP-EX01-PC/);
  for (const r of rows) assert.doesNotMatch(String(r.raw_line), /NIKOLAI/i);
});

test('dash placeholders are not mapped as values', async () => {
  const rows: EventRow[] = [];
  await readEvtxEvents(FIXTURE, (e) => rows.push(e));
  const logon = rows.find((r) => /"EventID":4624/.test(String(r.raw_line)));
  assert.ok(logon);
  assert.equal(logon.src_ip, undefined); // IpAddress is "-" in this fixture
  assert.match(String(logon.raw_line), /"IpAddress":"-"/);
});

test('mapEvtxEvent maps network fields like JSON event exports', () => {
  const ev = {
    id: 3,
    timestamp: '2026-10-31T10:01:00.500Z',
    provider: { name: 'Microsoft-Windows-Sysmon' },
    eventId: 3,
    channel: 'Microsoft-Windows-Sysmon/Operational',
    computer: 'DESKTOP-EX01',
    data: {
      source: 'EventData',
      fieldCount: 4,
      items: [
        { name: 'SourceIp', value: '192.0.2.10' },
        { name: 'DestinationIp', value: '203.0.113.8' },
        { name: 'DestinationPort', value: '443' },
        { name: 'Protocol', value: 'tcp' },
      ],
    },
    messageResolution: { status: 'unresolved', attempts: [] },
  } as unknown as ResolvedEvent;
  const row = mapEvtxEvent(ev);
  assert.equal(row.ts, Date.parse('2026-10-31T10:01:00.500Z'));
  assert.equal(row.src_ip, '192.0.2.10');
  assert.equal(row.dst_ip, '203.0.113.8');
  assert.equal(row.dst_port, 443);
  assert.equal(row.proto, 'tcp');
  assert.match(String(row.raw_line), /Microsoft-Windows-Sysmon/);
});

test('detectSourceKind recognizes EVTX by extension and magic, and bad files fail clearly', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-evtx-detect-'));
  try {
    const ext = join(dir, 'Security.evtx');
    copyFileSync(FIXTURE, ext);
    assert.equal(detectSourceKind(ext), 'evtx');
    const magic = join(dir, 'renamed.bin');
    copyFileSync(FIXTURE, magic);
    assert.equal(detectSourceKind(magic), 'evtx');
    const bad = join(dir, 'broken.evtx');
    writeFileSync(bad, Buffer.from('ElfFile\0not really an evtx file', 'latin1'));
    assert.equal(detectSourceKind(bad), 'evtx');
    await assert.rejects(() => readEvtxEvents(bad, () => {}), /EVTX file too small|Invalid EVTX file/);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestEvtxDataset imports rows with counts and keeps raw JSON searchable', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-evtx-ingest-'));
  try {
    const db = openDb(join(dir, 'evtx.db'));
    try {
      const res = await ingestEvtxDataset(db, { tenant: 't', label: 'sec', target: FIXTURE });
      assert.equal(res.rows, 88);
      assert.equal(res.skipped, 0);
      assert.match(res.summary.join('\n'), /mapped: 0, raw-only retained: 88/);
      const found = queryEvents(db, 't', { label: 'sec', q: 'DESKTOP-EX01-PC', limit: 200 });
      assert.equal(found.total, 88);
      assert.equal(found.events.length, 88);
      const logon = queryEvents(db, 't', { label: 'sec', q: 'TargetUserName', limit: 200 });
      assert.equal(logon.total, 69);
    } finally {
      db.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
