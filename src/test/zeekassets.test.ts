import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, deleteDataset, getDataset, type EventRow } from '../store.js';
import { readZeekLog, type ZeekAsset } from '../zeek.js';
import { ingestZeekDataset } from '../ingest.js';
import { hostZeekAssets, listZeekAssets } from '../zeekassets.js';

const conn = `${[
  '#separator \\x09',
  '#path\tconn',
  '#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\tproto',
  '1767254400.0\tC1\t10.0.0.5\t10.0.0.9\t443\ttcp',
].join('\n')}\n`;

const knownHosts = `${[
  '#separator \\x09',
  '#path\tknown_hosts',
  '#fields\tts\thost\thostnames\tmac\tip',
  '1767254400.0\t10.0.0.5\tsrv01,srv01.corp\tAA:BB:CC:DD:EE:FF\t-',
  '1767254401.0\tweb01.corp\tweb01.corp\t-\t10.0.0.6',
].join('\n')}\n`;

const knownServices = `${[
  '#separator \\x09',
  '#path\tknown_services',
  '#fields\tts\thost\tport\ttransport\tservice_name',
  '1767254400.0\t10.0.0.5\t443\ttcp\tssl,http',
  '1767254400.0\t10.0.0.5\t53\tudp\tdns',
].join('\n')}\n`;

const software = `${[
  '#separator \\x09',
  '#path\tsoftware',
  '#fields\tts\thost\tsoftware_type\tname\tversion\tunparsed_version',
  '1767254400.0\t10.0.0.5\tHTTP::BROWSER\tChrome\t120.0\tChrome/120.0',
].join('\n')}\n`;

test('readZeekLog parses known_hosts, known_services and software inventory rows', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeekassets-'));
  try {
    const events: EventRow[] = [];
    const assets: ZeekAsset[] = [];
    const f1 = join(dir, 'known_hosts.log');
    const f2 = join(dir, 'known_services.log');
    const f3 = join(dir, 'software.log');
    writeFileSync(f1, knownHosts);
    writeFileSync(f2, knownServices);
    writeFileSync(f3, software);

    await readZeekLog(f1, (e) => events.push(e), (a) => assets.push(a));
    await readZeekLog(f2, (e) => events.push(e), (a) => assets.push(a));
    await readZeekLog(f3, (e) => events.push(e), (a) => assets.push(a));

    assert.equal(events.length, 0);
    const hostRows = assets.filter((a) => a.kind === 'host');
    assert.equal(hostRows.length, 2);
    assert.deepEqual(hostRows[0], { kind: 'host', ip: '10.0.0.5', hostnames: ['srv01', 'srv01.corp'], macs: ['AA:BB:CC:DD:EE:FF'] });
    assert.equal(hostRows[1].ip, '10.0.0.6'); // ip field wins over hostname in host column
    assert.deepEqual(hostRows[1].hostnames, ['web01.corp']);
    const services = assets.filter((a) => a.kind === 'service');
    assert.deepEqual(services.map((s) => s.service).sort((a, b) => a.localeCompare(b)), ['dns', 'http', 'ssl']);
    assert.equal(services.find((s) => s.service === 'ssl')?.port, 443);
    const sw = assets.filter((a) => a.kind === 'software');
    assert.deepEqual(sw, [{ kind: 'software', ip: '10.0.0.5', softwareType: 'HTTP::BROWSER', name: 'Chrome', version: '120.0' }]);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('ingestZeekDataset imports events plus asset logs and exposes tenant/host asset lists', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeekassets-'));
  const dbf = join(dir, 'test.db');
  const db = openDb(dbf);
  try {
    const logs = join(dir, 'logs');
    mkdirSync(logs);
    writeFileSync(join(logs, 'conn.log'), conn);
    writeFileSync(join(logs, 'known_hosts.log'), knownHosts);
    writeFileSync(join(logs, 'known_services.log'), knownServices);
    writeFileSync(join(logs, 'software.log'), software);

    const res = await ingestZeekDataset(db, { tenant: 'acme', target: logs, label: 'zeek-dir' });
    assert.equal(res.rows, 1);
    assert.ok(res.summary.some((l) => l.includes('Zeek assets observed')));
    const all = listZeekAssets(db, 'acme');
    assert.equal(all.hosts.length, 2);
    assert.equal(all.services.length, 3);
    assert.equal(all.software.length, 1);
    const host = hostZeekAssets(db, 'acme', '10.0.0.5');
    assert.deepEqual(host.hostnames, ['srv01', 'srv01.corp']);
    assert.equal(host.services.length, 3);
    assert.equal(host.software[0].name, 'Chrome');
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('asset-only Zeek imports create a zeek-assets dataset and deletion cascades inventory', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-zeekassets-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    const assetsDir = join(dir, 'assets');
    mkdirSync(assetsDir);
    writeFileSync(join(assetsDir, 'known_hosts.log'), knownHosts);
    writeFileSync(join(assetsDir, 'software.log'), software);

    const res = await ingestZeekDataset(db, { tenant: 'acme', target: assetsDir, label: 'inventory' });
    assert.equal(res.rows, 3); // 2 hosts + 1 software item
    const ds = getDataset(db, 'acme', 'inventory');
    assert.equal(ds?.kind, 'zeek-assets');
    assert.equal(listZeekAssets(db, 'acme').hosts.length, 2);
    assert.equal(listZeekAssets(db, 'acme').services.length, 0);

    await assert.rejects(() => ingestZeekDataset(db, { tenant: 'acme', target: assetsDir, label: 'inventory' }), /already exists/);
    deleteDataset(db, ds!.id);
    assert.deepEqual(listZeekAssets(db, 'acme'), { hosts: [], services: [], software: [] });
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
});
