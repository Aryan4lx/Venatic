import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openDb, createDataset, EventWriter, refreshRowCount } from '../store.js';
import { saveSavedQuery } from '../book.js';
import { setThreshold } from '../thresholds.js';
import {
  exportPlaybook, getPlaybook, importPlaybook, listPlaybooks, playbookFilename,
  removePlaybook, savePlaybook, savePlaybookProgress,
} from '../playbooks.js';

test('playbooks save by tenant and name, update steps and keep progress', () => {
  const db = openDb(':memory:');
  assert.deepEqual(listPlaybooks(db, 'acme'), []);

  const created = savePlaybook(db, 'acme', {
    name: '  Weekly check ',
    steps: [
      { hunt: 'Beaconing', view: '', minScore: '', note: '  check fan-out  ' },
      { hunt: 'dnstunnel', view: 'High beacons', note: '' },
    ],
  });
  assert.equal(created.name, 'Weekly check');
  assert.deepEqual(created.steps, [
    { hunt: 'beaconing', note: 'check fan-out' },
    { hunt: 'dnstunnel', view: 'High beacons' },
  ]);
  assert.ok(created.id > 0);
  assert.equal(created.progress.length, 0);

  const updated = savePlaybook(db, 'acme', {
    name: 'weekly check',
    steps: [{ hunt: 'scan', minScore: 40 }],
  });
  assert.equal(updated.id, created.id);
  assert.deepEqual(updated.steps, [{ hunt: 'scan', minScore: 40 }]);
  assert.equal(listPlaybooks(db, 'acme').length, 1);
  assert.equal(listPlaybooks(db, 'other').length, 0);

  const p = savePlaybookProgress(db, 'acme', created.id, 'week1', 1);
  assert.deepEqual({ ...p, updatedAt: 'x' }, { datasetLabel: 'week1', stepIndex: 1, completed: true, updatedAt: 'x' });
  assert.equal(savePlaybookProgress(db, 'acme', created.id, 'week2', 0).completed, false);
  const reloaded = getPlaybook(db, 'acme', created.id);
  assert.equal(reloaded?.progress.length, 2);
  assert.deepEqual(reloaded?.progress.map((x) => `${x.datasetLabel}:${x.stepIndex}:${x.completed}`), ['week1:1:true', 'week2:0:false']);

  // shrinking steps clamps the stored step to a valid next step
  savePlaybook(db, 'acme', { id: created.id, name: 'weekly check', steps: [{ hunt: 'scan' }, { hunt: 'beaconing' }] });
  savePlaybookProgress(db, 'acme', created.id, 'week1', 2);
  savePlaybook(db, 'acme', { id: created.id, name: 'weekly check', steps: [{ hunt: 'scan' }] });
  const clamped = getPlaybook(db, 'acme', created.id);
  assert.equal(clamped?.progress.find((x) => x.datasetLabel === 'week1')?.stepIndex, 1);

  savePlaybookProgress(db, 'acme', created.id, 'week1', 0);
  assert.equal(removePlaybook(db, 'other', created.id), false);
  assert.equal(removePlaybook(db, 'acme', created.id), true);
  assert.equal(getPlaybook(db, 'acme', created.id), undefined);
});

test('playbook step validation rejects bad hunts, thresholds, notes and view conflicts', () => {
  const db = openDb(':memory:');
  assert.throws(() => savePlaybook(db, '', { name: 'x', steps: [{ hunt: 'scan' }] }), /tenant is required/);
  assert.throws(() => savePlaybook(db, 'acme', { name: '  ', steps: [{ hunt: 'scan' }] }), /playbook name is required/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x'.repeat(81), steps: [{ hunt: 'scan' }] }), /playbook name is too long/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: [] }), /at least one step/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: Array.from({ length: 51 }, () => ({ hunt: 'scan' })) }), /at most 50 steps/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: [{ hunt: 'nope' }] }), /unknown hunt 'nope'/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: [{ hunt: 'scan', minScore: 101 }] }), /minScore must be an integer/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: [{ hunt: 'long-conns', minScore: 10 }] }), /has no numeric score/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: [{ hunt: 'scan', note: 'n'.repeat(501) }] }), /note is too long/);
  assert.throws(() => savePlaybook(db, 'acme', { name: 'x', steps: ['scan'] }), /step 1 must be an object/);

  saveSavedQuery(db, 'acme', { name: 'High beacons', sev: 'high', detector: 'beaconing', sort: 'score' });
  assert.throws(
    () => savePlaybook(db, 'acme', { name: 'x', steps: [{ hunt: 'scan', view: 'high beacons' }] }),
    /conflicts with hunt 'scan'/,
  );
  const ok = savePlaybook(db, 'acme', { name: 'x', steps: [{ hunt: 'beaconing', view: 'high beacons' }] });
  assert.equal(ok.steps[0].view, 'high beacons');

  const first = savePlaybook(db, 'acme', { name: 'first', steps: [{ hunt: 'scan' }] });
  const second = savePlaybook(db, 'acme', { name: 'second', steps: [{ hunt: 'scan' }] });
  assert.throws(() => savePlaybook(db, 'acme', { id: second.id, name: 'first', steps: [{ hunt: 'scan' }] }), /already used/);
  assert.throws(() => savePlaybook(db, 'acme', { id: first.id + 999, name: 'missing', steps: [{ hunt: 'scan' }] }), /no playbook/);
});

test('playbook progress validates dataset labels and step bounds', () => {
  const db = openDb(':memory:');
  const pb = savePlaybook(db, 'acme', { name: 'two steps', steps: [{ hunt: 'scan' }, { hunt: 'beaconing' }] });
  assert.throws(() => savePlaybookProgress(db, 'acme', pb.id, '', 0), /datasetLabel is required/);
  assert.throws(() => savePlaybookProgress(db, 'acme', pb.id, 'week1', 3), /between 0 and 2/);
  assert.throws(() => savePlaybookProgress(db, 'acme', pb.id, 'week1', -1), /between 0 and 2/);
  assert.throws(() => savePlaybookProgress(db, 'acme', pb.id, 'week1', 1.5), /between 0 and 2/);
  assert.throws(() => savePlaybookProgress(db, 'acme', pb.id + 99, 'week1', 0), /no playbook/);
  assert.equal(savePlaybookProgress(db, 'acme', pb.id, 'week1', 0).stepIndex, 0);
});

test('playbook export embeds a venatic.run.v1 manifest and imports back', () => {
  const db = openDb(':memory:');
  const ds = createDataset(db, 'acme', 'week1', 'events');
  const w = new EventWriter(db, ds.id);
  w.add({ ts: 1000, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 443, proto: 'tcp', duration_ms: 100, bytes_sent: 10, bytes_recv: 20 });
  w.flush();
  refreshRowCount(db, ds.id);
  setThreshold(db, 'acme', 'beaconing', 55);
  const pb = savePlaybook(db, 'acme', { name: 'Weekly check', steps: [{ hunt: 'beaconing', minScore: 75, note: 'look at fan-out' }] });
  savePlaybookProgress(db, 'acme', pb.id, 'week1', 0);

  const doc = exportPlaybook(db, 'acme', pb.id, 'week1');
  assert.equal(doc.schema, 'venatic.playbook.v1');
  assert.equal(doc.playbook.name, 'Weekly check');
  assert.deepEqual(doc.playbook.steps, [{ hunt: 'beaconing', minScore: 75, note: 'look at fan-out' }]);
  assert.equal(doc.manifest.schema, 'venatic.run.v1');
  assert.equal(doc.manifest.dataset.label, 'week1');
  assert.equal(doc.manifest.dataset.id, ds.id);
  assert.equal(doc.manifest.thresholds.find((t) => t.hunt === 'beaconing')?.minScore, 55);
  assert.deepEqual(doc.manifest.playbook, doc.playbook);
  assert.equal(doc.manifest.filters.view, undefined);
  const parsed = JSON.parse(JSON.stringify(doc));
  assert.deepEqual(parsed, doc);

  // import the exported document into another tenant, and accept a bare run manifest too
  const imported = importPlaybook(db, 'other', parsed);
  assert.equal(imported.tenant, 'other');
  assert.equal(imported.name, 'Weekly check');
  assert.deepEqual(imported.steps, doc.playbook.steps);
  const fromManifest = importPlaybook(db, 'other', JSON.parse(JSON.stringify(doc.manifest)));
  assert.equal(fromManifest.name, 'Weekly check');
  assert.equal(listPlaybooks(db, 'other').length, 1);

  assert.throws(() => importPlaybook(db, 'acme', { schema: 'nope', playbook: doc.playbook }), /unsupported playbook document schema/);
  assert.throws(() => importPlaybook(db, 'acme', { schema: 'venatic.playbook.v1', manifest: { schema: 'nope' }, playbook: doc.playbook }), /manifest must be a venatic.run.v1 run manifest/);
  assert.throws(() => importPlaybook(db, 'acme', { schema: 'venatic.playbook.v1', playbook: { name: 'x', steps: [] } }), /at least one step/);
  assert.equal(playbookFilename('acme/corp', 'Weekly check'), 'venatic-playbook-acme_corp-Weekly_check.json');
});
