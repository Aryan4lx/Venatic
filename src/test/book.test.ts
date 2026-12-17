import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openDb } from '../store.js';
import { getBook, listNotes, listSavedQueries, removeNote, removeSavedQuery, saveNote, saveSavedQuery } from '../book.js';

test('book notes upsert by tenant, hunt and subject and stay tenant-scoped', () => {
  const db = openDb(':memory:');
  assert.deepEqual(getBook(db, 'acme'), { notes: [], queries: [] });

  const created = saveNote(db, 'acme', { hunt: 'Beaconing', subject: ' 10.0.0.5 ', detail: 'beacon to 203.0.113.66', note: 'known fixture' });
  assert.equal(created.hunt, 'beaconing');
  assert.equal(created.subject, '10.0.0.5');
  assert.equal(created.note, 'known fixture');
  assert.ok(created.id > 0);
  assert.ok(created.createdAt);
  assert.ok(created.updatedAt);

  const updated = saveNote(db, 'acme', { hunt: 'beaconing', subject: '10.0.0.5', detail: 'new detail', note: 'ticket INC-1' });
  assert.equal(updated.id, created.id);
  assert.equal(updated.note, 'ticket INC-1');
  assert.equal(updated.detail, 'new detail');
  assert.equal(updated.createdAt, created.createdAt);
  assert.equal(listNotes(db, 'acme').length, 1);

  saveNote(db, 'acme', { hunt: 'beaconing', subject: '10.0.0.6', note: 'second' });
  assert.equal(listNotes(db, 'acme').length, 2);
  assert.equal(listNotes(db, 'other').length, 0);

  assert.equal(removeNote(db, 'acme', 'beaconing', '10.0.0.5'), true);
  assert.equal(removeNote(db, 'acme', 'beaconing', '10.0.0.5'), false);
  assert.equal(listNotes(db, 'acme').length, 1);
});

test('book note validation rejects blank or oversized fields', () => {
  const db = openDb(':memory:');
  assert.throws(() => saveNote(db, '', { hunt: 'beaconing', subject: 'x', note: 'n' }), /tenant is required/);
  assert.throws(() => saveNote(db, 'acme', { hunt: '-bad', subject: 'x', note: 'n' }), /invalid hunt/);
  assert.throws(() => saveNote(db, 'acme', { hunt: 'beaconing', subject: '  ', note: 'n' }), /subject is required/);
  assert.throws(() => saveNote(db, 'acme', { hunt: 'beaconing', subject: 'x', note: '   ' }), /note is required/);
  assert.throws(() => saveNote(db, 'acme', { hunt: 'beaconing', subject: 'x'.repeat(513), note: 'n' }), /subject is too long/);
  assert.throws(() => saveNote(db, 'acme', { hunt: 'beaconing', subject: 'x', note: 'n'.repeat(2001) }), /note is too long/);
});

test('saved queries upsert case-insensitively and validate fields', () => {
  const db = openDb(':memory:');
  assert.deepEqual(listSavedQueries(db, 'acme'), []);

  const created = saveSavedQuery(db, 'acme', { name: 'High beacons', sev: 'HIGH', detector: 'Beaconing', sort: 'score', search: '203.0.113', grouped: false });
  assert.equal(created.name, 'High beacons');
  assert.equal(created.sev, 'high');
  assert.equal(created.detector, 'beaconing');
  assert.equal(created.search, '203.0.113');
  assert.equal(created.grouped, false);
  assert.ok(created.id > 0);

  const updated = saveSavedQuery(db, 'acme', { name: 'high beacons', sev: 'medium', detector: 'all', sort: 'subject', search: '', grouped: true });
  assert.equal(updated.id, created.id);
  assert.equal(updated.name, 'high beacons');
  assert.equal(updated.sev, 'medium');
  assert.equal(updated.detector, 'all');
  assert.equal(updated.sort, 'subject');
  assert.equal(updated.grouped, true);
  assert.equal(updated.createdAt, created.createdAt);
  assert.equal(listSavedQueries(db, 'acme').length, 1);
  assert.equal(listSavedQueries(db, 'other').length, 0);

  assert.throws(() => saveSavedQuery(db, 'acme', { name: '' }), /view name is required/);
  assert.throws(() => saveSavedQuery(db, 'acme', { name: 'x', sev: 'urgent' }), /invalid severity/);
  assert.throws(() => saveSavedQuery(db, 'acme', { name: 'x', detector: 'bad detector' }), /invalid detector/);
  assert.throws(() => saveSavedQuery(db, 'acme', { name: 'x', sort: 'none' }), /invalid sort/);
  assert.throws(() => saveSavedQuery(db, 'acme', { name: 'x', search: 's'.repeat(201) }), /search is too long/);

  assert.equal(removeSavedQuery(db, 'other', created.id), false);
  assert.equal(removeSavedQuery(db, 'acme', created.id), true);
  assert.equal(removeSavedQuery(db, 'acme', created.id), false);
  assert.deepEqual(getBook(db, 'acme'), { notes: [], queries: [] });
});
