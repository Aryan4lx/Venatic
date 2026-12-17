import { test } from 'node:test';
import assert from 'node:assert/strict';
import { csvCell, csvRow } from '../csvout.js';

test('csvCell escapes CSV syntax and neutralises spreadsheet formulas', () => {
  assert.equal(csvCell(null), '');
  assert.equal(csvCell(undefined), '');
  assert.equal(csvCell('plain.com'), 'plain.com');
  assert.equal(csvCell('a,b'), '"a,b"');
  assert.equal(csvCell('a"b'), '"a""b"');
  assert.equal(csvCell('line1\nline2'), '"line1\nline2"');
  assert.equal(csvCell('=1+1'), "'=1+1");
  assert.equal(csvCell('=SUM(A1,B1)'), '"\'=SUM(A1,B1)"');
  assert.equal(csvCell('@cmd'), "'@cmd");
  assert.equal(csvCell(99), '99');
  assert.equal(csvRow(['new', '-evil.example', null, 99]), "new,'-evil.example,,99");
});
