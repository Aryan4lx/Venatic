import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeAction, normalizeRcode } from '../normalize.js';

test('normalizeAction maps aliases to canonical action vocabulary', () => {
  const cases: [string | undefined | null, string | null][] = [
    ['allow', 'allow'],
    ['ACCEPT', 'allow'],
    ['pass', 'allow'],
    ['permit', 'allow'],
    ['block', 'deny'],
    ['blocked', 'deny'],
    ['denied', 'deny'],
    ['deny', 'deny'],
    ['drop', 'drop'],
    ['reject', 'reject'],
    ['reject-with-tcp-rst', 'reject'],
    ['reset-both', 'reset'],
    ['close', 'close'],
    ['timeout', 'timeout'],
    ['  Pass  ', 'allow'],
    ['', null],
    [null, null],
    [undefined, null],
    ['unknown', null],
  ];
  for (const [input, expected] of cases) {
    assert.equal(normalizeAction(input), expected, `normalizeAction(${JSON.stringify(input)})`);
  }
});

test('normalizeRcode maps symbolic and numeric DNS rcodes to one vocabulary', () => {
  const cases: [string | undefined | null, string | null][] = [
    ['NOERROR', 'NOERROR'],
    ['nxdomain', 'NXDOMAIN'],
    ['SERVFAIL', 'SERVFAIL'],
    ['REFUSED', 'REFUSED'],
    ['NOTIMP', 'NOTIMP'],
    ['0', 'NOERROR'],
    ['3', 'NXDOMAIN'],
    ['5', 'REFUSED'],
    [' 2 ', 'SERVFAIL'],
    ['', null],
    [null, null],
    [undefined, null],
    ['weird', null],
  ];
  for (const [input, expected] of cases) {
    assert.equal(normalizeRcode(input), expected, `normalizeRcode(${JSON.stringify(input)})`);
  }
});
