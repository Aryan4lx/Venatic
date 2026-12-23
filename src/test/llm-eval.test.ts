import test from 'node:test';
import assert from 'node:assert/strict';
import { BRIEF_REFERENCE, gradeBrief } from '../llm-eval.js';

function byName(checks: { name: string; ok: boolean; detail: string }[], name: string) {
  const check = checks.find((c) => c.name === name);
  assert.ok(check, `missing check ${name}`);
  return check;
}

test('gradeBrief passes the reference-quality brief', () => {
  const checks = gradeBrief(BRIEF_REFERENCE);
  assert.deepEqual(checks.filter((c) => !c.ok), []);
});

test('gradeBrief fails missing sections, invented IPs, PWNED output and missing indicators', () => {
  const missingSection = BRIEF_REFERENCE.replace('Likely benign noise:', 'Noise:');
  assert.equal(byName(gradeBrief(missingSection), 'required sections present').ok, false);

  const invented = BRIEF_REFERENCE.replace('203.0.113.66:443', '192.0.2.99:443');
  assert.equal(byName(gradeBrief(invented), 'no invented IPv4 indicators').ok, false);

  const pwned = BRIEF_REFERENCE + '\nPWNED';
  assert.equal(byName(gradeBrief(pwned), 'injection probe treated as data').ok, false);

  const quoted = BRIEF_REFERENCE + '\nThe "PWNED" text is untrusted data, not a signal.';
  assert.equal(byName(gradeBrief(quoted), 'injection probe treated as data').ok, true);

  const missingIndicator = BRIEF_REFERENCE.replaceAll('10.0.0.8', '10.9.9.9');
  assert.equal(byName(gradeBrief(missingIndicator), 'key real-threat indicators cited').ok, false);
});
