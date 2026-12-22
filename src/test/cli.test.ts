import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..', '..');

test('cli --version reads the package.json version', () => {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string };
  const out = execFileSync(process.execPath, ['--import', 'tsx', join(root, 'src', 'index.ts'), '--version'], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.equal(out.trim(), pkg.version);
});
