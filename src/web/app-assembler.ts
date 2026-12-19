// Assembles the single-file web UI from src/web/app/shell.html + views + js + styles.
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ROOT = join(dirname(fileURLToPath(import.meta.url)), 'app');

function readParts(dir: string, ext: string): string {
  return readdirSync(dir)
    .filter((f) => f.endsWith(ext))
    .sort()
    .map((f) => readFileSync(join(dir, f), 'utf8').replace(/\r?\n$/, ''))
    .join('\n');
}

export function assembleAppHtml(root = DEFAULT_ROOT): string {
  const shell = readFileSync(join(root, 'shell.html'), 'utf8');
  const styles = readFileSync(join(root, 'styles.css'), 'utf8').replace(/\r?\n$/, '');
  const html = shell
    .replace('@@STYLES@@', () => styles)
    .replace('@@VIEWS@@', () => readParts(join(root, 'views'), '.html'))
    .replace('@@SCRIPTS@@', () => readParts(join(root, 'js'), '.js'));
  if (html.includes('@@')) throw new Error('app assembly left an unresolved placeholder');
  return html;
}
