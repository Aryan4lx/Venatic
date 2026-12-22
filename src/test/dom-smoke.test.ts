import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assembleAppHtml } from '../web/app-assembler.js';
import { startServe } from '../web/server.js';

test('assembled UI has unique IDs, matched tabs and a parseable inline script', () => {
  const html = assembleAppHtml();
  assert.equal(html.includes('@@'), false, 'no unresolved assembly placeholders');
  const markup = html.split(/\r?\n<script>\r?\n/)[0];
  assert.ok(markup.length > 10000, 'markup is present');

  const ids = [...markup.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, 'element ids are unique');

  for (const m of html.matchAll(/\$\('([^']+)'\)/g)) {
    assert.ok(html.includes(`id="${m[1]}"`), `script references an element id defined in markup or a template: ${m[1]}`);
  }

  const panes = [...markup.matchAll(/<section id="tab-([^"]+)" class="tabpane"[^>]*aria-labelledby="([^"]+)"/g)];
  assert.equal(panes.length, 15, 'all fifteen tab panes are present');
  const paneIds = new Set(panes.map((m) => `tab-${m[1]}`));
  for (const pane of panes) assert.ok(ids.includes(pane[2]), `pane ${pane[1]} aria-labelledby exists`);

  const tabButtons = [...markup.matchAll(/<button class="tab"[^>]*>/g)].map((m) => m[0]);
  assert.equal(tabButtons.length, 14, 'fourteen workspace tab buttons plus overview');
  for (const btn of tabButtons) {
    const tab = /data-tab="([^"]+)"/.exec(btn)?.[1];
    const controls = /aria-controls="([^"]+)"/.exec(btn)?.[1];
    assert.ok(tab && controls, 'tab button carries data-tab and aria-controls');
    assert.equal(controls, `tab-${tab}`);
    assert.ok(paneIds.has(controls), `tab ${tab} has a matching pane`);
    if (tab !== 'overview') assert.equal(paneIds.has('tab-overview'), true);
  }
  assert.equal(paneIds.has('tab-overview'), true, 'overview pane is present');

  const script = html.match(/\r?\n<script>\r?\n([\s\S]*)\r?\n<\/script>/)?.[1];
  assert.ok(script, 'inline script block is present');
  assert.doesNotThrow(() => new Function(script), 'inline script parses');
});

test('events view exposes labeled verdict, app, rule, user and file hash filters', () => {
  const markup = assembleAppHtml().split(/\r?\n<script>\r?\n/)[0];
  for (const id of ['evAction', 'evApp', 'evRule', 'evUser', 'evFileHash']) {
    assert.ok(markup.includes(`id="${id}"`), id);
    assert.ok(markup.includes(`<label for="${id}">`), `label for ${id}`);
  }
  const actionSelect = /<select id="evAction">([\s\S]*?)<\/select>/.exec(markup)?.[1] ?? '';
  for (const v of ['', 'allow', 'deny', 'drop', 'reject', 'reset', 'close', 'timeout']) {
    assert.ok(actionSelect.includes(`value="${v}"`), `evAction option ${v || 'any'}`);
  }
});

test('server serves assembled HTML when no built app.html exists', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'th-dom-'));
  const srv = await startServe({ db: join(dir, 'dom.db'), port: 0, open: false });
  try {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /text\/html/);
    assert.equal(await res.text(), assembleAppHtml());
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
