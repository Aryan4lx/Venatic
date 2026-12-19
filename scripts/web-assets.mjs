// build step: assemble the web UI into dist/ (tsc only compiles .ts)
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { assembleAppHtml } from '../dist/web/app-assembler.js';

mkdirSync('dist/web', { recursive: true });
writeFileSync(join('dist', 'web', 'app.html'), assembleAppHtml(join(process.cwd(), 'src', 'web', 'app')));

// chart.umd.min.js is not in chart.js exports map; resolve the package dir and copy by path
const chartDist = dirname(createRequire(import.meta.url).resolve('chart.js'));
copyFileSync(join(chartDist, 'chart.umd.min.js'), join('dist', 'web', 'chart.umd.js'));
