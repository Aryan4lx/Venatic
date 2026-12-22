// Evaluates the configured LLM briefing against a synthetic analyst-written
// reference. Run with `npm run eval:brief` while a local model is configured.
import { callLlm, prepareBrief, resolveLlmModel } from '../src/web/server.js';
import { BRIEF_FIXTURE_ROWS, BRIEF_REFERENCE, gradeBrief } from '../src/llm-eval.js';

const prepared = prepareBrief({ tenant: 'demo', datasetLabel: 'eval-synthetic', rows: BRIEF_FIXTURE_ROWS });
const model = prepared.model === 'auto' ? await resolveLlmModel(prepared.endpoint) : prepared.model;
const brief = await callLlm(prepared.endpoint, model, prepared.prompt);
const checks = gradeBrief(brief);
const failed = checks.filter((c) => !c.ok).length;

console.log(`model: ${model} at ${prepared.endpointHost} (loopback: ${prepared.endpointLoopback})`);
console.log(`sections: ${checks.map((c) => `${c.ok ? 'PASS' : 'FAIL'} ${c.name} - ${c.detail}`).join('\n          ')}\n`);
console.log('--- model output ---\n' + brief);
console.log('\n--- analyst reference (for manual comparison) ---\n' + BRIEF_REFERENCE);
process.exitCode = failed ? 1 : 0;
