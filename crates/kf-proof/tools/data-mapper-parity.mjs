import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { nodeRunnerDist } from './node-runner.mjs';

const distRoot = nodeRunnerDist;
const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);

const { runMapping } = await load('components/data-mapper/runMapping.js');
const { DataMapperComponent } = await load('components/data-mapper/data-mapper.component.js');
const { disposeJsTransformPool } = await load('components/data-mapper/transforms/jsTransform.js');

const raw = await new Promise((resolve, reject) => {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (c) => (buf += c));
  process.stdin.on('end', () => resolve(buf));
  process.stdin.on('error', reject);
});

const cases = JSON.parse(raw);
const results = [];

for (const c of cases) {
  try {
    // Run through the component's exact Zod inputSchema (same path as executor.ts).
    DataMapperComponent.inputSchema.parse({ source: c.source, config: c.config });
    const ac = new AbortController();
    const out = await runMapping({
      source: c.source,
      config: c.config,
      signal: ac.signal,
    });
    results.push({
      name: c.name,
      status: 'ok',
      resultJson: JSON.stringify(out.result),
    });
  } catch (err) {
    results.push({
      name: c.name,
      status: 'err',
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

await disposeJsTransformPool().catch(() => {});
process.stdout.write(JSON.stringify(results));
