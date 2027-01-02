// What steps of the real Node runner write into the log. Cases on stdin: [[component id, inputs]]
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const { loadRunner } = await import(pathToFileURL(path.join(here, 'record-connectors/engine-runner.mjs')).href);
const runner = await loadRunner(process.env.KF_NODE_RUNNER_DIST);
const results = [];
for (const [id, inputs] of JSON.parse(readFileSync(0, 'utf8'))) {
  const Step = runner.byId.get(id);
  const lines = [];
  try {
    await new Step().build({ inputs: Step.inputSchema.parse(inputs), organizationId: 'org', signal: new AbortController().signal, emit: ({ level, message }) => lines.push([level, message]) });
    results.push(lines);
  } catch (error) {
    results.push(`${error.message}`);
  }
}
process.stdout.write(JSON.stringify(results), () => process.exit(0));
