// The Text Extract step of the real Node runner. Cases on stdin: [{ inputs, file?: { base64, filename, mimeType }, base64? }]
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { readFileSync } from 'node:fs';

const load = (file) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, 'components/text-extract', file)).href);
const { TextExtractComponent } = await load('text-extract.component.js');
const { disposeExtractProcesses } = await load('extractHost.js');
const step = new TextExtractComponent();
const results = [];
for (const { inputs, file, base64 } of JSON.parse(readFileSync(0, 'utf8'))) {
  const warnings = [];
  if (file) {
    const bytes = Buffer.from(file.base64, 'base64');
    inputs.file = { handleType: 'file', bytes, filename: file.filename, mimeType: file.mimeType, sizeBytes: bytes.length };
  }
  if (base64 !== undefined) inputs.data = Buffer.from(base64, 'base64');
  try {
    const outputs = await step.build({ inputs: TextExtractComponent.inputSchema.parse(inputs), organizationId: 'o', signal: new AbortController().signal, emit: (event) => warnings.push(event.message) });
    results.push({ outputs: { ...outputs, text: outputs.text.toWellFormed() }, warnings });
  } catch (error) {
    results.push({ error: error.message.slice(0, 120) });
  }
}
await disposeExtractProcesses();
process.stdout.write(JSON.stringify(results), () => process.exit(0));
