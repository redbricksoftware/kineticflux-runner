// The real mail step of the Node runner. Cases on stdin: [{port, username, password, secure, inputs}], where the content of an attachment is
// base64. Gives [{output | error}].
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const { loadRunner } = await import(pathToFileURL(path.join(here, 'record-connectors/engine-runner.mjs')).href);
const runner = await loadRunner(process.env.KF_NODE_RUNNER_DIST);
const Step = runner.byId.get('core.smtp-send-email');
const results = [];
for (const { port, username, password, secure, inputs } of JSON.parse(readFileSync(0, 'utf8'))) {
  const attachments = inputs.attachments?.map((file) => ({ ...file, content: new Uint8Array(Buffer.from(file.content, 'base64')) }));
  try {
    const output = await new Step().build({
      inputs: { smtpConnection: 'sm1', ...inputs, ...(attachments ? { attachments } : {}) },
      organizationId: 'org',
      signal: new AbortController().signal,
      emit: () => {},
      connectorInstanceResolver: async () => ({ authType: 'SMTP', creds: { host: '127.0.0.1', port, secure, username, password } }),
    });
    results.push({ output });
  } catch (error) {
    results.push({ error: error.message });
  }
}
process.stdout.write(JSON.stringify(results), () => process.exit(0));
