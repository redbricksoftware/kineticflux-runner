// The real Pub/Sub step of the Node runner against a Publisher service on this computer. Cases on stdin: [[inputs, answer]], where an
// answer is {id} or {code, message}. Gives [{sent, output | error, code, retryable}].
import path from 'node:path';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const dist = process.env.KF_NODE_RUNNER_DIST;
const require = createRequire(path.join(dist, '../package.json'));
const inPubsub = createRequire(require.resolve('@google-cloud/pubsub'));
const inGax = createRequire(inPubsub.resolve('google-gax'));
const grpc = inGax('@grpc/grpc-js');
const { google } = inPubsub(path.join(path.dirname(require.resolve('@google-cloud/pubsub')), '../protos/protos.js'));
const { PublishRequest, PublishResponse } = google.pubsub.v1;

let sent;
let answer;
const server = new grpc.Server();
server.addService(
  { Publish: { path: '/google.pubsub.v1.Publisher/Publish', requestStream: false, responseStream: false,
    requestDeserialize: (bytes) => PublishRequest.toObject(PublishRequest.decode(bytes), { bytes: String }),
    responseSerialize: (value) => Buffer.from(PublishResponse.encode(value).finish()), requestSerialize: (x) => x, responseDeserialize: (x) => x } },
  { Publish: ({ request }, reply) => {
    sent = request;
    if (answer.code) reply({ code: answer.code, details: answer.message });
    else reply(null, { messageIds: answer.id === undefined ? [] : [answer.id] });
  } },
);
const port = await new Promise((resolve, reject) => server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(), (error, bound) => (error ? reject(error) : resolve(bound))));
process.env.PUBSUB_EMULATOR_HOST = `127.0.0.1:${port}`;

const here = path.dirname(fileURLToPath(import.meta.url));
const { loadRunner } = await import(pathToFileURL(path.join(here, 'record-connectors/engine-runner.mjs')).href);
const runner = await loadRunner(dist);
const Step = runner.byId.get('pubsub.pubsub-publish');
const creds = { projectId: 'my-project', serviceAccountJson: JSON.stringify({ type: 'service_account', client_email: 'a@b.c', private_key: 'x' }) };
const results = [];
for (const [inputs, wanted] of JSON.parse(readFileSync(0, 'utf8'))) {
  answer = wanted;
  sent = null;
  const result = {};
  try {
    result.output = await new Step().build({
      inputs: { connectorInstanceId: 'c', ...inputs },
      organizationId: 'org',
      signal: new AbortController().signal,
      emit: () => {},
      connectorInstanceResolver: async () => ({ authType: 'GOOGLE_SERVICE_ACCOUNT', creds }),
    });
  } catch (error) {
    Object.assign(result, { error: error.message, code: error.code, retryable: error.retryable });
  }
  results.push({ sent, ...result });
}
process.stdout.write(JSON.stringify(results), () => process.exit(0));
