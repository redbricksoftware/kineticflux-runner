// The real client of svc (its built code in KF_SVC_DIST) against a triggers server. On stdin: {url, token, heap, poll, stream}, where
// `poll` and `stream` are [config, creds]. Prints what svc would see, one JSON line for each part.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const load = (file) => import(pathToFileURL(path.join(process.env.KF_SVC_DIST, file)).href);
const { RemoteTriggersClientService } = await load('triggers/services/remoteTriggersClient.service.js');
const { TriggerMessageMemory } = await load('triggers/services/triggerMessageMemory.js');
const { url, token, heap, poll, stream } = JSON.parse(readFileSync(0, 'utf8'));
const client = new RemoteTriggersClientService({ baseUrl: url, token, memory: new TriggerMessageMemory(heap), connectTimeoutMs: 3000 });
const show = (part, value) => process.stdout.write(`${JSON.stringify({ part, ...value })}\n`);
const short = (body) => (typeof body === 'string' && body.length > 100 ? `${body.length} characters` : body);

async function onePoll(part, answer, more = {}) {
  const seen = [];
  const abort = new AbortController();
  const options = {
    signal: abort.signal, receiveForMs: 3000, maxWaitSeconds: 1, ...more,
    onMessage: async (message) => {
      seen.push([message.id, short(message.body), message.metadata, message.deliveries, await message.deliveryLimit?.()]);
      await answer(message, abort);
    },
    onNotHandedOver: async (message, reason) => void seen.push(['not handed over', message.id, reason]),
  };
  const [{ vendor, componentName, ...config }, creds] = poll;
  const end = await client.createPollFunction(vendor, componentName)(config, creds, options).catch((error) => ({ error: error.message, code: error.code, retryable: error.retryable }));
  show(part, { seen, end });
}

if (poll) {
  await onePoll('first poll', async (message) => {
    if (message.id === 'm1') throw new Error('no');
    if (message.id === 'm3') throw Object.assign(new Error('stop'), { stopBatch: true });
  });
  await onePoll('aborted poll', async (_message, abort) => abort.abort());
  poll[1] = null;
  await onePoll('without a connection', async () => {});
}
if (stream) {
  const seen = [];
  let more;
  const [{ vendor, componentName, ...config }, creds] = stream;
  const session = await client.createStreamFunction(vendor, componentName)(config, creds, {
    signal: new AbortController().signal,
    onMessage: async (message) => {
      seen.push([short(message.body), message.metadata]);
      if (seen.length === 1) throw new Error('once more');
      if (seen.length === 4) more();
    },
    onRefused: async (message, reason) => void seen.push(['refused', message.metadata, reason.slice(0, 60)]),
  });
  show('started', {});
  await new Promise((resolve) => (more = resolve));
  await session.stop();
  await session.done;
  show('stream', { seen });
}
process.exit(0);
