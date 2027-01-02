// For the tests of `kf-worker triggers`: a stand-in for SQS and Pub/Sub, and the built triggers server of the Node runner beside it,
// whose requests go to the stand-in. The tests start one of these for Node and one for Rust, so both see the same names.
//
// Prints one line: {vendors, triggers}, the ports. Both end with its stdin.
//
// POST /lab on the vendors port, with {op, ...}:
//   seed {sqs: [message], pubsub: [message], redrive, enableMessageOrdering, fail: {Action: [answer]}}   begins anew
//   log                     what the vendors were asked, in order
//   warnings                what Node has warned of since the last time
//   stop                    stops the server of Node, and answers when that is done
//   kafka {call, args}      an admin or producer call, see `kafka` below
// An answer in `fail` is {status, body}, {code, message}, {hang: true}, {drop: true}, or null for an ordinary one.
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import module, { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const dist = process.env.KF_NODE_RUNNER_DIST;
const require = createRequire(path.join(dist, '../package.json'));
const PUBLIC = { address: '93.184.216.34', family: 4 };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---- what the vendors hold ----

let lab;
function seed({ sqs = [], pubsub = [], redrive, enableMessageOrdering = false, fail = {} } = {}) {
  const queue = (messages) => messages.map((message) => ({ deliveries: 0, visibleAt: 0, ...message }));
  lab = { sqs: queue(sqs), pubsub: queue(pubsub), redrive, enableMessageOrdering, fail, log: [], tokens: 0 };
}
seed();

/** Takes up to `count` messages that are there within `waitMs`, and leases them. */
async function take(queue, count, waitMs, leaseSeconds, isGone) {
  const end = Date.now() + waitMs;
  for (;;) {
    if (isGone()) return [];
    const taken = queue.filter((message) => message.visibleAt <= Date.now()).slice(0, count);
    for (const message of taken) {
      message.deliveries++;
      message.token = `token-${++lab.tokens}`;
      message.visibleAt = Date.now() + leaseSeconds * 1000;
    }
    if (taken.length > 0 || Date.now() >= end) return taken;
    await sleep(20);
  }
}

function settle(queue, token, leaseSeconds) {
  const at = queue.findIndex((message) => message.token === token);
  if (at < 0) return false;
  if (leaseSeconds === undefined) queue.splice(at, 1);
  else queue[at].visibleAt = Date.now() + leaseSeconds * 1000;
  return true;
}

// ---- SQS over JSON ----

const md5 = (text) => crypto.createHash('md5').update(text).digest('hex');
const sqs = {
  async ReceiveMessage(body, isGone) {
    const taken = await take(lab.sqs, body.MaxNumberOfMessages, body.WaitTimeSeconds * 1000, body.VisibilityTimeout, isGone);
    if (taken.length === 0) return {};
    return {
      Messages: taken.map(({ id, body: text, attributes, deliveries, token, damaged }) => ({
        MessageId: id, ReceiptHandle: token, Body: text, MD5OfBody: damaged ? 'x' : md5(text),
        Attributes: { SenderId: 'sender', ApproximateReceiveCount: String(deliveries), ...attributes },
      })),
    };
  },
  DeleteMessageBatch: ({ Entries }) => ({ Successful: Entries.filter((e) => settle(lab.sqs, e.ReceiptHandle)).map(({ Id }) => ({ Id })), Failed: [] }),
  ChangeMessageVisibilityBatch: ({ Entries }) => ({ Successful: Entries.filter((e) => settle(lab.sqs, e.ReceiptHandle, e.VisibilityTimeout)).map(({ Id }) => ({ Id })), Failed: [] }),
  GetQueueAttributes: () => (lab.redrive ? { Attributes: { RedrivePolicy: JSON.stringify(lab.redrive) } } : {}),
};

// ---- Pub/Sub, for Node over gRPC and for Rust over REST ----

const pubsub = {
  async pull({ maxMessages }, isGone, waitMs) {
    const taken = await take(lab.pubsub, maxMessages, waitMs, 10, isGone);
    return taken.map(({ id, data, attributes, orderingKey, token }) => ({ ackId: token, message: { messageId: id, data, attributes, orderingKey, publishTime: { seconds: 1767225600, nanos: 123000000 } } }));
  },
  modifyAckDeadline: ({ ackIds, ackDeadlineSeconds }) => void ackIds.forEach((token) => settle(lab.pubsub, token, ackDeadlineSeconds)),
  acknowledge: ({ ackIds }) => void ackIds.forEach((token) => settle(lab.pubsub, token)),
  getSubscription: () => lab.enableMessageOrdering,
};

const nextFailure = (action) => lab.fail[action]?.shift();
const record = (action, body) => void lab.log.push({ action, ...body });
const GRPC_STATUS = { 3: [400, 'INVALID_ARGUMENT'], 4: [504, 'DEADLINE_EXCEEDED'], 5: [404, 'NOT_FOUND'], 7: [403, 'PERMISSION_DENIED'], 8: [429, 'RESOURCE_EXHAUSTED'], 14: [503, 'UNAVAILABLE'], 16: [401, 'UNAUTHENTICATED'] };

async function restPubsub(req, text, isGone) {
  const [, subscription, method = 'getSubscription'] = /^\/v1\/([^:?]+)(?::(\w+))?/.exec(decodeURIComponent(req.url));
  const body = text ? JSON.parse(text) : {};
  const within = Number(req.headers['x-server-timeout'] ?? 0);
  record(method, { subscription, ...body, ...(method === 'pull' ? { within } : {}) });
  const failure = nextFailure(method);
  if (failure?.hang || failure?.drop) return failure;
  if (failure) {
    const [status, name] = GRPC_STATUS[failure.code];
    return { status, body: { error: { code: status, message: failure.message, status: name } } };
  }
  if (method === 'pull') {
    const taken = await pubsub.pull(body, isGone, within * 1000);
    const receivedMessages = taken.map(({ ackId, message: { data, publishTime, ...message } }) => ({
      ackId, message: { ...message, ...(data ? { data: Buffer.from(data).toString('base64') } : {}), publishTime: new Date(publishTime.seconds * 1000 + 123).toISOString() },
    }));
    return { status: 200, body: receivedMessages.length > 0 ? { receivedMessages } : {} };
  }
  const answer = pubsub[method](body);
  return { status: 200, body: method === 'getSubscription' ? { name: subscription, ...(answer ? { enableMessageOrdering: true } : {}) } : {} };
}

const inPubsub = createRequire(require.resolve('@google-cloud/pubsub'));
const inGax = createRequire(inPubsub.resolve('google-gax'));
const grpc = inGax('@grpc/grpc-js');
const { google } = inPubsub(path.join(path.dirname(require.resolve('@google-cloud/pubsub')), '../protos/protos.js'));
const types = google.pubsub.v1;

async function startGrpc() {
  const methods = {
    pull: [types.PullRequest, types.PullResponse], modifyAckDeadline: [types.ModifyAckDeadlineRequest, google.protobuf.Empty],
    acknowledge: [types.AcknowledgeRequest, google.protobuf.Empty], getSubscription: [types.GetSubscriptionRequest, types.Subscription],
  };
  const server = new grpc.Server({ 'grpc.max_send_message_length': -1 });
  const definitions = {};
  const handlers = {};
  for (const [name, [Request, Answer]] of Object.entries(methods)) {
    const capital = name[0].toUpperCase() + name.slice(1);
    definitions[capital] = {
      path: `/google.pubsub.v1.Subscriber/${capital}`, requestStream: false, responseStream: false, requestSerialize: (x) => x, responseDeserialize: (x) => x,
      requestDeserialize: (bytes) => Request.toObject(Request.decode(bytes), { arrays: false }),
      responseSerialize: (value) => Buffer.from(Answer.encode(Answer.fromObject(value)).finish()),
    };
    handlers[capital] = async (call, reply) => {
      const within = Math.round((call.getDeadline() - Date.now()) / 1000);
      const body = call.request;
      record(name, { ...body, ...(name === 'pull' ? { within } : {}) });
      const failure = nextFailure(name);
      if (failure?.hang) return;
      if (failure?.drop) return reply({ code: 14, details: 'gone' });
      if (failure) return reply({ code: failure.code, details: failure.message });
      if (name === 'pull') {
        const taken = await pubsub.pull(body, () => call.cancelled, within * 1000 + 500);
        return reply(null, { receivedMessages: taken.map(({ ackId, message }) => ({ ackId, message: { ...message, data: Buffer.from(message.data ?? '') } })) });
      }
      const answer = pubsub[name](body);
      reply(null, name === 'getSubscription' ? { name: body.subscription, enableMessageOrdering: answer } : {});
    };
  }
  server.addService(definitions, handlers);
  return new Promise((resolve, reject) => server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(), (error, port) => (error ? reject(error) : resolve(port))));
}

// ---- Kafka: only its admin, for the tests ----

const { Kafka, logLevel } = require('kafkajs');
// The runner changes the library for itself, so it gets another copy of it.
for (const file of Object.keys(require.cache)) if (file.includes('/kafkajs/')) delete require.cache[file];
let client;
const kafka = {
  async connect({ broker, username, password, mechanism = 'plain' }) {
    client = new Kafka({ brokers: [broker], sasl: { mechanism, username, password }, logLevel: logLevel.NOTHING });
    client.a = client.admin();
    client.p = client.producer({ allowAutoTopicCreation: false });
    await client.a.connect();
    await client.p.connect();
  },
  createTopic: (topic) => client.a.createTopics({ topics: [{ numPartitions: 1, replicationFactor: 1, ...topic }], waitForLeaders: true }),
  async addPartitions({ topic, count }) {
    await client.a.createPartitions({ topicPartitions: [{ topic, count }] });
    // The old one does not know them, and drops their messages without a word.
    await client.p.disconnect();
    client.p = client.producer({ allowAutoTopicCreation: false });
    await client.p.connect();
  },
  deleteTopic: ({ topic }) => client.a.deleteTopics({ topics: [topic] }),
  deleteRecords: ({ topic, partition = 0, offset }) => client.a.deleteTopicRecords({ topic, partitions: [{ partition, offset }] }),
  positions: async ({ topic, groupId }) => {
    // The library finds no coordinator while it opens a connection for another call.
    const ask = (tries) => client.a.fetchOffsets({ groupId, topics: [topic] }).catch((error) => (tries > 0 ? sleep(200).then(() => ask(tries - 1)) : Promise.reject(error)));
    const [{ partitions }] = await ask(20);
    return partitions.map(({ partition, offset }) => [partition, offset]).sort(([a], [b]) => a - b);
  },
  setPositions: ({ topic, groupId, partitions }) => client.a.setOffsets({ topic, groupId, partitions }),
  members: async ({ groupId }) => (await client.a.describeGroups([groupId])).groups[0].members.length,
  // `size`: a value of so many bytes. `headerCount`, `headerSize`: made here too.
  send: ({ topic, messages }) => client.p.send({
    topic,
    messages: messages.map(({ size, headerCount, headerSize, ...message }) => ({
      ...message,
      ...(size ? { value: 'x'.repeat(size) } : {}),
      ...(headerCount ? { headers: Object.fromEntries(Array.from({ length: headerCount }, (_, i) => [`h${i}`, 'v'])) } : {}),
      ...(headerSize ? { headers: { big: 'h'.repeat(headerSize) } } : {}),
    })),
  }),
  async aborted({ topic, messages }) {
    const producer = client.producer({ transactionalId: `t-${crypto.randomUUID()}`, maxInFlightRequests: 1, idempotent: true });
    await producer.connect();
    const transaction = await producer.transaction();
    await transaction.send({ topic, messages });
    await transaction.abort();
    await producer.disconnect();
  },
};

// ---- the HTTP port ----

const vendors = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const text = Buffer.concat(chunks).toString();
  const isGone = () => res.destroyed;
  const answer = (status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(typeof body === 'string' ? body : JSON.stringify(body));
  };
  try {
    if (req.url === '/lab') {
      const { op, ...rest } = JSON.parse(text);
      if (op === 'seed') return answer(200, seed(rest) ?? null);
      if (op === 'log') return answer(200, lab.log);
      if (op === 'warnings') return answer(200, warnings.splice(0));
      if (op === 'stop') return answer(200, (await running.stop()) ?? null);
      if (op === 'kafka') return answer(200, (await kafka[rest.call](rest.args)) ?? null);
    }
    if (req.url === '/token') return answer(200, { access_token: 'invented', expires_in: 3600, token_type: 'Bearer' });
    let result;
    if (req.url.startsWith('/v1/')) {
      result = await restPubsub(req, text, isGone);
    } else {
      const action = req.headers['x-amz-target'].replace('AmazonSQS.', '');
      const body = JSON.parse(text);
      record(action, body);
      const failure = nextFailure(action);
      result = failure ?? { status: 200, body: await sqs[action](body, isGone) };
    }
    if (result.hang) return;
    if (result.drop) return req.socket.destroy();
    answer(result.status, result.body);
  } catch (error) {
    answer(500, { error: String(error?.stack ?? error) });
  }
});
const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const vendorsPort = await listen(vendors);

// ---- the server of Node: every name is a public address, and that is this computer ----

const grpcPort = await startGrpc();
const { GrpcClient } = inGax(inPubsub.resolve('google-gax'));
const { createStub } = GrpcClient.prototype;
GrpcClient.prototype.createStub = function (Service, options, mock) {
  return createStub.call(this, Service, { ...options, servicePath: '127.0.0.1', port: grpcPort, sslCreds: grpc.credentials.createInsecure() }, mock);
};
const realLookup = dns.lookup;
dns.promises.lookup = async (_host, options) => (options?.all ? [PUBLIC] : PUBLIC);
dns.lookup = (host, options, done = options) => {
  if (host === 'localhost' || net.isIP(host)) return realLookup(host, options, done);
  queueMicrotask(() => (options?.all ? done(null, [PUBLIC]) : done(null, PUBLIC.address, 4)));
};
const { connect } = net.Socket.prototype;
net.Socket.prototype.connect = function (...args) {
  const options = Array.isArray(args[0]) ? args[0][0] : args[0];
  // Whether it was looked up before or is looked up now.
  if (options?.host && options.host !== '127.0.0.1') Object.assign(options, { host: '127.0.0.1', lookup: undefined });
  return connect.apply(this, args);
};
https.request = (options, done) => http.request({ ...options, protocol: 'http:', agent: undefined, host: '127.0.0.1', hostname: '127.0.0.1', port: vendorsPort }, done);
module.syncBuiltinESMExports();

const warnings = [];
let running;
const { startTriggersServer } = await import(pathToFileURL(path.join(dist, 'triggers-mode/triggersServer.js')).href);
const options = JSON.parse(process.argv[2] ?? '{}');
const log = { info() {}, warn: (_fields, text) => warnings.push(text), error() {} };
// Nobody reads the output after its first line.
Object.assign(console, { log() {}, info() {}, error() {} });
console.warn = (text) => warnings.push(text);
running = await startTriggersServer({ host: '127.0.0.1', port: 0, log, ...options });
process.stdout.write(`${JSON.stringify({ vendors: vendorsPort, triggers: running.port })}\n`);
process.stdin.resume().on('end', () => process.exit(0));
