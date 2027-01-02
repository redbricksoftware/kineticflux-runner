// A stand-in for the cloud on 127.0.0.1, which writes down everything that an On-Prem Agent does.
// node agent_cloud.mjs <folder of the Node runner> <scenario> <program> [arguments before "agent"…]
// Signatures are checked, and replies encrypted, with the same libraries as in the service. Prints one line of JSON.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { spawn } from 'node:child_process';
import { chmodSync, mkdtempSync, existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const [runner, scenario, ...program] = process.argv.slice(2);
const { AEAD_AES_128_GCM, CipherSuite, KDF_HKDF_SHA256, KEM_DHKEM_X25519_HKDF_SHA256 } = await import(`${runner}/node_modules/hpke/index.js`);
const { agentEnrolmentText, agentReplyContext, agentSigningText } = await import(`${runner}/node_modules/@kineticflux/shared-dto/dist/agents/agentSecrets.js`);

const AGENT = '0197f1de-0000-7000-8000-00000000000b';
const ORG = '0197f1de-0000-7000-8000-0000000000aa';
const SECRET = '0197f1de-0000-7000-8000-00000000000c';
const CONNECTION = '0197f1de-0000-7000-8000-00000000000d';
const TOKEN = 'session-token-of-the-test-0123456789';
/** The numbers of the Node agent. */
const LEVELS = { 20: 'debug', 30: 'info', 40: 'warn', 50: 'error' };
const home = mkdtempSync(join(tmpdir(), 'kf-agent-test-'));

const sha = (key) => `SHA256:${createHash('sha256').update(Buffer.from(key, 'base64url')).digest('base64').replace(/=+$/, '')}`;
const isSignedBy = (key, text, signature) =>
  verify(null, Buffer.from(text), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key }, format: 'jwk' }), Buffer.from(signature, 'base64url'));
async function seal(replyKey, context, value) {
  const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
  const key = await suite.DeserializePublicKey(Buffer.from(replyKey, 'base64url'));
  const { encapsulatedSecret, ciphertext } = await suite.Seal(key, Buffer.from(JSON.stringify(value)), { info: Buffer.from(context) });
  return { enc: Buffer.from(encapsulatedSecret).toString('base64url'), ciphertext: Buffer.from(ciphertext).toString('base64url') };
}

// ── The cloud ───────────────────────────────────────────────────────────────
const requests = [], problems = [], streams = new Set(), nonces = new Set(), counts = new Map();
let port = 0, agentKey, assigned = [], runs = {}, streamAnswers = [], registerAnswer, enrolAnswer, sockets = new Set(), isAway = false;
const say = (event, data) => streams.forEach((stream) => stream.write(`event: ${event}\ndata: ${typeof data === 'string' ? data : JSON.stringify(data)}\n\n`));
const nth = (what) => { counts.set(what, (counts.get(what) ?? 0) + 1); return counts.get(what); };

/** An answer is a status, or [status, body, headers]. A list of them: one for each try, and the last one from then on. */
function answerOf(run, what, otherwise) {
  const list = runs[run]?.[what];
  const n = nth(`${run} ${what}`);
  return list === undefined ? otherwise : list[Math.min(n, list.length) - 1];
}

function checkProof(run, path, proof, connectorInstanceId) {
  const signed = { agentId: AGENT, flowRunId: run, attempt: proof.attempt, nonce: proof.nonce, replyKey: proof.replyKey, ...(connectorInstanceId ? { connectorInstanceId } : {}) };
  if (!agentKey || !isSignedBy(agentKey, agentSigningText(signed), proof.signature)) problems.push(`wrong signature on ${path}`);
  if (nonces.has(proof.nonce)) problems.push(`nonce used twice on ${path}`);
  nonces.add(proof.nonce);
  return agentReplyContext(signed);
}

async function answer(request, text) {
  const body = text === '' ? undefined : (() => { try { return JSON.parse(text); } catch { return text; } })();
  const { method, url, headers } = request;
  requests.push({ at: Date.now(), method, url, body, bearer: headers.authorization, type: headers['content-type'], secrets: headers['x-kf-agent-secrets'], publicKey: headers['x-kf-agent-public-key'], hasProof: 'x-kf-agent-proof' in headers, bytes: text.length });
  if (url === '/base/agent/register') {
    agentKey = headers['x-kf-agent-public-key'];
    return registerAnswer ?? [201, { agentId: body.agentId, sessionToken: TOKEN, sseUrl: `http://127.0.0.1:${port}/base/agent/stream?v=1`, keyFingerprint: sha(agentKey) }];
  }
  if (url === '/base/agent/enrol') {
    if (!isSignedBy(body.publicKey, agentEnrolmentText(AGENT, body.enrolmentCode, body.publicKey), body.signature)) problems.push('wrong signature on enrol');
    if (!enrolAnswer) agentKey = body.publicKey;
    return enrolAnswer ?? [200, { keyFingerprint: sha(body.publicKey) }];
  }
  if (url === '/base/agent/runs/assigned') return [200, { items: [...assigned.map((flowRunId) => ({ flowRunId })), { nonsense: true }] }];
  if (url.startsWith('/bucket/')) return [200, '', { etag: '"x"' }];
  const [, run, what] = /^\/base\/agent\/runs\/([^/]+)\/([^/]+)$/.exec(url) ?? [];
  const spec = runs[run];
  if (!spec) { problems.push(`unknown ${method} ${url}`); return 404; }
  switch (what) {
    case 'start': return answerOf(run, what, 204);
    case 'snapshot': return answerOf(run, what, [200, snapshotOf(run, spec)]);
    case 'heartbeat': return answerOf(run, what, 204);
    case 'log': return answerOf(run, what, 204);
    case 'terminal': return answerOf(run, what, 204);
    case 'budget-check': return [200, { canProceed: true }];
    case 'artifacts': return answerOf(run, what, [200, { artifacts: body.records.map((_, i) => ({ runArtifactId: `artifact-${i}` })) }]);
    case 'secrets': {
      const context = checkProof(run, 'secrets', body);
      const given = answerOf(run, what, [200, { secrets: { [SECRET]: 'the-stored-secret' } }]);
      if (given[0] === 200 && !given[2]?.open) given[1] = await seal(body.replyKey, context, structuredClone(given[1]));
      return [...given];
    }
    case 'resolve-credentials': {
      const proof = headers['x-kf-agent-proof'] && JSON.parse(Buffer.from(headers['x-kf-agent-proof'], 'base64url'));
      const context = proof && checkProof(run, 'resolve-credentials', proof, body.connectorInstanceId);
      const given = answerOf(run, what, [200, { vendor: 's3', authType: 'S3_ACCESS_KEY', creds: { accessKeyId: 'AKIDTEST000000000000', secretAccessKey: 'the-access-key-of-s3', region: 'eu-central-1', bucket: 'bucket', endpoint: `http://127.0.0.1:${port}`, forcePathStyle: true } }]);
      return given[0] === 200 && proof ? [200, await seal(proof.replyKey, context, given[1])] : given;
    }
    default: problems.push(`unknown ${method} ${url}`); return 404;
  }
}

const server = createServer(async (request, response) => {
  if (request.url === '/base/agent/stream?v=1') {
    requests.push({ at: Date.now(), method: request.method, url: request.url, bearer: request.headers.authorization, accept: request.headers.accept });
    const [status, type, text] = streamAnswers.shift() ?? [200, 'text/event-stream'];
    response.writeHead(status, { 'content-type': type ?? 'text/plain' });
    if (status !== 200 || type !== 'text/event-stream' || text !== undefined) return response.end(text ?? 'no');
    streams.add(response);
    response.on('close', () => streams.delete(response));
    return response.write(`: hello\r\n\r\nevent: connected\r\ndata: {"agentId":\r\ndata: "${AGENT}"}\r\n\r\n`);
  }
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  let given = await answer(request, Buffer.concat(chunks).toString());
  given = Array.isArray(given) ? given : [given];
  const [status, body, headers] = given;
  if (status === 'hang up') return request.socket.destroy();
  response.writeHead(status, { 'content-type': 'application/json', ...headers });
  response.end(body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body));
}).on('connection', (socket) => {
  if (isAway) return socket.destroy();
  sockets.add(socket);
  socket.on('close', () => sockets.delete(socket));
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
port = server.address().port;
const cloudUrl = `http://127.0.0.1:${port}/base/`;

// ── Flows ───────────────────────────────────────────────────────────────────
const step = (id, componentId, componentVersion, config = {}) => ({ id, type: 'component', position: { x: 0, y: 0 }, data: { componentId, componentVersion, ...config } });
const edge = (source, sourceHandle, target, targetHandle) => ({ id: `${source}-${target}`, source, sourceHandle, target, targetHandle });
const logger = (config = {}, version = 2) => step('say', 'core.logger', version, { data: { a: 1 }, message: 'hello {{a}}', level: 'info', ...config });
const delay = (durationMs) => step('wait', 'core.delay', 4, { mode: 'duration', durationMs, passthrough: 'x' });
const artifact = [
  step('make', 'kineticflux.create_file', 3, { data: { a: 'text' }, format: 'json', filename: 'a.json' }),
  step('keep', 'kineticflux.record_artifact', 2, { destination: { kind: 'S3', connectorInstanceId: CONNECTION, bucketKey: 'runs/{{flowRunId}}/a.json' }, metadata: { of: 'test' } }),
];
const user = step('user', 'auth0.auth0_create_user', 2, { connectorInstanceId: CONNECTION, email: 'a@example.com', password: SECRET, connection: 'Users' });
const refusedConnection = [[400, { code: 'CONNECTION_NOT_USABLE', userMessage: 'Sign in to this connection again.' }]];

function snapshotOf(run, { nodes = [logger()], edges = [], flowRun = {}, limits, more = {} }) {
  return {
    flow: { flowId: 'flow-1', name: 'A flow', data: { nodes, edges } },
    flowRun: { flowRunId: run, flowId: 'flow-1', organizationId: ORG, inputs: {}, attempt: 1, maxRetries: 0, timeoutSeconds: 0, seedOutputs: null, parentFlowRunId: null, ...flowRun },
    actorContext: { organizationId: ORG, userId: 'user-1' }, resolvedSecrets: {}, ...(limits ? { limits } : {}), ...more,
  };
}
const secret = (...secrets) => ({ nodes: [user], secrets, 'resolve-credentials': refusedConnection });
const refusal = (status, code) => [status, { code, message: 'not for a run' }];

const RUNS = {
  'plain': {},
  'two-steps': { nodes: [logger(), step('pick', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.b', data: { b: [1, 2] } })] },
  'schema': { nodes: [step('check', 'core.json-transform', 2, { operation: 'validate', data: { a: 'x' }, schema: { type: 'object', properties: { a: { type: 'number' } } } })], limits: { schemaValidateTimeoutMs: 900 } },
  'halted': { nodes: [step('stop', 'core.halt', 2, { reason: 'enough' })] },
  'failing': { nodes: [step('pick', 'core.json-transform', 2, { operation: 'select', data: {} })] },
  'seeded': { nodes: [logger(), step('pick', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.a', data: {} })], edges: [edge('say', 'data', 'pick', 'data')], flowRun: { seedOutputs: { say: { data: { a: 7 } } }, parentFlowRunId: 'parent', attempt: 2 } },
  'noisy': { nodes: [logger({ message: 'ü'.repeat(2000), data: { long: 'x'.repeat(6000) } })] },
  'secret-in-log': { nodes: [logger({ message: `token ${TOKEN} sk-ant-api03-${'a'.repeat(40)}`, data: {} })] },
  'log-refused': { log: [500] },
  'timed-out': { nodes: [delay(60_000)], flowRun: { timeoutSeconds: 1 } },
  'timeout-too-long': { flowRun: { timeoutSeconds: 1_000_000 } },
  'cancelled': { nodes: [delay(60_000)], heartbeat: [204, [200, { cancelRequested: false }], [200, { cancelRequested: true }]] },
  'taken-over': { nodes: [delay(60_000)], heartbeat: [204, 410] },
  'heartbeat-broken': { nodes: [delay(1_200)], heartbeat: [204, 500, 'hang up', [200, 'no json'], 401, 204].map((a) => (a === 'hang up' ? ['hang up'] : a)) },
  'claimed': { start: [409] },
  'ended': { start: [410] },
  'start-unexpected': { start: [418] },
  'start-third-try': { start: [500, ['hang up'], 204] },
  'start-away': { start: [503] },
  'snapshot-third-try': { snapshot: [502, ['hang up'], undefined] },
  'snapshot-missing': { snapshot: [[404, { message: 'not there' }]] },
  'snapshot-away': { snapshot: [503] },
  'snapshot-no-json': { snapshot: [[200, '<html>']] },
  'snapshot-empty': { snapshot: [[200, {}]] },
  'snapshot-wrong-attempt': { flowRun: { attempt: 'x' } },
  'snapshot-wrong-timeout': { flowRun: { timeoutSeconds: 3_000_000_000 } },
  'graph-empty': { nodes: [] },
  'graph-wrong': { nodes: 'x' },
  'step-unknown': { nodes: [step('odd', 'core.unheard-of', 1)] },
  'step-newer': { nodes: [logger({}, 99)] },
  'step-older': { nodes: [logger({}, 1)] },
  'attempt-missing': { flowRun: { attempt: undefined } },
  'secret': secret([200, { secrets: { [SECRET]: 'the-stored-secret' } }]),
  'secret-second-try': secret([503, {}, { 'retry-after': '1' }], [200, { secrets: { [SECRET]: 'the-stored-secret' } }]),
  'secret-after-hang-up': secret(['hang up'], [200, { secrets: { [SECRET]: 'the-stored-secret' } }]),
  'secret-away': secret([500, {}]),
  'secret-not-sent': secret([200, { secrets: {} }]),
  'secret-not-sealed': secret([200, { secrets: { [SECRET]: 'the-stored-secret' } }, { open: '1' }]),
  'secret-odd': secret([200, { secrets: [1] }]),
  'secret-off': secret(refusal(409, 'AGENT_SECRETS_OFF')),
  'secret-locked': secret(refusal(409, 'VAULT_LOCKED')),
  'secret-signature': secret(refusal(400, 'BAD_SIGNATURE')),
  'secret-unknown-reason': secret(refusal(400, 'SOMETHING_NEW')),
  'connection-away': { ...secret([200, { secrets: { [SECRET]: 'the-stored-secret' } }]), 'resolve-credentials': [[503, {}]] },
  'artifact': { nodes: artifact, edges: [edge('make', 'file', 'keep', 'file')] },
  'artifact-refused': { nodes: artifact, edges: [edge('make', 'file', 'keep', 'file')], artifacts: [500] },
  'artifact-other-keys': { nodes: artifact, edges: [edge('make', 'file', 'keep', 'file')], 'resolve-credentials': [[200, { authType: 'API_KEY', creds: { apiKey: 'the-access-key-of-s3' } }]] },
  'large': { nodes: [step('pick', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.a', data: { a: 'y'.repeat(1_000_000) } })] },
  'report-too-large': { terminal: [413, 204] },
  'report-old-cloud': { terminal: [400, 204] },
  'report-third-try': { terminal: [503, ['hang up'], 204] },
  'report-refused': { terminal: [409] },
};
// An `undefined` in a list: what is usual.
for (const [run, spec] of Object.entries(RUNS)) if (spec.snapshot) spec.snapshot = spec.snapshot.map((a) => a ?? [200, snapshotOf(run, {})]);

// ── The agent ───────────────────────────────────────────────────────────────
const env = { PATH: process.env.PATH, HOME: home, NODE_ENV: 'test', WORKER_AGENT_HEARTBEAT_INTERVAL_MS: '300', WORKER_AGENT_MAX_CONCURRENT: '60', KINETICFLUX_ALLOW_LOOPBACK_S3: '1', KINETICFLUX_ALLOW_PRIVATE_IPS: '1', WORKER_ABORT_GRACE_MS: '500' };
function start(args, more = {}) {
  const child = spawn(program[0], [...program.slice(1), 'agent', ...args], { env: { ...env, ...more }, stdio: ['ignore', 'pipe', 'pipe'] });
  const about = { child, out: '', err: '', code: undefined };
  child.stdout.on('data', (data) => (about.out += data));
  child.stderr.on('data', (data) => (about.err += data));
  about.ended = new Promise((resolve) => child.on('close', (code) => resolve((about.code = code))));
  return about;
}
const typed = async (args, more) => { const one = start(args, more); const code = await one.ended; return { code, err: one.err, messages: messagesOf(one) }; };
const messagesOf = ({ out }) => out.split('\n').filter((line) => line.startsWith('{')).map((line) => { const { level, msg, flowRunId, err } = JSON.parse(line); return { level: LEVELS[level] ?? level, msg, flowRunId, err: err?.message ?? err }; });
async function until(what, isSo, ms = 60_000) {
  const end = Date.now() + ms;
  while (!isSo()) {
    if (Date.now() > end) { problems.push(`waited too long for: ${what}`); return; }
    await sleep(20);
  }
}
const place = join(home, '.runner-agent', 'credentials');
const mode = (path) => (statSync(path).mode & 0o777).toString(8);
const registered = () => typed(['register', '--agent-id', AGENT, '--cloud-url', cloudUrl], { AGENT_REGISTRATION_TOKEN: 'one-time' });
const connected = () => until('the stream', () => streams.size > 0);
const reported = (run) => requests.some(({ url }) => url === `/base/agent/runs/${run}/terminal`);
const started = (run) => requests.some(({ url }) => url === `/base/agent/runs/${run}/start`);
const saveCredentials = (change) => { const now = JSON.parse(readFileSync(place, 'utf8')); writeFileSync(place, JSON.stringify({ ...now, ...change })); };

const result = {};
const SCENARIOS = {
  async runs() {
    runs = RUNS;
    await registered();
    const agent = start(['run']);
    await connected();
    say('run-assigned', 'no json'); say('run-assigned', { flowRunId: 7 }); say('something-new', {}); say('ping', {});
    for (const run of Object.keys(RUNS)) {
      say('run-assigned', { flowRunId: run });
      if (run === 'timed-out') say('run-assigned', { flowRunId: run }); // once more, while it is at work
      await sleep(30);
    }
    await until('all runs', () => messagesOf(agent).filter(({ msg }) => msg.startsWith('Run completed') || msg.startsWith('Run dispatch failed') || msg.startsWith('Run already claimed') || msg.startsWith('Unexpected start') || msg.startsWith('Run reassigned')).length >= Object.keys(RUNS).length, 90_000);
    agent.child.kill('SIGTERM');
    result.code = await agent.ended;
    result.messages = messagesOf(agent);
  },
  async enrolment() {
    const file = join(home, 'text');
    writeFileSync(file, ' \n');
    result.nothing = await typed(['register', '--agent-id', AGENT, '--cloud-url', cloudUrl]);
    result.emptyFile = await typed(['register', '--agent-id', AGENT, '--cloud-url', cloudUrl, '--registration-token-file', file], { AGENT_REGISTRATION_TOKEN: 'one-time' });
    result.noFile = await typed(['register', '--agent-id', AGENT, '--cloud-url', cloudUrl, '--registration-token-file', `${file}-not`]);
    result.plainHttp = await typed(['register', '--agent-id', AGENT, '--cloud-url', 'http://cloud.example.com', '--registration-token', 'x']);
    result.noUrl = await typed(['register', '--agent-id', AGENT, '--cloud-url', 'cloud', '--registration-token', 'x']);
    result.notRegistered = await typed(['run']);
    for (const [name, given] of Object.entries({ refused: [401, {}], forbidden: [403, {}], broken: [500, 'x'.repeat(300)], odd: [201, { agentId: AGENT }], noJson: [201, 'hi'], plainStream: [201, { agentId: AGENT, sessionToken: 't', sseUrl: 'http://cloud.example.com/stream' }] })) {
      registerAnswer = given;
      result[`register ${name}`] = await typed(['register', '--agent-id', AGENT, '--cloud-url', cloudUrl, '--registration-token', 'x']);
    }
    result.hasFile = existsSync(place);
    registerAnswer = [201, { agentId: AGENT, sessionToken: TOKEN, sseUrl: `http://127.0.0.1:${port}/base/agent/stream?v=1`, maxConcurrent: 3, expiresAt: '2999-01-01T00:00:00.000Z' }]; // a cloud that stores no key
    writeFileSync(file, '  one-time-of-the-file \n');
    result.register = await typed(['register', '--agent-id', AGENT, '--cloud-url', cloudUrl, '--registration-token-file', file], { AGENT_REGISTRATION_TOKEN: 'other' });
    result.modes = [mode(join(home, '.runner-agent')), mode(place)];
    result.credentials = JSON.parse(readFileSync(place, 'utf8'));
    result.fileText = readFileSync(place, 'utf8').replace(/"registeredAt": ".*"/, '"registeredAt": ""').replaceAll(String(port), 'PORT');
    result.noCode = await typed(['enrol']);
    for (const [name, given] of Object.entries({ old: [404, {}], wrong: [400, {}], used: [409, {}], broken: [500, {}], refused: [401, {}], other: [200, { keyFingerprint: 'SHA256:x' }] })) {
      enrolAnswer = given;
      result[`enrol ${name}`] = await typed(['enrol', '--code', 'the-code']);
    }
    result.isKeyless = JSON.parse(readFileSync(place, 'utf8')).agentKey === undefined;
    enrolAnswer = undefined;
    result.enrol = await typed(['enrol'], { AGENT_ENROLMENT_CODE: 'the-code' });
    const { agentKey: key, ...others } = JSON.parse(readFileSync(place, 'utf8'));
    result.enrolled = { others, isKey: key.publicKey === agentKey && key.privateKey.length === 43, mode: mode(place) };
    chmodSync(place, 0o640);
    result.openFile = await typed(['run']);
    chmodSync(place, 0o600);
    saveCredentials({ expiresAt: '2001-01-01T00:00:00.000Z' });
    result.expired = await typed(['run']);
    writeFileSync(place, '{"agentId":');
    result.damaged = await typed(['run']);
    writeFileSync(place, '{}');
    result.incomplete = await typed(['run']);
  },
  // One slot: what does not fit is dropped, and taken when the stream comes back.
  async capacity() {
    runs = { first: { nodes: [delay(1_500)] }, second: {} };
    await registered();
    saveCredentials({ maxConcurrent: 1 });
    const agent = start(['run']);
    await connected();
    say('run-assigned', { flowRunId: 'first' });
    await until('first', () => started('first'));
    say('run-assigned', { flowRunId: 'second' });
    await until('first', () => reported('first'));
    result.early = started('second');
    await sleep(300);
    assigned = ['second'];
    streams.forEach((stream) => stream.destroy());
    await until('second', () => reported('second'));
    agent.child.kill('SIGINT');
    result.code = await agent.ended;
    result.messages = messagesOf(agent);
  },
  // Trouble with the stream, and then the agent is revoked while a run is at work.
  async revoked() {
    runs = { last: { nodes: [delay(1_500)] } };
    streamAnswers = [[503], [200, 'text/html', 'hi'], [204]];
    await registered();
    const agent = start(['run']);
    await connected();
    say('run-assigned', { flowRunId: 'last' });
    await until('last', () => started('last'));
    say('revoked', { reason: 'by an administrator' });
    result.code = await agent.ended;
    result.isReported = reported('last');
    result.messages = messagesOf(agent);
  },
  async 'session-unknown'() {
    streamAnswers = [[401]];
    await registered();
    const agent = start(['run']);
    result.code = await agent.ended;
    result.messages = messagesOf(agent);
    runs = { one: { start: [401] } };
    const other = start(['run']);
    await connected();
    say('run-assigned', { flowRunId: 'one' });
    result.otherCode = await other.ended;
    result.otherMessages = messagesOf(other);
  },
  // The cloud vanishes for some seconds while a run is at work and ends.
  async away() {
    runs = { one: { nodes: [logger(), delay(1_500)], edges: [edge('say', 'data', 'wait', 'passthrough')] } };
    await registered();
    const agent = start(['run']);
    await connected();
    say('run-assigned', { flowRunId: 'one' });
    await until('one', () => started('one'));
    await sleep(700);
    isAway = true;
    sockets.forEach((socket) => socket.destroy());
    await sleep(3_000);
    result.isEarly = reported('one');
    isAway = false;
    await until('the report', () => reported('one'));
    await until('the list of runs', () => requests.filter(({ url }) => url.endsWith('/assigned')).length > 1);
    await sleep(200);
    agent.child.kill('SIGTERM');
    result.code = await agent.ended;
    result.messages = messagesOf(agent);
  },
  // Told to stop while a run is at work that is soon done, and with one that is not.
  async stopped() {
    runs = { short: { nodes: [delay(1_500)] }, long: { nodes: [delay(60_000)] }, late: {} };
    await registered();
    const agent = start(['run']);
    await connected();
    say('run-assigned', { flowRunId: 'short' });
    await until('short', () => started('short'));
    agent.child.kill('SIGTERM');
    await sleep(100);
    agent.child.kill('SIGTERM');
    say('run-assigned', { flowRunId: 'late' });
    result.code = await agent.ended;
    result.isReported = reported('short');
    result.isLateTaken = started('late');
    result.messages = messagesOf(agent);
    const other = start(['run'], { WORKER_AGENT_DRAIN_TIMEOUT_S: '1' });
    await connected();
    say('run-assigned', { flowRunId: 'long' });
    await until('long', () => started('long'));
    other.child.kill('SIGINT');
    result.longCode = await other.ended;
    result.isLongReported = reported('long');
    result.longMessages = messagesOf(other);
  },
  // The credentials of the other program: argument 1 of the environment says whose.
  async 'files-of-the-other'() {
    runs = { one: secret([200, { secrets: { [SECRET]: 'the-stored-secret' } }]) };
    const own = program.splice(0, program.length, ...JSON.parse(process.env.KF_OTHER_PROGRAM));
    await registered();
    program.splice(0, program.length, ...own);
    const agent = start(['run']);
    await connected();
    say('run-assigned', { flowRunId: 'one' });
    await until('one', () => reported('one'));
    agent.child.kill('SIGTERM');
    result.code = await agent.ended;
    result.messages = messagesOf(agent);
  },
};

try {
  await SCENARIOS[scenario]();
} finally {
  rmSync(home, { recursive: true, force: true });
}
const played = JSON.stringify({ requests, problems, result }).replaceAll(String(port), 'PORT').replaceAll(home, 'HOME');
process.stdout.write(`${played}\n`, () => process.exit(0));
