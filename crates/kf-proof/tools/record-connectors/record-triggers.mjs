#!/usr/bin/env node
/**
 * A10: Deterministic recorder for Node `triggers` mode WebSocket frames (SQS).
 *
 * Uses the real `startTriggersServer` on `127.0.0.1:0` with a real `ws` client
 * (`hooks.mjs` allows strictly loopback TCP while keeping all SQS HTTPS traffic
 * intercepted in-process with prepared answers).
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-triggers.mjs [--runner-commit <sha>]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import module from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  assertNoMachineLeaks,
  finishCaseRecording,
  FIXED_NOW_MS,
  installHooks,
  resetCaseDeterminism,
} from './hooks.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, '../../recordings/triggers');
const TRIGGERS_SECRET = 'triggers-rec-secret-invented-0001';
const TRIGGERS_PREV_SECRET = 'triggers-rec-prev-secret-invented-0000';
const WS_PATH = '/triggers/ws';
const FIXED_TS = String(Math.floor(FIXED_NOW_MS / 1000));
const QUEUE_URL = 'https://sqs.us-east-1.amazonaws.com/123456789012/kf-queue';

const SQS_CREDS = {
  authType: 'AWS_ACCESS_KEY',
  creds: {
    accessKeyId: 'AKIDEXAMPLE',
    secretAccessKey: 'invented_aws_secret_key_0000000000000001',
    region: 'us-east-1',
    queueUrl: QUEUE_URL,
  },
};

const SQS_TRIGGER = {
  vendor: 'sqs',
  componentName: 'sqs-receive-messages',
  config: { organizationId: 'org-rec' },
};

function parseArgs(argv) {
  let runnerCommit = '805aa64';
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--runner-commit' && argv[i + 1]) runnerCommit = argv[++i];
  }
  return { runnerCommit };
}

function sha256Hex(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function signV2(canonicalFn, secret, nonce, ts = FIXED_TS) {
  const sig = crypto
    .createHmac('sha256', secret)
    .update(canonicalFn('GET', WS_PATH, ts, nonce, sha256Hex('')))
    .digest('hex');
  return {
    authorization: `Bearer ${secret}`,
    'x-internal-sig-version': '2',
    'x-internal-timestamp': ts,
    'x-internal-nonce': nonce,
    'x-internal-signature': sig,
  };
}

function sqsJsonAns(obj) {
  return {
    status: 200,
    headers: [
      ['content-type', 'application/x-amz-json-1.0'],
      ['x-amzn-requestid', 'sqs-req-1'],
    ],
    bodyBase64: Buffer.from(JSON.stringify(obj), 'utf8').toString('base64'),
  };
}

function sqsMsg(id, body, receiptHandle, receiveCount = '1') {
  const bodyStr = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    MessageId: id,
    ReceiptHandle: receiptHandle,
    Body: bodyStr,
    MD5OfBody: crypto.createHash('md5').update(bodyStr).digest('hex'),
    Attributes: { ApproximateReceiveCount: receiveCount },
  };
}

function canonicalizeHeaders(rawHeaders) {
  const pairs = [];
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lk = k.toLowerCase();
    if (lk === 'sec-websocket-key' || lk === 'sec-websocket-accept' || lk === 'date') continue;
    if (Array.isArray(v)) for (const item of v) pairs.push([lk, String(item)]);
    else if (v !== undefined) pairs.push([lk, String(v)]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs;
}

function httpUpgradeReject(port, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'GET',
      path: WS_PATH,
      headers: {
        connection: 'Upgrade',
        upgrade: 'websocket',
        'sec-websocket-version': '13',
        'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
        ...headers,
      },
    });
    req.on('upgrade', (_res, socket) => {
      socket.destroy();
      resolve({ status: 101, headers: [], body: '' });
    });
    req.on('response', (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: canonicalizeHeaders(res.headers),
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function runWsSession(WebSocket, port, headers, handlers, startFrame) {
  return new Promise((resolve, reject) => {
    const frames = [];
    let upgradeStatus = null;
    let upgradeHeaders = [];
    let closedEarly = false;

    const ws = new WebSocket(`ws://127.0.0.1:${port}${WS_PATH}`, {
      headers,
      perMessageDeflate: false,
    });

    ws.on('upgrade', (res) => {
      upgradeStatus = res.statusCode;
      upgradeHeaders = canonicalizeHeaders(res.headers);
    });

    ws.on('open', () => {
      if (startFrame) {
        const text = JSON.stringify(startFrame);
        frames.push({ direction: 'client', kind: 'text', payload: text });
        ws.send(text);
      }
    });

    const sendClient = (frame) => {
      if (closedEarly || ws.readyState !== WebSocket.OPEN) return;
      const text = JSON.stringify(frame);
      frames.push({ direction: 'client', kind: 'text', payload: text });
      ws.send(text);
    };

    const closeClient = (code = 1000, reason = 'client closed') => {
      closedEarly = true;
      ws.close(code, reason);
    };

    ws.on('message', (data, isBinary) => {
      if (isBinary) {
        const buf = Buffer.from(data);
        frames.push({ direction: 'server', kind: 'binary', payloadBase64: buf.toString('base64') });
        handlers.onBinary?.(buf, { sendClient, closeClient });
        return;
      }
      const text = Buffer.from(data).toString('utf8');
      frames.push({ direction: 'server', kind: 'text', payload: text });
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* leave null */ }
      if (parsed) handlers.onFrame?.(parsed, { sendClient, closeClient });
    });

    ws.on('close', (code, reasonBuf) => {
      resolve({
        upgradeResponse: { status: upgradeStatus, headers: upgradeHeaders, body: '' },
        frames,
        closeCode: code,
        closeReason: reasonBuf ? Buffer.from(reasonBuf).toString('utf8') : '',
      });
    });

    ws.on('error', reject);
  });
}

function writeRecording(file, runnerCommit, endpoint, cases) {
  const doc = {
    formatVersion: 1,
    format: 'kf-triggers-recording-v1',
    runnerCommit,
    endpoint,
    cases,
  };
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const serialized = `${JSON.stringify(doc, null, 2)}\n`;
  assertNoMachineLeaks(file, serialized, doc);
  fs.writeFileSync(path.join(OUT_DIR, file), serialized, 'utf8');
  return cases.length;
}

const silentLog = { info() {}, warn() {}, error() {} };

async function runPollCase({
  WebSocket,
  startTriggersServer,
  canonicalFn,
  name,
  kind,
  nonce,
  preparedAnswers,
  startFrame,
  handlers,
  serverOpts = {},
}) {
  const srv = await startTriggersServer({
    host: '127.0.0.1',
    port: 0,
    auth: { token: TRIGGERS_SECRET, previousToken: TRIGGERS_PREV_SECRET },
    maxPolls: 4,
    placeWaitMs: 500,
    pingIntervalMs: 60_000,
    drainTimeoutMs: 500,
    log: silentLog,
    ...serverOpts,
  });
  const headers = signV2(canonicalFn, TRIGGERS_SECRET, nonce);
  resetCaseDeterminism(`triggers::${name}`, preparedAnswers);
  let session;
  let rec;
  try {
    session = await Promise.race([
      runWsSession(WebSocket, srv.port, headers, handlers, startFrame),
      new Promise((_, rej) => setTimeout(() => rej(new Error(`Timeout waiting for WS close in ${name}`)), 5000)),
    ]);
    // Let fire-and-forget post-close cleanup settle before reading captured SQS requests.
    await new Promise((r) => setTimeout(r, 30));
  } finally {
    rec = finishCaseRecording();
    await srv.stop();
  }
  if (rec.fatalError) throw new Error(`[FATAL] triggers::${name}: ${rec.fatalError.message}`);
  return {
    name,
    kind,
    upgradeRequest: {
      method: 'GET',
      path: WS_PATH,
      headers: canonicalizeHeaders(headers),
    },
    upgradeResponse: session.upgradeResponse,
    frames: session.frames,
    closeCode: session.closeCode,
    closeReason: session.closeReason,
    sqsPreparedAnswers: preparedAnswers,
    sqsRequests: rec.requests,
  };
}

async function main() {
  const { runnerCommit } = parseArgs(process.argv.slice(2));
  const distRoot = process.env.KF_NODE_RUNNER_DIST;
  if (!distRoot) throw new Error('KF_NODE_RUNNER_DIST environment variable is required');

  await installHooks(distRoot, { allowLoopbackTcp: true });
  const reqFromRunner = module.createRequire(path.join(distRoot, 'index.js'));
  const { WebSocket } = reqFromRunner('ws');

  const triggersSrvMod = await import(pathToFileURL(path.join(distRoot, 'triggers-mode/triggersServer.js')).href);
  const { startTriggersServer } = triggersSrvMod;
  const msgBodyMod = await import(pathToFileURL(path.join(distRoot, 'connectors/_messageBody.js')).href);
  const largeMod = await import(pathToFileURL(path.join(distRoot, 'components/shared/net/largeAnswers.js')).href);
  const netDtoMod = reqFromRunner('@kineticflux/shared-dto/network');
  const canonicalFn = netDtoMod.internalHmacCanonicalStringV2;

  const baseStartFrame = {
    type: 'start_poll',
    trigger: SQS_TRIGGER,
    creds: SQS_CREDS,
    receiveForMs: 500,
    maxWaitSeconds: 0,
  };

  // --- 1. ws-auth.json ---
  const authSrv = await startTriggersServer({
    host: '127.0.0.1',
    port: 0,
    auth: { token: TRIGGERS_SECRET, previousToken: TRIGGERS_PREV_SECRET },
    log: silentLog,
  });
  const authCases = [];
  try {
    const wrongHeaders = signV2(canonicalFn, 'wrong-secret-0000', 'auth-wrong-1');
    const wrongRes = await httpUpgradeReject(authSrv.port, wrongHeaders);
    authCases.push({
      name: 'wrong_token',
      kind: 'auth rejected',
      upgradeRequest: { method: 'GET', path: WS_PATH, headers: canonicalizeHeaders(wrongHeaders) },
      upgradeResponse: wrongRes,
      frames: [],
      closeCode: null,
      closeReason: '',
      sqsPreparedAnswers: [],
      sqsRequests: [],
    });

    const replayHeaders = signV2(canonicalFn, TRIGGERS_SECRET, 'auth-replay-1');
    const firstSess = await runWsSession(
      WebSocket,
      authSrv.port,
      replayHeaders,
      {
        onFrame(frame, { closeClient }) {
          if (frame.type === 'poll_error') closeClient(1000, 'done');
        },
      },
      { ...baseStartFrame, trigger: { vendor: 'unknown', componentName: 'none', config: {} } },
    );
    const secondRes = await httpUpgradeReject(authSrv.port, replayHeaders);
    authCases.push({
      name: 'nonce_used_twice',
      kind: 'nonce replay rejected',
      upgradeRequest: { method: 'GET', path: WS_PATH, headers: canonicalizeHeaders(replayHeaders) },
      firstUpgradeResponse: firstSess.upgradeResponse,
      firstFrames: firstSess.frames,
      upgradeResponse: secondRes,
      frames: [],
      closeCode: null,
      closeReason: '',
      sqsPreparedAnswers: [],
      sqsRequests: [],
    });
  } finally {
    await authSrv.stop();
  }

  // --- 2. sqs-poll.json ---
  const pollCases = [];

  // message_taken
  pollCases.push(await runPollCase({
    WebSocket, startTriggersServer, canonicalFn,
    name: 'message_taken',
    kind: 'ordinary',
    nonce: 'sqs-taken-1',
    preparedAnswers: [
      sqsJsonAns({ Messages: [sqsMsg('msg-1', { hello: 'world' }, 'rh-1')] }),
      sqsJsonAns({ Successful: [{ Id: 'msg-1' }], Failed: [] }),
      sqsJsonAns({ Messages: [] }),
    ],
    startFrame: { ...baseStartFrame, receiveForMs: 0 },
    handlers: {
      onFrame(frame, { sendClient }) {
        if (frame.type === 'on_message') sendClient({ type: 'ack', callId: frame.callId });
      },
    },
  }));

  // nack (without stopBatch)
  pollCases.push(await runPollCase({
    WebSocket, startTriggersServer, canonicalFn,
    name: 'nack',
    kind: 'nack',
    nonce: 'sqs-nack-1',
    preparedAnswers: [
      sqsJsonAns({ Messages: [sqsMsg('msg-nack-1', { k: 'v' }, 'rh-nack-1')] }),
      sqsJsonAns({ Successful: [{ Id: 'msg-nack-1' }], Failed: [] }),
    ],
    startFrame: { ...baseStartFrame, receiveForMs: 0 },
    handlers: {
      onFrame(frame, { sendClient }) {
        if (frame.type === 'on_message') {
          sendClient({
            type: 'nack',
            callId: frame.callId,
            error: { message: 'transient ingest error', retryable: true },
          });
        }
      },
    },
  }));

  // nack_stop_batch (2 messages in batch 2; nack #1 with stopBatch=true releases #2 via ChangeMessageVisibilityBatch)
  pollCases.push(await runPollCase({
    WebSocket, startTriggersServer, canonicalFn,
    name: 'nack_stop_batch',
    kind: 'nack stopBatch',
    nonce: 'sqs-stopbatch-1',
    preparedAnswers: [
      sqsJsonAns({ Messages: [sqsMsg('msg-b0', { n: 0 }, 'rh-b0')] }),
      sqsJsonAns({ Successful: [{ Id: 'msg-b0' }], Failed: [] }),
      sqsJsonAns({
        Messages: [
          sqsMsg('msg-b1', { n: 1 }, 'rh-b1'),
          sqsMsg('msg-b2', { n: 2 }, 'rh-b2'),
        ],
      }),
      sqsJsonAns({ Successful: [{ Id: 'msg-b1' }, { Id: 'msg-b2' }], Failed: [] }),
    ],
    startFrame: { ...baseStartFrame, receiveForMs: 60_000 },
    handlers: {
      onFrame(frame, { sendClient }) {
        if (frame.type === 'on_message' && frame.message.id === 'msg-b0') {
          sendClient({ type: 'ack', callId: frame.callId });
        } else if (frame.type === 'on_message' && frame.message.id === 'msg-b1') {
          sendClient({
            type: 'nack',
            callId: frame.callId,
            error: { message: 'dispatcher stopping batch', stopBatch: true },
          });
        }
      },
    },
  }));

  // message_too_large (lowered MessageLimits so fixture stays compact & deterministic)
  msgBodyMod.setMessageLimits({
    maxCost: 500,
    maxBatchCost: 500,
    gate: new largeMod.LargeAnswerGate(500, 2 ** 31 - 1, 0.5),
  });
  try {
    pollCases.push(await runPollCase({
      WebSocket, startTriggersServer, canonicalFn,
      name: 'message_too_large',
      kind: 'message too large',
      nonce: 'sqs-toolarge-1',
      preparedAnswers: [
        sqsJsonAns({ Messages: [sqsMsg('msg-big-1', { text: 'x'.repeat(600) }, 'rh-big-1')] }),
        sqsJsonAns({ Messages: [] }),
      ],
      startFrame: { ...baseStartFrame, receiveForMs: 0 },
      handlers: {
        onFrame(frame, { sendClient }) {
          if (frame.type === 'on_not_handed_over') sendClient({ type: 'ack', callId: frame.callId });
        },
      },
    }));
  } finally {
    msgBodyMod.setMessageLimits(undefined);
  }

  // busy (maxPolls=1, placeWaitMs=50)
  {
    const srv = await startTriggersServer({
      host: '127.0.0.1',
      port: 0,
      auth: { token: TRIGGERS_SECRET, previousToken: TRIGGERS_PREV_SECRET },
      maxPolls: 1,
      placeWaitMs: 50,
      pingIntervalMs: 60_000,
      drainTimeoutMs: 500,
      log: silentLog,
    });
    const h1 = signV2(canonicalFn, TRIGGERS_SECRET, 'sqs-busy-1');
    const h2 = signV2(canonicalFn, TRIGGERS_SECRET, 'sqs-busy-2');
    const prepared = [
      sqsJsonAns({ Messages: [sqsMsg('msg-busy-1', { hold: true }, 'rh-busy-1')] }),
      sqsJsonAns({ Successful: [{ Id: 'msg-busy-1' }], Failed: [] }),
    ];
    resetCaseDeterminism('triggers::busy', prepared);
    let sess2;
    let rec;
    try {
      let resolveHolding;
      const holding = new Promise((r) => { resolveHolding = r; });
      const p1 = runWsSession(WebSocket, srv.port, h1, {
        onFrame(frame, { sendClient }) {
          if (frame.type === 'on_message') {
            resolveHolding({ sendClient, callId: frame.callId });
          } else if (frame.type === 'poll_error') {
            throw new Error(`busy holder received poll_error: ${JSON.stringify(frame)}`);
          }
        },
      }, { ...baseStartFrame, receiveForMs: 0 });
      const holder = await Promise.race([
        holding,
        new Promise((_, rej) => setTimeout(() => rej(new Error('Timeout waiting for busy holder on_message')), 5000)),
      ]);
      sess2 = await runWsSession(WebSocket, srv.port, h2, {}, { ...baseStartFrame, receiveForMs: 0 });
      holder.sendClient({ type: 'ack', callId: holder.callId });
      await p1;
    } finally {
      rec = finishCaseRecording();
      await srv.stop();
    }
    if (rec.fatalError) throw new Error(`[FATAL] triggers::busy: ${rec.fatalError.message}`);
    pollCases.push({
      name: 'busy',
      kind: 'BUSY',
      upgradeRequest: { method: 'GET', path: WS_PATH, headers: canonicalizeHeaders(h2) },
      upgradeResponse: sess2.upgradeResponse,
      frames: sess2.frames,
      closeCode: sess2.closeCode,
      closeReason: sess2.closeReason,
      sqsPreparedAnswers: prepared,
      sqsRequests: rec.requests,
    });
  }

  // socket_closed_before_ack
  pollCases.push(await runPollCase({
    WebSocket, startTriggersServer, canonicalFn,
    name: 'socket_closed_before_ack',
    kind: 'socket closed before ack',
    nonce: 'sqs-close-1',
    preparedAnswers: [
      sqsJsonAns({ Messages: [sqsMsg('msg-close-1', { drop: true }, 'rh-close-1')] }),
      sqsJsonAns({ Successful: [{ Id: 'msg-close-1' }], Failed: [] }),
    ],
    startFrame: { ...baseStartFrame, receiveForMs: 0 },
    handlers: {
      onFrame(frame, { closeClient }) {
        if (frame.type === 'on_message') closeClient(1000, 'drop before ack');
      },
    },
  }));

  // inline_large_body_req (body > 64 KiB triggers body_req -> binary frame)
  pollCases.push(await runPollCase({
    WebSocket, startTriggersServer, canonicalFn,
    name: 'inline_large_body_req',
    kind: 'body_req binary frame',
    nonce: 'sqs-bodyreq-1',
    preparedAnswers: [
      sqsJsonAns({ Messages: [sqsMsg('msg-b65k', { pad: 'a'.repeat(66_000) }, 'rh-b65k')] }),
      sqsJsonAns({ Successful: [{ Id: 'msg-b65k' }], Failed: [] }),
    ],
    startFrame: { ...baseStartFrame, receiveForMs: 0 },
    handlers: {
      onFrame(frame, { sendClient }) {
        if (frame.type === 'on_message') {
          sendClient({ type: 'body_req', callId: frame.callId });
          this._pendingCallId = frame.callId;
        }
      },
      onBinary(_buf, { sendClient }) {
        if (this._pendingCallId) {
          sendClient({ type: 'ack', callId: this._pendingCallId });
          this._pendingCallId = null;
        }
      },
    },
  }));

  const authCount = writeRecording('ws-auth.json', runnerCommit, WS_PATH, authCases);
  const pollCount = writeRecording('sqs-poll.json', runnerCommit, WS_PATH, pollCases);
  console.log(`TRIGGERS_RECORDED_OK: 2 files, ${authCount + pollCount} cases (ws-auth=${authCount}, sqs-poll=${pollCount})`);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
