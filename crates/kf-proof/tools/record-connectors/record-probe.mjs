#!/usr/bin/env node
/**
 * A6: Deterministic in-process recorder for Node `probe` mode HTTP endpoints.
 *
 * Zero real TCP sockets leave the process:
 *   - `hooks.mjs` intercepts all outbound HTTP/HTTPS/fetch/net/tls/DNS.
 *   - `http.createServer` is wrapped in-process so `startProbeServer` registers
 *     its request handler without calling `listen()` on a real port.
 *   - Requests are fed via synthetic IncomingMessage/ServerResponse pairs using
 *     fixed Date (2026-01-01T00:00:00.000Z) and deterministic HMAC v2 nonces.
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-probe.mjs [--runner-commit <sha>]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { assertNoMachineLeaks, finishCaseRecording, FIXED_NOW_MS, installHooks, resetCaseDeterminism } from './hooks.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, '../../recordings/probe');
const PROBE_SECRET = 'probe-rec-secret-invented-0001';
const PROBE_PREV_SECRET = 'probe-rec-prev-secret-invented-0000';
const PROBE_PATH = '/probe/credential-test';
const FIXED_TS = String(Math.floor(FIXED_NOW_MS / 1000));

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

function signV2(canonicalFn, secret, method, pathname, body, ts, nonce) {
  const sig = crypto
    .createHmac('sha256', secret)
    .update(canonicalFn(method, pathname, ts, nonce, sha256Hex(body)))
    .digest('hex');
  return {
    authorization: `Bearer ${secret}`,
    'content-type': 'application/json',
    'x-internal-sig-version': '2',
    'x-internal-timestamp': ts,
    'x-internal-nonce': nonce,
    'x-internal-signature': sig,
  };
}

function makeFakeServerHarness() {
  let handler = null;
  const origCreateServer = http.createServer;
  http.createServer = (...args) => {
    const fn = typeof args[0] === 'function' ? args[0] : args[1];
    handler = fn;
    return {
      requestTimeout: 0,
      headersTimeout: 0,
      once() { return this; },
      removeListener() { return this; },
      listen(_port, _host, cb) { if (cb) queueMicrotask(cb); return this; },
      address() { return { address: '127.0.0.1', family: 'IPv4', port: 8090 }; },
      close(cb) { if (cb) queueMicrotask(cb); return this; },
    };
  };
  return {
    getHandler: () => handler,
    restore: () => { http.createServer = origCreateServer; },
  };
}

function invokeInProcess(handler, { method, path: reqPath, headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const bodyBuf = Buffer.from(body, 'utf8');
    const req = new Readable({
      read() {
        if (bodyBuf.length > 0) this.push(bodyBuf);
        this.push(null);
      },
    });
    const normHeaders = {};
    for (const [k, v] of Object.entries(headers)) normHeaders[k.toLowerCase()] = String(v);
    if (!normHeaders['content-length'] && bodyBuf.length > 0) {
      normHeaders['content-length'] = String(bodyBuf.length);
    }
    req.method = method;
    req.url = reqPath;
    req.headers = normHeaders;

    const resHeaders = {};
    let status = 200;
    const chunks = [];
    let headersSent = false;
    const res = {
      get headersSent() { return headersSent; },
      writeHead(code, hdrs = {}) {
        status = code;
        headersSent = true;
        for (const [k, v] of Object.entries(hdrs)) resHeaders[k.toLowerCase()] = String(v);
        return this;
      },
      setHeader(k, v) { resHeaders[k.toLowerCase()] = String(v); return this; },
      getHeader(k) { return resHeaders[k.toLowerCase()]; },
      write(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        return true;
      },
      end(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        const text = Buffer.concat(chunks).toString('utf8');
        const sortedHeaders = Object.entries(resHeaders).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
        resolve({ status, headers: sortedHeaders, body: text });
        return this;
      },
    };
    try {
      Promise.resolve(handler(req, res)).catch(reject);
    } catch (err) {
      reject(err);
    }
  });
}

const jsonAns = (status, body) => ({
  status,
  headers: [['content-type', 'application/json']],
  bodyBase64: Buffer.from(JSON.stringify(body), 'utf8').toString('base64'),
});

const silentLog = { info() {}, warn() {}, error() {} };

async function runFile({ file, endpoint, needsConnectorCode, runnerCommit, startProbeServer, canonicalFn, cases, serverOpts = {} }) {
  const harness = makeFakeServerHarness();
  const srv = await startProbeServer({
    host: '127.0.0.1',
    port: 0,
    auth: { token: PROBE_SECRET, previousToken: PROBE_PREV_SECRET },
    log: silentLog,
    ...serverOpts,
  });
  harness.restore();
  const handler = harness.getHandler();
  if (!handler) throw new Error(`Failed to capture probe handler for ${file}`);

  const recorded = [];
  try {
    for (const c of cases) {
      const answers = c.preparedAnswers ?? [];
      resetCaseDeterminism(`probe::${file}::${c.name}`, answers);
      const req = {
        method: c.request.method,
        path: c.request.path,
        headers: c.request.headers ?? {},
        body: c.request.body ?? '',
      };
      const res = await invokeInProcess(handler, req);
      const { requests: outboundRequests, fatalError } = finishCaseRecording();
      if (fatalError) {
        throw new Error(`[FATAL PROBE RECORDER ERROR] ${file} / ${c.name}: ${fatalError.message}`);
      }
      if (c.expectStatus !== undefined && res.status !== c.expectStatus) {
        throw new Error(`Expected status ${c.expectStatus} for ${file}/${c.name}, got ${res.status}: ${res.body}`);
      }
      if (c.expectOk !== undefined) {
        const parsed = JSON.parse(res.body);
        if (parsed.ok !== c.expectOk) {
          throw new Error(`Expected ok=${c.expectOk} for ${file}/${c.name}, got ${res.body}`);
        }
      }
      const sortedReqHeaders = Object.entries(req.headers)
        .map(([k, v]) => [k.toLowerCase(), String(v)])
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      recorded.push({
        name: c.name,
        kind: c.kind,
        request: {
          method: req.method,
          path: req.path,
          headers: sortedReqHeaders,
          body: req.body,
        },
        preparedAnswers: answers,
        outboundRequests,
        response: res,
      });
    }
  } finally {
    await srv.stop();
  }

  const doc = {
    format: 'kf-probe-recording-v1',
    runnerCommit,
    fixedNow: new Date(FIXED_NOW_MS).toISOString(),
    endpoint,
    needsConnectorCode,
    cases: recorded,
  };
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const serialized = `${JSON.stringify(doc, null, 2)}\n`;
  assertNoMachineLeaks(file, serialized, doc);
  fs.writeFileSync(path.join(OUT_DIR, file), serialized, 'utf8');
  return recorded.length;
}

async function main() {
  const { runnerCommit } = parseArgs(process.argv.slice(2));
  const distRoot = process.env.KF_NODE_RUNNER_DIST;
  if (!distRoot) throw new Error('KF_NODE_RUNNER_DIST must be set');

  // Ensure SSRF adapter gates are enforced (isDeployedEnv() === true).
  process.env.NODE_ENV = 'production';
  await installHooks(distRoot);

  const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);
  const probeMod = await load('probe/probeServer.js');
  const sharedNet = await import(pathToFileURL(path.join(distRoot, '../node_modules/@kineticflux/shared-dto/dist/network/index.js')).href);
  const { startProbeServer, MAX_PROBE_BODY_BYTES } = probeMod;
  const canonicalFn = sharedNet.internalHmacCanonicalStringV2;

  const sign = (body, opts = {}) =>
    signV2(
      canonicalFn,
      opts.secret ?? PROBE_SECRET,
      opts.method ?? 'POST',
      opts.path ?? PROBE_PATH,
      body,
      opts.ts ?? FIXED_TS,
      opts.nonce ?? '00000000000000000000000000000001',
    );

  let totalCases = 0;

  // 1. GET /healthz (needsConnectorCode: false)
  totalCases += await runFile({
    file: 'healthz.json',
    endpoint: 'GET /healthz',
    needsConnectorCode: false,
    runnerCommit,
    startProbeServer,
    canonicalFn,
    cases: [
      {
        name: 'get_healthz_ok',
        kind: 'good',
        request: { method: 'GET', path: '/healthz' },
        expectStatus: 200,
      },
      {
        name: 'post_healthz_not_found',
        kind: 'unknown',
        request: { method: 'POST', path: '/healthz' },
        expectStatus: 404,
      },
    ],
  });

  // 2. Unknown routes (needsConnectorCode: false)
  totalCases += await runFile({
    file: 'unknown-route.json',
    endpoint: 'ANY <unknown>',
    needsConnectorCode: false,
    runnerCommit,
    startProbeServer,
    canonicalFn,
    cases: [
      {
        name: 'get_unknown_path',
        kind: 'unknown',
        request: { method: 'GET', path: '/does-not-exist' },
        expectStatus: 404,
      },
      {
        name: 'post_unknown_probe_path',
        kind: 'unknown',
        request: { method: 'POST', path: '/probe/other', body: '{}' },
        expectStatus: 404,
      },
    ],
  });

  // 3. Protocol / auth / validation / limits (needsConnectorCode: false)
  const okDemoBody = JSON.stringify({ vendor: 'demo', fields: { apiKey: 'k-invented' }, organizationId: 'org-1' });
  const bigBody = JSON.stringify({ vendor: 'demo', fields: { big: 'x'.repeat(MAX_PROBE_BODY_BYTES) }, organizationId: 'org-1' });
  const oldTs = String(Number(FIXED_TS) - 600);
  const demoAdapters = new Map([['demo', async () => ({ ok: true })]]);
  totalCases += await runFile({
    file: 'credential-test-protocol.json',
    endpoint: 'POST /probe/credential-test',
    needsConnectorCode: false,
    runnerCommit,
    startProbeServer,
    canonicalFn,
    serverOpts: { adapters: demoAdapters, nonTestableVendors: new Set(['discord', 'generic_http']) },
    cases: [
      {
        name: 'missing_auth_401',
        kind: 'wrong token',
        request: { method: 'POST', path: PROBE_PATH, body: okDemoBody, headers: { 'content-type': 'application/json' } },
        expectStatus: 401,
      },
      {
        name: 'wrong_token_401',
        kind: 'wrong token',
        request: { method: 'POST', path: PROBE_PATH, body: okDemoBody, headers: sign(okDemoBody, { secret: 'wrong-secret', nonce: 'n-wrong' }) },
        expectStatus: 401,
      },
      {
        name: 'sig_v1_rejected_401',
        kind: 'wrong token',
        request: {
          method: 'POST',
          path: PROBE_PATH,
          body: okDemoBody,
          headers: { ...sign(okDemoBody, { nonce: 'n-v1' }), 'x-internal-sig-version': '1' },
        },
        expectStatus: 401,
      },
      {
        name: 'expired_timestamp_401',
        kind: 'wrong token',
        request: { method: 'POST', path: PROBE_PATH, body: okDemoBody, headers: sign(okDemoBody, { ts: oldTs, nonce: 'n-expired' }) },
        expectStatus: 401,
      },
      {
        name: 'nonce_first_ok_200',
        kind: 'good',
        request: { method: 'POST', path: PROBE_PATH, body: okDemoBody, headers: sign(okDemoBody, { nonce: 'n-replay-01' }) },
        expectStatus: 200,
        expectOk: true,
      },
      {
        name: 'nonce_replay_409',
        kind: 'wrong token',
        request: { method: 'POST', path: PROBE_PATH, body: okDemoBody, headers: sign(okDemoBody, { nonce: 'n-replay-01' }) },
        expectStatus: 409,
      },
      {
        name: 'previous_token_rotation_200',
        kind: 'good',
        request: { method: 'POST', path: PROBE_PATH, body: okDemoBody, headers: sign(okDemoBody, { secret: PROBE_PREV_SECRET, nonce: 'n-prev-01' }) },
        expectStatus: 200,
        expectOk: true,
      },
      {
        name: 'body_too_large_413',
        kind: 'body too large',
        request: { method: 'POST', path: PROBE_PATH, body: bigBody, headers: sign(bigBody, { nonce: 'n-big-01' }) },
        expectStatus: 413,
      },
      {
        name: 'invalid_json_400',
        kind: 'bad input',
        request: { method: 'POST', path: PROBE_PATH, body: '{bad-json', headers: sign('{bad-json', { nonce: 'n-badjson' }) },
        expectStatus: 400,
      },
      {
        name: 'missing_vendor_400',
        kind: 'bad input',
        request: {
          method: 'POST',
          path: PROBE_PATH,
          body: JSON.stringify({ fields: {} }),
          headers: sign(JSON.stringify({ fields: {} }), { nonce: 'n-novendor' }),
        },
        expectStatus: 400,
      },
      {
        name: 'missing_fields_400',
        kind: 'bad input',
        request: {
          method: 'POST',
          path: PROBE_PATH,
          body: JSON.stringify({ vendor: 'demo' }),
          headers: sign(JSON.stringify({ vendor: 'demo' }), { nonce: 'n-nofields' }),
        },
        expectStatus: 400,
      },
      {
        name: 'unknown_vendor_404',
        kind: 'unknown component',
        request: {
          method: 'POST',
          path: PROBE_PATH,
          body: JSON.stringify({ vendor: 'does_not_exist', fields: {}, organizationId: 'org-1' }),
          headers: sign(JSON.stringify({ vendor: 'does_not_exist', fields: {}, organizationId: 'org-1' }), { nonce: 'n-unknown' }),
        },
        expectStatus: 404,
      },
      {
        name: 'non_testable_vendor_discord_405',
        kind: 'unknown component',
        request: {
          method: 'POST',
          path: PROBE_PATH,
          body: JSON.stringify({ vendor: 'discord', fields: {}, organizationId: 'org-1' }),
          headers: sign(JSON.stringify({ vendor: 'discord', fields: {}, organizationId: 'org-1' }), { nonce: 'n-discord' }),
        },
        expectStatus: 405,
      },
      {
        name: 'non_testable_vendor_generic_http_405',
        kind: 'unknown component',
        request: {
          method: 'POST',
          path: PROBE_PATH,
          body: JSON.stringify({ vendor: 'generic_http', fields: {}, organizationId: 'org-1' }),
          headers: sign(JSON.stringify({ vendor: 'generic_http', fields: {}, organizationId: 'org-1' }), { nonce: 'n-genhttp' }),
        },
        expectStatus: 405,
      },
    ],
  });

  // 3b. Concurrency limit (429) recorded deterministically in its own fresh server.
  {
    const harness = makeFakeServerHarness();
    let release;
    const gate = new Promise((r) => { release = r; });
    let markStarted;
    const started = new Promise((r) => { markStarted = r; });
    const srv = await startProbeServer({
      host: '127.0.0.1',
      port: 0,
      auth: { token: PROBE_SECRET },
      maxGlobal: 1,
      maxPerOrg: 1,
      adapters: new Map([
        ['slow', async () => { markStarted(); await gate; return { ok: true }; }],
        ['fast', async () => ({ ok: true })],
      ]),
      log: silentLog,
    });
    harness.restore();
    const handler = harness.getHandler();
    const bSlow = JSON.stringify({ vendor: 'slow', fields: {}, organizationId: 'org-1' });
    const bFast = JSON.stringify({ vendor: 'fast', fields: {}, organizationId: 'org-1' });
    const hSlow = sign(bSlow, { nonce: 'n-conc-1' });
    const hFast = sign(bFast, { nonce: 'n-conc-2' });
    const p1 = invokeInProcess(handler, { method: 'POST', path: PROBE_PATH, headers: hSlow, body: bSlow });
    await started;
    const r2 = await invokeInProcess(handler, { method: 'POST', path: PROBE_PATH, headers: hFast, body: bFast });
    if (r2.status !== 429) throw new Error(`Expected 429 for concurrency limit, got ${r2.status}: ${r2.body}`);
    release();
    await p1;
    await srv.stop();

    const protoPath = path.join(OUT_DIR, 'credential-test-protocol.json');
    const protoDoc = JSON.parse(fs.readFileSync(protoPath, 'utf8'));
    protoDoc.cases.push({
      name: 'concurrency_limit_429',
      kind: 'limit',
      request: {
        method: 'POST',
        path: PROBE_PATH,
        headers: Object.entries(hFast).map(([k, v]) => [k.toLowerCase(), String(v)]).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
        body: bFast,
      },
      preparedAnswers: [],
      outboundRequests: [],
      response: r2,
      note: 'Recorded with maxGlobal=1, maxPerOrg=1 while a first request is in flight.',
    });
    const serialized = `${JSON.stringify(protoDoc, null, 2)}\n`;
    assertNoMachineLeaks('credential-test-protocol.json', serialized, protoDoc);
    fs.writeFileSync(protoPath, serialized, 'utf8');
    totalCases += 1;
  }

  // 4. Real vendor adapters (needsConnectorCode: true)
  const airtableBody = JSON.stringify({ vendor: 'airtable', fields: { token: 'pat_invented_000000000001' }, organizationId: 'org-1' });
  const ollamaPublicBody = JSON.stringify({ vendor: 'ollama', fields: { baseUrl: 'https://ollama.example.com' }, organizationId: 'org-1' });
  const ollamaLoopbackBody = JSON.stringify({ vendor: 'ollama', fields: { baseUrl: 'http://127.0.0.1:11434' }, organizationId: 'org-1' });
  const ollamaMetadataBody = JSON.stringify({ vendor: 'ollama', fields: { baseUrl: 'http://169.254.169.254/latest/meta-data' }, organizationId: 'org-1' });
  const ollamaPrivateBody = JSON.stringify({ vendor: 'ollama', fields: { baseUrl: 'https://10.0.0.1:11434' }, organizationId: 'org-1' });
  const databricksLoopbackBody = JSON.stringify({ vendor: 'databricks', fields: { host: '127.0.0.1', token: 'dapi_invented' }, organizationId: 'org-1' });

  totalCases += await runFile({
    file: 'credential-test-vendors.json',
    endpoint: 'POST /probe/credential-test',
    needsConnectorCode: true,
    runnerCommit,
    startProbeServer,
    canonicalFn,
    cases: [
      {
        name: 'airtable_good_200',
        kind: 'good',
        request: { method: 'POST', path: PROBE_PATH, body: airtableBody, headers: sign(airtableBody, { nonce: 'v-at-ok' }) },
        preparedAnswers: [jsonAns(200, { id: 'usr_invented_1' })],
        expectStatus: 200,
        expectOk: true,
      },
      {
        name: 'airtable_auth_failed_401',
        kind: 'vendor away',
        request: { method: 'POST', path: PROBE_PATH, body: airtableBody, headers: sign(airtableBody, { nonce: 'v-at-401' }) },
        preparedAnswers: [jsonAns(401, { error: { type: 'AUTHENTICATION_REQUIRED', message: 'Bad token' } })],
        expectStatus: 200,
        expectOk: false,
      },
      {
        name: 'airtable_vendor_500',
        kind: 'vendor away',
        request: { method: 'POST', path: PROBE_PATH, body: airtableBody, headers: sign(airtableBody, { nonce: 'v-at-500' }) },
        preparedAnswers: [jsonAns(500, { error: 'Internal Server Error' })],
        expectStatus: 200,
        expectOk: false,
      },
      {
        name: 'airtable_network_error',
        kind: 'vendor away',
        request: { method: 'POST', path: PROBE_PATH, body: airtableBody, headers: sign(airtableBody, { nonce: 'v-at-net' }) },
        preparedAnswers: [{ networkError: { code: 'ECONNREFUSED', message: 'connect ECONNREFUSED' } }],
        expectStatus: 200,
        expectOk: false,
      },
      {
        name: 'ollama_public_good_200',
        kind: 'good',
        request: { method: 'POST', path: PROBE_PATH, body: ollamaPublicBody, headers: sign(ollamaPublicBody, { nonce: 'v-ol-ok' }) },
        preparedAnswers: [jsonAns(200, { models: [] })],
        expectStatus: 200,
        expectOk: true,
      },
      {
        name: 'ollama_ssrf_loopback_refused',
        kind: 'address refused',
        request: { method: 'POST', path: PROBE_PATH, body: ollamaLoopbackBody, headers: sign(ollamaLoopbackBody, { nonce: 'v-ol-lo' }) },
        preparedAnswers: [],
        expectStatus: 200,
        expectOk: false,
      },
      {
        name: 'ollama_ssrf_metadata_refused',
        kind: 'address refused',
        request: { method: 'POST', path: PROBE_PATH, body: ollamaMetadataBody, headers: sign(ollamaMetadataBody, { nonce: 'v-ol-md' }) },
        preparedAnswers: [],
        expectStatus: 200,
        expectOk: false,
      },
      {
        name: 'ollama_ssrf_private_10_refused',
        kind: 'address refused',
        request: { method: 'POST', path: PROBE_PATH, body: ollamaPrivateBody, headers: sign(ollamaPrivateBody, { nonce: 'v-ol-10' }) },
        preparedAnswers: [],
        expectStatus: 200,
        expectOk: false,
      },
      {
        name: 'databricks_ssrf_loopback_host_refused',
        kind: 'address refused',
        request: { method: 'POST', path: PROBE_PATH, body: databricksLoopbackBody, headers: sign(databricksLoopbackBody, { nonce: 'v-db-lo' }) },
        preparedAnswers: [],
        expectStatus: 200,
        expectOk: false,
      },
    ],
  });

  console.log(`PROBE_RECORDED_OK: 4 files, ${totalCases} cases`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
