#!/usr/bin/env node
/**
 * Job 10 Wave 2 (agent2): Deterministic in-process recorder for all 14 G12
 * HTTP credential-test adapters against real Node `startProbeServer`.
 *
 * Zero real TCP sockets leave the process (`hooks.mjs` intercepts everything).
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-probe-a2-w2.mjs [--runner-commit <sha>]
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
const netRefused = { networkError: { code: 'ECONNREFUSED', message: 'connect ECONNREFUSED' } };
const netTimeout = { networkError: { code: 'ETIMEDOUT', message: 'connect ETIMEDOUT' } };
const silentLog = { info() {}, warn() {}, error() {} };

function mkCase(sign, vendor, suffix, kind, fields, preparedAnswers, expectOk) {
  const body = JSON.stringify({ vendor, fields, organizationId: 'org-1' });
  return {
    name: `${vendor}_${suffix}`,
    kind,
    request: {
      method: 'POST',
      path: PROBE_PATH,
      body,
      headers: sign(body, { nonce: `a2w2-${vendor}-${suffix}` }),
    },
    preparedAnswers,
    expectStatus: 200,
    expectOk,
  };
}

async function runFile({ file, runnerCommit, startProbeServer, cases }) {
  const harness = makeFakeServerHarness();
  const srv = await startProbeServer({
    host: '127.0.0.1',
    port: 0,
    auth: { token: PROBE_SECRET },
    log: silentLog,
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
        request: { method: req.method, path: req.path, headers: sortedReqHeaders, body: req.body },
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
    endpoint: 'POST /probe/credential-test',
    needsConnectorCode: true,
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

  process.env.NODE_ENV = 'production';
  await installHooks(distRoot);

  const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);
  const { startProbeServer } = await load('probe/probeServer.js');
  const sharedNet = await import(pathToFileURL(path.join(distRoot, '../node_modules/@kineticflux/shared-dto/dist/network/index.js')).href);
  const canonicalFn = sharedNet.internalHmacCanonicalStringV2;

  const sign = (body, opts = {}) =>
    signV2(canonicalFn, PROBE_SECRET, opts.method ?? 'POST', opts.path ?? PROBE_PATH, body, FIXED_TS, opts.nonce);

  // Invented RSA key pair for ZoomInfo PKI JWT test (never used anywhere real).
  const { privateKey: ziPrivKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  const g12 = [
    // 1. anaplan
    mkCase(sign, 'anaplan', 'good_200', 'good', { username: 'u@example.com', password: 'pw_invented_1' }, [jsonAns(200, { tokenInfo: { tokenValue: 'ana_tok_1' } })], true),
    mkCase(sign, 'anaplan', 'auth_401', 'refused', { username: 'u@example.com', password: 'pw_invented_1' }, [jsonAns(401, { message: 'Unauthorized' })], false),
    mkCase(sign, 'anaplan', 'rate_429', 'rate limited', { username: 'u@example.com', password: 'pw_invented_1' }, [jsonAns(429, { message: 'Too Many Requests' })], false),
    mkCase(sign, 'anaplan', 'vendor_500', 'vendor 500', { username: 'u@example.com', password: 'pw_invented_1' }, [jsonAns(500, { message: 'Internal Error' })], false),
    mkCase(sign, 'anaplan', 'net_refused', 'vendor away', { username: 'u@example.com', password: 'pw_invented_1' }, [netRefused], false),
    mkCase(sign, 'anaplan', 'net_timeout', 'timeout', { username: 'u@example.com', password: 'pw_invented_1' }, [netTimeout], false),
    mkCase(sign, 'anaplan', 'missing_password', 'missing', { username: 'u@example.com' }, [], false),

    // 2. box (developerToken + ccg)
    mkCase(sign, 'box', 'devtok_good_200', 'good', { authMode: 'developerToken', accessToken: 'box_dev_tok_invented_1' }, [jsonAns(200, { id: '1' })], true),
    mkCase(sign, 'box', 'ccg_good_200', 'good', { authMode: 'ccg', clientId: 'box_cid_1', clientSecret: 'box_csec_1', boxSubjectType: 'enterprise', boxSubjectId: '999' }, [jsonAns(200, { access_token: 'box_ccg_at_1' }), jsonAns(200, { id: '1' })], true),
    mkCase(sign, 'box', 'ccg_mint_400', 'refused', { authMode: 'ccg', clientId: 'box_cid_1', clientSecret: 'box_csec_1', boxSubjectType: 'enterprise', boxSubjectId: '999' }, [jsonAns(400, { error: 'invalid_client' })], false),
    mkCase(sign, 'box', 'auth_401', 'refused', { authMode: 'developerToken', accessToken: 'box_dev_tok_invented_1' }, [jsonAns(401, { message: 'Unauthorized' })], false),
    mkCase(sign, 'box', 'forbidden_403', 'forbidden', { authMode: 'developerToken', accessToken: 'box_dev_tok_invented_1' }, [jsonAns(403, { message: 'Forbidden' })], false),
    mkCase(sign, 'box', 'rate_429', 'rate limited', { authMode: 'developerToken', accessToken: 'box_dev_tok_invented_1' }, [jsonAns(429, { message: 'Rate limited' })], false),
    mkCase(sign, 'box', 'vendor_500', 'vendor 500', { authMode: 'developerToken', accessToken: 'box_dev_tok_invented_1' }, [jsonAns(500, { message: 'boom' })], false),
    mkCase(sign, 'box', 'net_timeout', 'timeout', { authMode: 'developerToken', accessToken: 'box_dev_tok_invented_1' }, [netTimeout], false),
    mkCase(sign, 'box', 'missing_all', 'missing', {}, [], false),

    // 3. coupa
    mkCase(sign, 'coupa', 'good_200', 'good', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1', scopes: 'core.user.read' }, [jsonAns(200, { access_token: 'cp_at_1' }), jsonAns(200, [])], true),
    mkCase(sign, 'coupa', 'good_no_user_scope', 'good', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1', scopes: 'core.purchase_order.read' }, [jsonAns(200, { access_token: 'cp_at_1' })], true),
    mkCase(sign, 'coupa', 'mint_401', 'refused', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'coupa', 'probe_403', 'forbidden', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1', scopes: 'core.user.read' }, [jsonAns(200, { access_token: 'cp_at_1' }), jsonAns(403, { message: 'Forbidden' })], false),
    mkCase(sign, 'coupa', 'mint_429', 'rate limited', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'coupa', 'mint_500', 'vendor 500', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'coupa', 'net_timeout', 'timeout', { instanceName: 'acme', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1' }, [netTimeout], false),
    mkCase(sign, 'coupa', 'bad_instance', 'invalid', { instanceName: 'ab', clientId: 'cp_cid_1', clientSecret: 'cp_csec_1' }, [], false),
    mkCase(sign, 'coupa', 'missing_secret', 'missing', { instanceName: 'acme', clientId: 'cp_cid_1' }, [], false),

    // 4. cvent
    mkCase(sign, 'cvent', 'good_200', 'good', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [jsonAns(200, { access_token: 'cv_at_1' }), jsonAns(200, { data: [] })], true),
    mkCase(sign, 'cvent', 'good_eu_200', 'good', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1', region: 'eu' }, [jsonAns(200, { access_token: 'cv_at_1' }), jsonAns(200, { data: [] })], true),
    mkCase(sign, 'cvent', 'probe_500_ok', 'non-auth probe', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [jsonAns(200, { access_token: 'cv_at_1' }), jsonAns(500, { message: 'boom' })], true),
    mkCase(sign, 'cvent', 'probe_403', 'forbidden', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [jsonAns(200, { access_token: 'cv_at_1' }), jsonAns(403, { message: 'Forbidden' })], false),
    mkCase(sign, 'cvent', 'mint_401', 'refused', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'cvent', 'mint_429', 'rate limited', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'cvent', 'mint_500', 'vendor 500', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'cvent', 'net_timeout', 'timeout', { clientId: 'cv_cid_1', clientSecret: 'cv_csec_1' }, [netTimeout], false),
    mkCase(sign, 'cvent', 'missing_secret', 'missing', { clientId: 'cv_cid_1' }, [], false),

    // 5. domo
    mkCase(sign, 'domo', 'good_200', 'good', { clientId: 'dm_cid_1', clientSecret: 'dm_csec_1' }, [jsonAns(200, { access_token: 'dm_at_1' })], true),
    mkCase(sign, 'domo', 'auth_401', 'refused', { clientId: 'dm_cid_1', clientSecret: 'dm_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'domo', 'rate_429', 'rate limited', { clientId: 'dm_cid_1', clientSecret: 'dm_csec_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'domo', 'vendor_500', 'vendor 500', { clientId: 'dm_cid_1', clientSecret: 'dm_csec_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'domo', 'net_timeout', 'timeout', { clientId: 'dm_cid_1', clientSecret: 'dm_csec_1' }, [netTimeout], false),
    mkCase(sign, 'domo', 'missing_secret', 'missing', { clientId: 'dm_cid_1' }, [], false),

    // 6. marketo
    mkCase(sign, 'marketo', 'good_200', 'good', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [jsonAns(200, { access_token: 'mk_at_1' }), jsonAns(200, { success: true, result: [] })], true),
    mkCase(sign, 'marketo', 'mint_401', 'refused', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'marketo', 'probe_403', 'forbidden', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [jsonAns(200, { access_token: 'mk_at_1' }), jsonAns(403, { message: 'Forbidden' })], false),
    mkCase(sign, 'marketo', 'mint_429', 'rate limited', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'marketo', 'mint_500', 'vendor 500', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'marketo', 'net_timeout', 'timeout', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [netTimeout], false),
    mkCase(sign, 'marketo', 'bad_munchkin', 'invalid', { munchkinId: 'bad', clientId: 'mk_cid_1', clientSecret: 'mk_csec_1' }, [], false),
    mkCase(sign, 'marketo', 'missing_secret', 'missing', { munchkinId: '123-ABC-456', clientId: 'mk_cid_1' }, [], false),

    // 7. onelogin
    mkCase(sign, 'onelogin', 'good_200', 'good', { subdomain: 'acme', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [jsonAns(200, { access_token: 'ol_at_1' }), jsonAns(200, [])], true),
    mkCase(sign, 'onelogin', 'mint_401', 'refused', { subdomain: 'acme', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [jsonAns(401, { status: { message: 'Unauthorized' } })], false),
    mkCase(sign, 'onelogin', 'probe_403', 'forbidden', { subdomain: 'acme', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [jsonAns(200, { access_token: 'ol_at_1' }), jsonAns(403, { message: 'Forbidden' })], false),
    mkCase(sign, 'onelogin', 'mint_429', 'rate limited', { subdomain: 'acme', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [jsonAns(429, { message: 'rate' })], false),
    mkCase(sign, 'onelogin', 'mint_500', 'vendor 500', { subdomain: 'acme', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [jsonAns(500, { message: 'boom' })], false),
    mkCase(sign, 'onelogin', 'net_timeout', 'timeout', { subdomain: 'acme', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [netTimeout], false),
    mkCase(sign, 'onelogin', 'bad_subdomain', 'invalid', { subdomain: 'bad.sub', clientId: 'ol_cid_1', clientSecret: 'ol_csec_1' }, [], false),
    mkCase(sign, 'onelogin', 'missing_secret', 'missing', { subdomain: 'acme', clientId: 'ol_cid_1' }, [], false),

    // 8. paylocity
    mkCase(sign, 'paylocity', 'good_200', 'good', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(200, { access_token: 'pl_at_1' }), jsonAns(200, [])], true),
    mkCase(sign, 'paylocity', 'probe_404', 'not found', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(200, { access_token: 'pl_at_1' }), jsonAns(404, {})], false),
    mkCase(sign, 'paylocity', 'probe_403', 'forbidden', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(200, { access_token: 'pl_at_1' }), jsonAns(403, {})], false),
    mkCase(sign, 'paylocity', 'probe_500_ok', 'non-auth probe', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(200, { access_token: 'pl_at_1' }), jsonAns(500, {})], true),
    mkCase(sign, 'paylocity', 'mint_401', 'refused', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'paylocity', 'mint_429', 'rate limited', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'paylocity', 'mint_500', 'vendor 500', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'paylocity', 'net_timeout', 'timeout', { companyId: '12345', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [netTimeout], false),
    mkCase(sign, 'paylocity', 'bad_company', 'invalid', { companyId: 'bad-id!', clientId: 'pl_cid_1', clientSecret: 'pl_csec_1' }, [], false),
    mkCase(sign, 'paylocity', 'missing_secret', 'missing', { companyId: '12345', clientId: 'pl_cid_1' }, [], false),

    // 9. paypal
    mkCase(sign, 'paypal', 'sandbox_good_200', 'good', { environment: 'sandbox', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [jsonAns(200, { access_token: 'pp_at_1' })], true),
    mkCase(sign, 'paypal', 'live_good_200', 'good', { environment: 'live', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [jsonAns(200, { access_token: 'pp_at_1' })], true),
    mkCase(sign, 'paypal', 'auth_401', 'refused', { environment: 'sandbox', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'paypal', 'rate_429', 'rate limited', { environment: 'sandbox', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'paypal', 'vendor_500', 'vendor 500', { environment: 'sandbox', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'paypal', 'net_timeout', 'timeout', { environment: 'sandbox', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [netTimeout], false),
    mkCase(sign, 'paypal', 'bad_env', 'invalid', { environment: 'staging', clientId: 'pp_cid_1', clientSecret: 'pp_csec_1' }, [], false),
    mkCase(sign, 'paypal', 'missing_secret', 'missing', { environment: 'sandbox', clientId: 'pp_cid_1' }, [], false),

    // 10. salesforce
    mkCase(sign, 'salesforce', 'good_200', 'good', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [jsonAns(200, { access_token: 'sf_at_1', instance_url: 'https://acme.my.salesforce.com' }), jsonAns(200, { sobjects: '/services/data/v60.0/sobjects' })], true),
    mkCase(sign, 'salesforce', 'bad_domain', 'invalid', { myDomainUrl: 'https://evil.example.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [], false),
    mkCase(sign, 'salesforce', 'mint_400_invalid_client', 'refused', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [jsonAns(400, { error: 'invalid_client', error_description: 'invalid client credentials' })], false),
    mkCase(sign, 'salesforce', 'mint_400_invalid_grant', 'refused', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [jsonAns(400, { error: 'invalid_grant', error_description: 'no client credentials user enabled' })], false),
    mkCase(sign, 'salesforce', 'probe_401', 'refused', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [jsonAns(200, { access_token: 'sf_at_1', instance_url: 'https://acme.my.salesforce.com' }), jsonAns(401, [{ errorCode: 'INVALID_SESSION_ID', message: 'Session expired' }]), jsonAns(200, { access_token: 'sf_at_2', instance_url: 'https://acme.my.salesforce.com' }), jsonAns(401, [{ errorCode: 'INVALID_SESSION_ID', message: 'Session expired' }])], false),
    mkCase(sign, 'salesforce', 'mint_500', 'vendor 500', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [jsonAns(500, { error: 'server_error' })], false),
    mkCase(sign, 'salesforce', 'net_timeout', 'timeout', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1', consumerSecret: 'sf_cs_1' }, [netTimeout], false),
    mkCase(sign, 'salesforce', 'missing_secret', 'missing', { myDomainUrl: 'https://acme.my.salesforce.com', consumerKey: 'sf_ck_1' }, [], false),

    // 11. sfmc
    mkCase(sign, 'sfmc', 'good_200', 'good', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [jsonAns(200, { access_token: 'sm_at_1', rest_instance_url: 'https://mc1234567890abcdef.rest.marketingcloudapis.com/' }), jsonAns(200, {})], true),
    mkCase(sign, 'sfmc', 'mint_401', 'refused', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [jsonAns(401, { error: 'invalid_client' })], false),
    mkCase(sign, 'sfmc', 'probe_403', 'forbidden', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [jsonAns(200, { access_token: 'sm_at_1', rest_instance_url: 'https://mc1234567890abcdef.rest.marketingcloudapis.com/' }), jsonAns(403, { message: 'Forbidden' })], false),
    mkCase(sign, 'sfmc', 'mint_429', 'rate limited', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [jsonAns(429, { message: 'rate' })], false),
    mkCase(sign, 'sfmc', 'mint_500', 'vendor 500', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [jsonAns(500, { message: 'boom' })], false),
    mkCase(sign, 'sfmc', 'net_timeout', 'timeout', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [netTimeout], false),
    mkCase(sign, 'sfmc', 'bad_subdomain', 'invalid', { subdomain: 'evil.com', clientId: 'sm_cid_1', clientSecret: 'sm_csec_1' }, [], false),
    mkCase(sign, 'sfmc', 'missing_secret', 'missing', { subdomain: 'mc1234567890abcdef', clientId: 'sm_cid_1' }, [], false),

    // 12. sugarcrm (SSRF url)
    mkCase(sign, 'sugarcrm', 'good_200', 'good', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin', password: 'sg_pw_invented_1' }, [jsonAns(200, { access_token: 'sg_at_1' })], true),
    mkCase(sign, 'sugarcrm', 'auth_401', 'refused', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin', password: 'sg_pw_invented_1' }, [jsonAns(401, { error: 'need_login', error_message: 'Invalid login' })], false),
    mkCase(sign, 'sugarcrm', 'forbidden_403', 'forbidden', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin', password: 'sg_pw_invented_1' }, [jsonAns(403, { error: 'forbidden' })], false),
    mkCase(sign, 'sugarcrm', 'rate_429', 'rate limited', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin', password: 'sg_pw_invented_1' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'sugarcrm', 'vendor_500', 'vendor 500', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin', password: 'sg_pw_invented_1' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'sugarcrm', 'net_timeout', 'timeout', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin', password: 'sg_pw_invented_1' }, [netTimeout], false),
    mkCase(sign, 'sugarcrm', 'ssrf_loopback', 'address refused', { instanceUrl: 'https://127.0.0.1', username: 'admin', password: 'sg_pw_invented_1' }, [], false),
    mkCase(sign, 'sugarcrm', 'missing_password', 'missing', { instanceUrl: 'https://acme.sugarondemand.com', username: 'admin' }, [], false),

    // 13. tableau
    mkCase(sign, 'tableau', 'good_200', 'good', { serverUrl: 'https://prod-useast-a.online.tableau.com/', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(200, { credentials: { token: 'tb_tok_1' } })], true),
    mkCase(sign, 'tableau', 'no_token', 'bad shape', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(200, { credentials: {} })], false),
    mkCase(sign, 'tableau', 'auth_401', 'refused', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(401, { error: 'unauthorized' })], false),
    mkCase(sign, 'tableau', 'forbidden_403', 'forbidden', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(403, { error: 'forbidden' })], false),
    mkCase(sign, 'tableau', 'not_found_404', 'not found', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(404, { error: 'not found' })], false),
    mkCase(sign, 'tableau', 'rate_429', 'rate limited', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'tableau', 'vendor_500', 'vendor 500', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'tableau', 'net_timeout', 'timeout', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', personalAccessTokenSecret: 'tb_sec_invented_1', siteContentUrl: 'acme' }, [netTimeout], false),
    mkCase(sign, 'tableau', 'missing_secret', 'missing', { serverUrl: 'https://prod-useast-a.online.tableau.com', personalAccessTokenName: 'pat-1', siteContentUrl: 'acme' }, [], false),

    // 14. zoominfo
    mkCase(sign, 'zoominfo', 'good_200', 'good', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: ziPrivKey }, [jsonAns(200, { jwt: 'zi.jwt.tok1' })], true),
    mkCase(sign, 'zoominfo', 'bad_key', 'invalid', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: 'not-a-pem-key' }, [], false),
    mkCase(sign, 'zoominfo', 'auth_401', 'refused', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: ziPrivKey }, [jsonAns(401, { error: 'unauthorized' })], false),
    mkCase(sign, 'zoominfo', 'forbidden_403', 'forbidden', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: ziPrivKey }, [jsonAns(403, { error: 'forbidden' })], false),
    mkCase(sign, 'zoominfo', 'rate_429', 'rate limited', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: ziPrivKey }, [jsonAns(429, { error: 'rate' })], false),
    mkCase(sign, 'zoominfo', 'vendor_500', 'vendor 500', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: ziPrivKey }, [jsonAns(500, { error: 'boom' })], false),
    mkCase(sign, 'zoominfo', 'net_timeout', 'timeout', { username: 'zi@example.com', clientId: 'zi_cid_1', privateKey: ziPrivKey }, [netTimeout], false),
    mkCase(sign, 'zoominfo', 'missing_key', 'missing', { username: 'zi@example.com', clientId: 'zi_cid_1' }, [], false),
  ];

  const n = await runFile({ file: 'vendors-g12.json', runnerCommit, startProbeServer, cases: g12 });
  console.log(`Recorded vendors-g12.json: ${n} cases`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
