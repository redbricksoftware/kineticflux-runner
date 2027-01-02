#!/usr/bin/env node
/**
 * Job 10 (agent2): Deterministic in-process recorder for G6a (10) + G7 (18)
 * Node `probe` mode credential-test adapters.
 *
 * Zero real TCP sockets leave the process:
 *   - `hooks.mjs` intercepts all outbound HTTP/HTTPS/fetch/net/tls/DNS.
 *   - `http.createServer` is wrapped in-process so `startProbeServer` registers
 *     its request handler without listening on a real port.
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-probe-a2.mjs [--runner-commit <sha>]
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
      headers: sign(body, { nonce: `a2-${vendor}-${suffix}` }),
    },
    preparedAnswers,
    expectStatus: 200,
    expectOk,
  };
}

function stdCases(sign, vendor, fields, goodBody, opts = {}) {
  const out = [
    mkCase(sign, vendor, 'good_200', 'good', fields, [jsonAns(200, goodBody)], true),
    mkCase(sign, vendor, 'auth_401', 'refused', fields, [jsonAns(401, { error: 'Unauthorized' })], false),
    mkCase(sign, vendor, 'forbidden_403', 'forbidden', fields, [jsonAns(403, { error: 'Forbidden' })], false),
    mkCase(sign, vendor, 'rate_429', 'rate limited', fields, [jsonAns(429, { error: 'Too Many Requests' })], false),
    mkCase(sign, vendor, 'vendor_500', 'vendor 500', fields, [jsonAns(500, { error: 'Internal Server Error' })], false),
    mkCase(sign, vendor, 'net_refused', 'vendor away', fields, [netRefused], false),
    mkCase(sign, vendor, 'net_timeout', 'timeout', fields, [netTimeout], false),
  ];
  if (opts.include404) {
    out.push(mkCase(sign, vendor, 'not_found_404', 'not found', fields, [jsonAns(404, { error: 'Not Found' })], false));
  }
  return out;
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
    signV2(
      canonicalFn,
      PROBE_SECRET,
      opts.method ?? 'POST',
      opts.path ?? PROBE_PATH,
      body,
      FIXED_TS,
      opts.nonce,
    );

  // ── G6a (10 vendors) ───────────────────────────────────────────────────────
  const g6a = [
    ...stdCases(sign, 'chargebee', { site: 'acme-test', apiKey: 'cb_test_key_invented_1' }, { list: [] }),
    mkCase(sign, 'chargebee', 'missing_key', 'missing', { site: 'acme-test' }, [], false),
    mkCase(sign, 'chargebee', 'bad_site', 'invalid', { site: 'bad.site', apiKey: 'cb_test_key_invented_1' }, [], false),

    ...stdCases(
      sign,
      'connectwise',
      {
        clientId: 'cw-client-invented-1',
        companyId: 'acme',
        publicKey: 'cw-pub-invented-1',
        privateKey: 'cw-priv-invented-1',
        siteUrl: 'api-na.myconnectwise.net',
      },
      { version: 'v2024' },
    ),
    mkCase(
      sign,
      'connectwise',
      'missing_client',
      'missing',
      { companyId: 'acme', publicKey: 'p', privateKey: 's', siteUrl: 'api-na.myconnectwise.net' },
      [],
      false,
    ),
    mkCase(
      sign,
      'connectwise',
      'ssrf_loopback',
      'address refused',
      { clientId: 'c', companyId: 'a', publicKey: 'p', privateKey: 's', siteUrl: '127.0.0.1' },
      [],
      false,
    ),

    ...stdCases(
      sign,
      'elasticsearch',
      { baseUrl: 'https://es.example.com:9200/', username: 'elastic', password: 'es_pass_invented_1' },
      { cluster_name: 'demo' },
    ),
    mkCase(
      sign,
      'elasticsearch',
      'missing_password',
      'missing',
      { baseUrl: 'https://es.example.com:9200', username: 'elastic' },
      [],
      false,
    ),
    mkCase(
      sign,
      'elasticsearch',
      'ssrf_private',
      'address refused',
      { baseUrl: 'https://10.0.0.5:9200', username: 'elastic', password: 'p' },
      [],
      false,
    ),

    ...stdCases(sign, 'freshdesk', { subdomain: 'acme-fd', apiKey: 'fd_key_invented_1' }, []),
    mkCase(sign, 'freshdesk', 'missing_key', 'missing', { subdomain: 'acme-fd' }, [], false),

    ...stdCases(sign, 'freshservice', { domain: 'acme-fs', apiKey: 'fs_key_invented_1' }, { tickets: [] }),
    mkCase(sign, 'freshservice', 'missing_domain', 'missing', { apiKey: 'fs_key_invented_1' }, [], false),

    ...stdCases(sign, 'maxio', { subdomain: 'acme-mx', apiKey: 'mx_key_invented_1' }, { stats: {} }, { include404: true }),
    mkCase(sign, 'maxio', 'missing_key', 'missing', { subdomain: 'acme-mx' }, [], false),

    ...stdCases(
      sign,
      'servicenow',
      { instance: 'dev12345', username: 'admin', password: 'sn_pass_invented_1' },
      { result: [] },
    ),
    mkCase(sign, 'servicenow', 'missing_pass', 'missing', { instance: 'dev12345', username: 'admin' }, [], false),

    ...stdCases(
      sign,
      'woocommerce',
      { storeUrl: 'https://shop.example.com/', consumerKey: 'ck_invented_1', consumerSecret: 'cs_invented_1' },
      { environment: {} },
    ),
    mkCase(
      sign,
      'woocommerce',
      'missing_secret',
      'missing',
      { storeUrl: 'https://shop.example.com', consumerKey: 'ck_invented_1' },
      [],
      false,
    ),
    mkCase(
      sign,
      'woocommerce',
      'ssrf_metadata',
      'address refused',
      { storeUrl: 'http://169.254.169.254/latest', consumerKey: 'ck', consumerSecret: 'cs' },
      [],
      false,
    ),

    ...stdCases(sign, 'wufoo', { subdomain: 'acme-wf', apiKey: 'ABCD-1234-EFGH-5678' }, { Forms: [] }),
    mkCase(sign, 'wufoo', 'missing_key', 'missing', { subdomain: 'acme-wf' }, [], false),

    ...stdCases(
      sign,
      'zendesk',
      { subdomain: 'acme-zd', email: 'agent@example.com', apiToken: 'zd_token_invented_1' },
      { user: { id: 42 } },
      { include404: true },
    ),
    mkCase(
      sign,
      'zendesk',
      'unauth_no_id',
      'refused',
      { subdomain: 'acme-zd', email: 'agent@example.com', apiToken: 'zd_token_invented_1' },
      [jsonAns(200, { user: { name: 'Anonymous user' } })],
      false,
    ),
    mkCase(
      sign,
      'zendesk',
      'bad_subdomain',
      'invalid',
      { subdomain: 'ACME.BAD', email: 'agent@example.com', apiToken: 'zd_token_invented_1' },
      [],
      false,
    ),
    mkCase(
      sign,
      'zendesk',
      'missing_token',
      'missing',
      { subdomain: 'acme-zd', email: 'agent@example.com' },
      [],
      false,
    ),
  ];

  // ── G7 (18 vendors) ────────────────────────────────────────────────────────
  const g7 = [
    ...stdCases(sign, 'bitly', { apiKey: 'bitly_tok_invented_1' }, { login: 'demo' }),
    mkCase(sign, 'bitly', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'clearbit', { apiKey: 'sk_cb_invented_1' }, { name: 'Clearbit' }),
    mkCase(sign, 'clearbit', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'cohere', { apiKey: 'co_key_invented_000000000000000000000001' }, { models: [] }),
    mkCase(sign, 'cohere', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'constantcontact', { apiKey: 'cc_tok_invented_1' }, { encoded_account_id: '1' }),
    mkCase(sign, 'constantcontact', 'missing_key', 'missing', {}, [], false),

    ...stdCases(
      sign,
      'contentful',
      { accessToken: 'cf_tok_invented_1', spaceId: 'space_123' },
      { sys: { id: 'space_123' } },
      { include404: true },
    ),
    mkCase(sign, 'contentful', 'missing_space', 'missing', { accessToken: 'cf_tok_invented_1' }, [], false),
    mkCase(sign, 'contentful', 'dot_space', 'invalid', { accessToken: 'cf_tok_invented_1', spaceId: '..' }, [], false),

    ...stdCases(sign, 'drift', { accessToken: 'drift_tok_invented_1' }, { data: [] }, { include404: true }),
    mkCase(sign, 'drift', 'short_token', 'invalid', { accessToken: 'short' }, [], false),

    ...stdCases(sign, 'eventbrite', { accessToken: 'eb_tok_invented_1' }, { id: '1' }),
    mkCase(sign, 'eventbrite', 'missing_token', 'missing', {}, [], false),

    ...stdCases(sign, 'formstack', { apiKey: 'fs_tok_invented_1' }, { forms: [] }),
    mkCase(sign, 'formstack', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'front', { apiKey: 'front_tok_invented_1' }, { id: 'tea_1' }),
    mkCase(sign, 'front', 'missing_key', 'missing', {}, [], false),

    // Greenhouse (OAuth2 token mint + probe candidates/jobs/applications)
    mkCase(
      sign,
      'greenhouse',
      'good_200',
      'good',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1', userId: '12345' },
      [jsonAns(200, { access_token: 'gh_at_invented_1' }), jsonAns(200, [])],
      true,
    ),
    mkCase(
      sign,
      'greenhouse',
      'fallback_jobs_200',
      'good',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [
        jsonAns(200, { access_token: 'gh_at_invented_1' }),
        jsonAns(403, { message: 'forbidden' }),
        jsonAns(200, []),
      ],
      true,
    ),
    mkCase(
      sign,
      'greenhouse',
      'all_forbidden_403',
      'forbidden',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [
        jsonAns(200, { access_token: 'gh_at_invented_1' }),
        jsonAns(403, { message: 'forbidden' }),
        jsonAns(403, { message: 'forbidden' }),
        jsonAns(403, { message: 'forbidden' }),
      ],
      false,
    ),
    mkCase(
      sign,
      'greenhouse',
      'mint_401',
      'refused',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [jsonAns(401, { error: 'invalid_client' })],
      false,
    ),
    mkCase(
      sign,
      'greenhouse',
      'mint_400',
      'refused',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [jsonAns(400, { error: 'invalid_grant' })],
      false,
    ),
    mkCase(
      sign,
      'greenhouse',
      'mint_no_token',
      'bad shape',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [jsonAns(200, { token_type: 'bearer' })],
      false,
    ),
    mkCase(
      sign,
      'greenhouse',
      'mint_429',
      'rate limited',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [jsonAns(429, { error: 'too_many_requests' })],
      false,
    ),
    mkCase(
      sign,
      'greenhouse',
      'mint_500',
      'vendor 500',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [jsonAns(500, { error: 'boom' })],
      false,
    ),
    mkCase(
      sign,
      'greenhouse',
      'net_timeout',
      'timeout',
      { clientId: 'gh_cid_1', clientSecret: 'gh_csec_invented_1' },
      [netTimeout],
      false,
    ),
    mkCase(sign, 'greenhouse', 'missing_secret', 'missing', { clientId: 'gh_cid_1' }, [], false),

    // Help Scout (OAuth2 token mint)
    mkCase(
      sign,
      'helpscout',
      'good_200',
      'good',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(200, { access_token: 'hs_at_1' })],
      true,
    ),
    mkCase(
      sign,
      'helpscout',
      'no_token',
      'bad shape',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(200, {})],
      false,
    ),
    mkCase(
      sign,
      'helpscout',
      'auth_400',
      'refused',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(400, { error: 'invalid_client' })],
      false,
    ),
    mkCase(
      sign,
      'helpscout',
      'auth_401',
      'refused',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(401, { error: 'unauthorized' })],
      false,
    ),
    mkCase(
      sign,
      'helpscout',
      'forbidden_403',
      'forbidden',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(403, { error: 'forbidden' })],
      false,
    ),
    mkCase(
      sign,
      'helpscout',
      'rate_429',
      'rate limited',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(429, { error: 'rate limit' })],
      false,
    ),
    mkCase(
      sign,
      'helpscout',
      'vendor_500',
      'vendor 500',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [jsonAns(500, { error: 'boom' })],
      false,
    ),
    mkCase(
      sign,
      'helpscout',
      'net_timeout',
      'timeout',
      { appId: 'hs_id_1', appSecret: 'hs_sec_invented_1' },
      [netTimeout],
      false,
    ),
    mkCase(sign, 'helpscout', 'missing_secret', 'missing', { appId: 'hs_id_1' }, [], false),

    ...stdCases(sign, 'huggingface', { apiKey: 'hf_invented_000000000000000000001' }, { name: 'demo' }),
    mkCase(sign, 'huggingface', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'hunter', { apiKey: 'hunter_key_invented_1' }, { data: {} }),
    mkCase(sign, 'hunter', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'launchdarkly', { apiKey: 'api-invented-ld-1' }, { items: [] }),
    mkCase(sign, 'launchdarkly', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'outreach', { accessToken: 'or_tok_invented_1' }, { data: [] }),
    mkCase(sign, 'outreach', 'missing_token', 'missing', {}, [], false),

    ...stdCases(sign, 'salesloft', { apiKey: 'sl_key_invented_1' }, { data: {} }),
    mkCase(sign, 'salesloft', 'missing_key', 'missing', {}, [], false),

    ...stdCases(sign, 'surveymonkey', { accessToken: 'sm_tok_invented_1' }, { id: '1' }, { include404: true }),
    mkCase(sign, 'surveymonkey', 'missing_token', 'missing', {}, [], false),

    // Yotpo (OAuth2 JSON POST)
    mkCase(
      sign,
      'yotpo',
      'good_200',
      'good',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [jsonAns(200, { access_token: 'yp_at_1' })],
      true,
    ),
    mkCase(
      sign,
      'yotpo',
      'bad_json',
      'bad shape',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [{ status: 200, headers: [['content-type', 'text/plain']], bodyBase64: Buffer.from('not-json').toString('base64') }],
      false,
    ),
    mkCase(
      sign,
      'yotpo',
      'no_token',
      'bad shape',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [jsonAns(200, {})],
      false,
    ),
    mkCase(
      sign,
      'yotpo',
      'auth_401',
      'refused',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [jsonAns(401, { error: 'unauthorized' })],
      false,
    ),
    mkCase(
      sign,
      'yotpo',
      'forbidden_403',
      'forbidden',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [jsonAns(403, { error: 'forbidden' })],
      false,
    ),
    mkCase(
      sign,
      'yotpo',
      'rate_429',
      'rate limited',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [jsonAns(429, { error: 'rate limit' })],
      false,
    ),
    mkCase(
      sign,
      'yotpo',
      'vendor_500',
      'vendor 500',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [jsonAns(500, { error: 'boom' })],
      false,
    ),
    mkCase(
      sign,
      'yotpo',
      'net_timeout',
      'timeout',
      { appKey: 'yp_app_1', secretKey: 'yp_sec_invented_1' },
      [netTimeout],
      false,
    ),
    mkCase(sign, 'yotpo', 'missing_secret', 'missing', { appKey: 'yp_app_1' }, [], false),
  ];

  const c6 = await runFile({ file: 'vendors-g6a.json', runnerCommit, startProbeServer, cases: g6a });
  const c7 = await runFile({ file: 'vendors-g7.json', runnerCommit, startProbeServer, cases: g7 });
  console.log(`PROBE_A2_RECORDED_OK: vendors-g6a.json=${c6}, vendors-g7.json=${c7}, total=${c6 + c7}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
