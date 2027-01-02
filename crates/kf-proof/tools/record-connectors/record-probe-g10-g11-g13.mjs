#!/usr/bin/env node
/**
 * Deterministic in-process recorder for the HTTP credential-test adapters of
 * G10, G11 and G13 (31 vendors) against real Node `startProbeServer`.
 *
 * Zero real TCP sockets leave the process (`hooks.mjs` intercepts everything).
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-probe-g10-g11-g13.mjs [--runner-commit <sha>]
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
      headers: sign(body, { nonce: `g1x-${vendor}-${suffix}` }),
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
  process.env.ADROLL_CLIENT_ID = 'adroll_client_invented_1';
  await installHooks(distRoot);

  const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);
  const { startProbeServer } = await load('probe/probeServer.js');
  const sharedNet = await import(pathToFileURL(path.join(distRoot, '../node_modules/@kineticflux/shared-dto/dist/network/index.js')).href);
  const canonicalFn = sharedNet.internalHmacCanonicalStringV2;

  const sign = (body, opts = {}) =>
    signV2(canonicalFn, PROBE_SECRET, opts.method ?? 'POST', opts.path ?? PROBE_PATH, body, FIXED_TS, opts.nonce);


  const K = 'key-invented-0123456789abcdefghijklmnopqrstuvwxyz';
  const zoho = { clientId: 'zc_1', clientSecret: 'zs_1', refreshToken: 'zr_1', dataCenter: 'eu' };
  const nr = { apiKey: 'NRAK-INVENTED1', accountId: '123' };
  const account = jsonAns(200, { data: { actor: { account: { id: 123 } } } });
  const tok = { access_token: 'at_1' };
  const vendors = {
    activecampaign: [{ accountUrl: 'https://acme.api-us1.com/', apiKey: K }, {}],
    bigcommerce: [{ accessToken: K, storeHash: 'abc123' }, {}],
    deepgram: [{ apiKey: K }, {}],
    elevenlabs: [{ apiKey: K }, {}],
    iterable: [{ apiKey: K }, {}],
    jumpcloud: [{ apiKey: K }, {}],
    orderful: [{ apiKey: K }, {}],
    ortto: [{ apiKey: K, apiHost: 'https://api.eu.ap3api.com/' }, {}],
    pendo: [{ integrationKey: K }, {}],
    pinecone: [{ apiKey: K }, {}],
    qdrant: [{ baseUrl: 'https://qdrant.example.com/', apiKey: K }, {}],
    weaviate: [{ baseUrl: 'https://weaviate.example.com//', apiKey: K }, {}],
    pipedrive: [{ apiKey: K }, {}],
    qualtrics: [{ apiToken: K, datacenterId: 'fra1' }, {}],
    smartrecruiters: [{ apiKey: K }, {}],
    treasuredata: [{ apiKey: '1/abc' }, {}],
    'zoho-books': [{ ...zoho, organizationId: '77' }, tok],
    'zoho-crm': [zoho, tok],
    'zoho-desk': [{ ...zoho, orgId: '88' }, tok],
    adroll: [{ accessToken: K, refreshToken: 'rt_1' }, { data: [] }],
    algolia: [{ applicationId: 'B1G2H3', apiKey: K }, {}],
    copper: [{ apiKey: K, email: 'u@example.com' }, {}],
    datadog: [{ site: 'datadoghq.eu', apiKey: K, appKey: 'app_1' }, {}, 2],
    harvest: [{ accessToken: K, accountId: '55' }, {}],
    jobvite: [{ apiKey: 'jk 1&é', apiSecret: 'js*1~' }, {}],
    quickbase: [{ userToken: 'qb_1', realmHostname: 'acme.quickbase.com' }, {}],
    serpapi: [{ apiKey: 'sk 1&é*~' }, {}],
    telegram: [{ botToken: '123:AA-b_c' }, { ok: true }],
    trello: [{ apiKey: 'tk_1', token: 'tt_1' }, {}],
    zerobounce: [{ apiKey: 'zb 1&é' }, { Credits: '100' }],
    braintree: [{ environment: 'production', merchantId: 'm1', publicKey: 'pub_é', privateKey: 'prv_1' }, { data: { ping: 'pong' } }],
    monday: [{ apiToken: K }, { data: { me: { id: '1', name: 'N' } } }],
    newrelic: [nr, {}, account],
  };
  const text = (status, s) => ({ status, headers: [['content-type', 'text/html']], bodyBase64: Buffer.from(s, 'utf8').toString('base64') });
  const cases = [];
  const add = (v, suffix, kind, fields, answers, ok) => cases.push(mkCase(sign, v, suffix, kind, fields, answers, ok));
  for (const [v, [fields, good, second]] of Object.entries(vendors)) {
    const more = second === 2 ? [jsonAns(200, [])] : second ? [second] : [];
    add(v, 'good_200', 'good', fields, [jsonAns(200, good), ...more], true);
    add(v, 'padded_secret', 'good', Object.fromEntries(Object.entries(fields).map(([k, x]) => [k, k === 'apiKey' && !['jobvite', 'serpapi', 'zerobounce'].includes(v) ? ` ${x}\n` : x])), [jsonAns(200, good), ...more], undefined);
    const secret = Object.values(fields).find((x) => x === K) ?? Object.values(fields).at(-1);
    for (const status of [400, 401, 403, 404, 422, 429, 500, 503]) {
      add(v, `status_${status}`, `vendor ${status}`, fields, [jsonAns(status, { message: 'the vendor says no', error_note: 'é' })], undefined);
    }
    add(v, 'echo_500', 'vendor 500 with the key', fields, [text(500, `<p>${'x'.repeat(150)} key ${secret} Authorization: Bearer ${secret} Api-Key: ${secret} "accessToken": "${secret}"</p>`)], false);
    add(v, 'words_500', 'vendor 500 that says rate limit', fields, [text(500, 'Rate limit: UNAUTHORIZED')], false);
    add(v, 'net_refused', 'vendor away', fields, [netRefused], false);
    add(v, 'net_timeout', 'timeout', fields, [netTimeout], false);
    for (const k of Object.keys(fields)) {
      add(v, `missing_${k}`, 'missing', Object.fromEntries(Object.entries(fields).filter(([x]) => x !== k)), [jsonAns(200, good), ...more], undefined);
    }
  }
  const f = (v, more) => ({ ...vendors[v][0], ...more });
  // Answers that only some of them look at.
  for (const status of [401, 403]) for (const word of ['missing', 'insufficient']) add('elevenlabs', `${word}_${status}`, 'good', f('elevenlabs'), [jsonAns(status, { detail: { status: `${word}_permissions` } })], true);
  add('elevenlabs', 'permissions_500', 'vendor 500', f('elevenlabs'), [jsonAns(500, { detail: { status: 'missing_permissions' } })], false);
  add('iterable', 'region_eu', 'good', f('iterable', { region: 'eu' }), [jsonAns(200, {})], true);
  add('iterable', 'region_null', 'good', f('iterable', { region: null }), [jsonAns(200, {})], true);
  for (const r of ['us', 'eu', 'jp', 'kr', '']) add('treasuredata', `region_${r || 'empty'}`, 'good', f('treasuredata', { region: r }), [jsonAns(200, {})], true);
  add('treasuredata', 'region_unknown', 'invalid', f('treasuredata', { region: 'mars' }), [], false);
  for (const v of ['zoho-books', 'zoho-crm', 'zoho-desk']) {
    for (const dc of ['com', 'in', 'com.au', 'jp', 'ca', 'sa']) add(v, `dc_${dc}`, 'good', f(v, { dataCenter: dc }), [jsonAns(200, tok)], true);
    add(v, 'dc_unknown', 'invalid', f(v, { dataCenter: 'mars' }), [], false);
    add(v, 'error_in_200', 'refused', f(v), [jsonAns(200, { error: 'invalid_code' })], false);
    add(v, 'token_in_500', 'good', f(v), [jsonAns(500, tok)], true);
    add(v, 'empty_200', 'strange', f(v), [text(200, '')], false);
    add(v, 'list_200', 'strange', f(v), [jsonAns(200, [1])], false);
    add(v, 'number_token', 'strange', f(v), [jsonAns(200, { access_token: 7 })], false);
  }
  for (const [n, h] of [['dot', 'a.b'], ['slash', 'a/b'], ['quote', 'a"é']]) {
    add('bigcommerce', `hash_${n}`, 'invalid', f('bigcommerce', { storeHash: h }), [], false);
    add('qualtrics', `dc_${n}`, 'invalid', f('qualtrics', { datacenterId: h }), [], false);
    add('algolia', `app_${n}`, 'invalid', f('algolia', { applicationId: h }), [], false);
    add('telegram', `token_${n}`, n === 'dot' ? 'good' : 'invalid', f('telegram', { botToken: h }), n === 'dot' ? [jsonAns(200, { ok: true })] : [], n === 'dot');
    add('datadog', `site_${n}`, 'invalid', f('datadog', { site: h }), [], false);
  }
  add('telegram', 'token_dots', 'invalid', f('telegram', { botToken: '..' }), [], false);
  for (const [n, a] of [['ok_false', { ok: false }], ['ok_word', { ok: 'true' }], ['null', null]]) add('telegram', n, 'strange', f('telegram'), [jsonAns(200, a)], false);
  add('datadog', 'site_upper', 'site in capitals', f('datadog', { site: 'DatadogHQ.eu' }), [jsonAns(200, {}), jsonAns(200, [])], undefined);
  for (const status of [401, 403, 429, 500]) add('datadog', `second_${status}`, `second call ${status}`, f('datadog'), [jsonAns(200, {}), jsonAns(status, { errors: ['no'] })], false);
  add('algolia', 'method_403', 'good', f('algolia'), [jsonAns(403, { message: 'Method not allowed with this API key' })], true);
  add('algolia', 'app_403', 'refused', f('algolia'), [jsonAns(403, { message: 'Invalid Application-ID or API key' })], false);
  for (const [n, c] of [['number', 5], ['zero', '0'], ['minus', -1], ['text', 'x'], ['tail', '12x'], ['space', ' 7'], ['dot', '.5'], ['bool', true], ['null', null]]) add('zerobounce', `credits_${n}`, 'credits', f('zerobounce'), [jsonAns(200, { Credits: c })], undefined);
  for (const [n, a] of [['empty', text(200, '')], ['html', text(200, '<html>')], ['null_body', jsonAns(200, null)], ['list', jsonAns(200, [])]]) {
    for (const v of ['zerobounce', 'braintree', 'monday', 'telegram', 'adroll']) add(v, `answer_${n}`, 'strange', f(v), [a], undefined);
    add('newrelic', `second_${n}`, 'strange', nr, [jsonAns(200, {}), a], false);
  }
  add('braintree', 'sandbox', 'good', f('braintree', { environment: 'sandbox' }), [jsonAns(200, { data: { ping: 'pong' } })], true);
  add('braintree', 'errors', 'refused', f('braintree'), [jsonAns(200, { errors: [{ message: 'Basic abc= was refused' }] })], false);
  add('braintree', 'errors_empty', 'strange', f('braintree'), [jsonAns(200, { errors: [], data: {} })], false);
  add('monday', 'errors', 'refused', f('monday'), [jsonAns(200, { errors: [{ message: 'Not Authenticated' }] })], false);
  add('monday', 'errors_auth', 'refused', f('monday'), [jsonAns(200, { errors: [{ message: 'Unauthenticated' }] })], false);
  add('monday', 'errors_no_text', 'refused', f('monday'), [jsonAns(200, { errors: [{}] })], false);
  add('monday', 'no_user', 'strange', f('monday'), [jsonAns(200, { data: { me: null } })], false);
  for (const status of [401, 403, 429, 500]) add('newrelic', `second_${status}`, `second call ${status}`, nr, [jsonAns(200, {}), jsonAns(status, { message: 'no' })], false);
  add('newrelic', 'account_words', 'invalid', f('newrelic', { accountId: 'abc' }), [jsonAns(200, {})], false);
  add('newrelic', 'account_spaces', 'good', f('newrelic', { accountId: ' 123 ' }), [jsonAns(200, {}), account], true);
  add('newrelic', 'no_account', 'refused', nr, [jsonAns(200, {}), jsonAns(200, { data: { actor: { account: null } } })], false);
  add('newrelic', 'query_errors', 'refused', nr, [jsonAns(200, {}), jsonAns(200, { errors: [{ message: 'NRAK-ABC is bad' }, {}] })], false);
  add('adroll', 'vendor_message', 'vendor 400', f('adroll'), [jsonAns(400, { meta: { msg: 'bad apikey=abc' } })], false);
  add('adroll', 'vendor_desc', 'vendor 401', f('adroll'), [jsonAns(401, { error: 'e', error_description: 'Bearer abc expired' })], false);
  for (const s of [400, 404]) add('quickbase', `good_${s}`, 'good', f('quickbase'), [jsonAns(s, {})], true);
  for (const [v, field] of [['activecampaign', 'accountUrl'], ['ortto', 'apiHost'], ['qdrant', 'baseUrl'], ['weaviate', 'baseUrl']]) {
    for (const [n, u] of [['http', 'http://acme.api-us1.com'], ['loopback', 'https://127.0.0.1'], ['metadata', 'https://169.254.169.254'], ['words', 'not a url'], ['slashes', 'https://acme.api-us1.com///'], ['path', 'https://acme.api-us1.com/x/'], ['user', 'https://u:p@acme.api-us1.com']]) add(v, `url_${n}`, 'address', f(v, { [field]: u }), [jsonAns(200, {})], undefined);
  }

  const n = await runFile({ file: 'vendors-g10-g11-g13.json', runnerCommit, startProbeServer, cases });
  console.log(`Recorded vendors-g10-g11-g13.json: ${n} cases`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
