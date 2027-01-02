#!/usr/bin/env node
/**
 * Deterministic in-process recorder for Node `probe` vendor adapters.
 *
 * Zero real TCP sockets leave the process:
 *   - `hooks.mjs` intercepts all outbound HTTP/HTTPS/fetch/net/tls/DNS.
 *   - `http.createServer` is wrapped in-process so `startProbeServer` registers
 *     its request handler without calling `listen()` on a real port.
 *   - Invented keys only. Outputs `crates/kf-proof/recordings/probe/vendors-<group>.json`
 *     in `kf-probe-recording-v1` format.
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-probe-vendors.mjs --group g2-core [--runner-commit <sha>]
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
  let group = '';
  let runnerCommit = '805aa64';
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--group' && argv[i + 1]) group = argv[++i];
    if (argv[i] === '--runner-commit' && argv[i + 1]) runnerCommit = argv[++i];
  }
  if (!group) throw new Error('--group <name> is required');
  return { group, runnerCommit };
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
  statusText: http.STATUS_CODES[status] ?? '',
  headers: [['content-type', 'application/json']],
  bodyBase64: Buffer.from(JSON.stringify(body), 'utf8').toString('base64'),
});

const timeoutAns = () => ({
  networkError: { code: 'ETIMEDOUT', message: 'connect ETIMEDOUT' },
});

const stdCases = (vendor, fields, opts = {}) => {
  const okBody = opts.okBody ?? { ok: true };
  const err401 = opts.err401 ?? { error: 'Unauthorized' };
  const err500 = opts.err500 ?? { error: 'Internal Server Error' };
  const cases = [
    { name: `${vendor}_good_200`, kind: 'good', vendor, fields, preparedAnswers: [jsonAns(200, okBody)], expectOk: true },
    { name: `${vendor}_refused_401`, kind: 'refused', vendor, fields, preparedAnswers: [jsonAns(401, err401)], expectOk: false },
  ];
  if (opts.extra) {
    for (const ex of opts.extra) {
      cases.push({ vendor, fields, ...ex });
    }
  }
  cases.push(
    { name: `${vendor}_vendor_500`, kind: 'vendor error', vendor, fields, preparedAnswers: opts.answers500 ?? [jsonAns(500, err500)], expectOk: false },
    { name: `${vendor}_timeout`, kind: 'timeout', vendor, fields, preparedAnswers: opts.answersTimeout ?? [timeoutAns()], expectOk: false },
  );
  return cases;
};

function buildG2CoreCases() {
  return [
    // G2 (18 vendors)
    ...stdCases('airtable', { token: 'pat_invented_000000000001' }, {
      okBody: { id: 'usr_invented_1' },
      extra: [
        { name: 'airtable_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'airtable_bad_ok_body', kind: 'bad answer', preparedAnswers: [jsonAns(200, { ok: true })], expectOk: false },
      ],
    }),
    ...stdCases('asana', { apiKey: '1/invented_asana_token_00001' }, {
      extra: [
        { name: 'asana_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('calendly', { apiKey: 'eyJ_invented_calendly_0001' }, {
      extra: [
        { name: 'calendly_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('clickup', { apiKey: 'pk_invented_clickup_0001' }, {
      extra: [
        { name: 'clickup_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('cloudflare', { apiKey: 'cf_invented_token_000001' }, {
      okBody: { success: true, result: { status: 'active' } },
      extra: [
        { name: 'cloudflare_inactive_200', kind: 'refused', preparedAnswers: [jsonAns(200, { success: true, result: { status: 'disabled' } })], expectOk: false },
        { name: 'cloudflare_success_false_200', kind: 'refused', preparedAnswers: [jsonAns(200, { success: false })], expectOk: false },
      ],
    }),
    ...stdCases('coda', { apiKey: 'coda_invented_key_00001' }),
    ...stdCases('digitalocean', { apiKey: 'dop_v1_invented_0000001' }),
    ...stdCases('klaviyo', { apiKey: 'pk_invented_klaviyo_0001' }),
    ...stdCases('pagerduty', { apiKey: 'pd_invented_key_0000001' }),
    ...stdCases('pandadoc', { apiKey: 'pd_doc_invented_0000001' }),
    ...stdCases('postmark', { serverToken: 'pm_invented_server_0001' }),
    ...stdCases('render', { apiKey: 'rnd_invented_key_000001' }),
    ...stdCases('sentry', { authToken: 'sntrys_invented_000001', organization: 'my-org' }, {
      extra: [
        { name: 'sentry_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { detail: 'Not found' })], expectOk: false },
      ],
    }),
    ...stdCases('todoist', { apiKey: 'td_invented_key_0000001' }, {
      extra: [
        { name: 'todoist_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('typeform', { apiKey: 'tfp_invented_key_000001' }, {
      extra: [
        { name: 'typeform_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'typeform_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
      ],
    }),
    ...stdCases('vercel', { apiKey: 'vc_invented_key_0000001' }, {
      extra: [
        { name: 'vercel_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('webflow', { apiKey: 'wf_invented_key_0000001' }),
    ...stdCases('wrike', { accessToken: 'wk_invented_token_00001' }, {
      extra: [
        { name: 'wrike_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),

    // CORE-R2 HTTP (11 vendors)
    ...stdCases('ollama', { baseUrl: 'https://ollama.example.com' }, {
      okBody: { models: [] },
      extra: [
        { name: 'ollama_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
      ],
    }),
    ...stdCases('openai', { apiKey: 'sk-invented-openai-00001' }),
    ...stdCases('anthropic', { apiKey: 'sk-ant-invented-0000001' }),
    ...stdCases('gemini', { apiKey: 'AIza_invented_gemini_001' }),
    ...stdCases('groq', { apiKey: 'gsk_invented_groq_000001' }),
    ...stdCases('mistral', { apiKey: 'mstr_invented_key_00001' }),
    ...stdCases('openrouter', { apiKey: 'sk-or-invented-00000001' }, {
      extra: [
        { name: 'openrouter_credits_402', kind: 'refused', preparedAnswers: [jsonAns(402, { error: 'Insufficient credits' })], expectOk: false },
      ],
    }),
    ...stdCases('perplexity', { apiKey: 'pplx-invented-000000001' }, {
      extra: [
        { name: 'perplexity_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
      ],
    }),
    ...stdCases('azure-openai', { apiKey: '00112233445566778899aabbccddeeff', endpoint: 'https://myres.openai.azure.com' }, {
      extra: [
        { name: 'azure-openai_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Resource not found' })], expectOk: false },
      ],
    }),
    ...stdCases('sendgrid', { apiKey: 'SG.invented_a.invented_b' }, {
      extra: [
        { name: 'sendgrid_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    {
      name: 'google_good_200',
      kind: 'good',
      vendor: 'google',
      fields: { clientId: 'inv-client-id', clientSecret: 'GOCSPX-invented_secret_1', refreshToken: '1//invented_refresh_1' },
      preparedAnswers: [jsonAns(200, { access_token: 'ya29.invented_0001' })],
      expectOk: true,
    },
    {
      name: 'google_invalid_grant_400',
      kind: 'refused',
      vendor: 'google',
      fields: { clientId: 'inv-client-id', clientSecret: 'GOCSPX-invented_secret_1', refreshToken: '1//invented_refresh_1' },
      preparedAnswers: [jsonAns(400, { error: 'invalid_grant', error_description: 'Token has been expired or revoked.' })],
      expectOk: false,
    },
    {
      name: 'google_invalid_client_401',
      kind: 'refused',
      vendor: 'google',
      fields: { clientId: 'inv-client-id', clientSecret: 'GOCSPX-invented_secret_1', refreshToken: '1//invented_refresh_1' },
      preparedAnswers: [jsonAns(401, { error: 'invalid_client' })],
      expectOk: false,
    },
    {
      name: 'google_vendor_500',
      kind: 'vendor error',
      vendor: 'google',
      fields: { clientId: 'inv-client-id', clientSecret: 'GOCSPX-invented_secret_1', refreshToken: '1//invented_refresh_1' },
      preparedAnswers: [jsonAns(500, { error: 'server_error' })],
      expectOk: false,
    },
    {
      name: 'google_timeout',
      kind: 'timeout',
      vendor: 'google',
      fields: { clientId: 'inv-client-id', clientSecret: 'GOCSPX-invented_secret_1', refreshToken: '1//invented_refresh_1' },
      preparedAnswers: [timeoutAns()],
      expectOk: false,
    },
  ];
}

function buildG3Cases() {
  const { privateKey: ghAppPem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return [
    ...stdCases('confluence', { domain: 'myco.atlassian.net', email: 'user@example.com', apiToken: 'at_invented_0001' }, {
      extra: [
        { name: 'confluence_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'confluence_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
        { name: 'confluence_bad_domain', kind: 'bad input', fields: { domain: 'evil.example.com', email: 'user@example.com', apiToken: 'at_invented_0001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('github', { authMode: 'pat', token: 'ghp_invented000000000001' }, {
      okBody: { login: 'octo' },
      extra: [
        { name: 'github_pat_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { message: 'Forbidden' })], expectOk: false },
        { name: 'github_pat_ratelimit_403', kind: 'refused', preparedAnswers: [jsonAns(403, { message: 'API rate limit exceeded' })], expectOk: false },
        { name: 'github_pat_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { message: 'Not Found' })], expectOk: false },
      ],
    }),
    {
      name: 'github_app_good_201',
      kind: 'good',
      vendor: 'github',
      fields: { authMode: 'app', appId: '12345', privateKey: ghAppPem, installationId: '67890' },
      preparedAnswers: [jsonAns(201, { token: 'ghs_inv_1', expires_at: '2026-01-01T01:00:00Z' })],
      expectOk: true,
    },
    {
      name: 'github_app_refused_401',
      kind: 'refused',
      vendor: 'github',
      fields: { authMode: 'app', appId: '12345', privateKey: ghAppPem, installationId: '67890' },
      preparedAnswers: [jsonAns(401, { message: 'Bad credentials' })],
      expectOk: false,
    },
    {
      name: 'github_app_not_found_404',
      kind: 'refused',
      vendor: 'github',
      fields: { authMode: 'app', appId: '12345', privateKey: ghAppPem, installationId: '67890' },
      preparedAnswers: [jsonAns(404, { message: 'Not Found' })],
      expectOk: false,
    },
    {
      name: 'github_app_invalid_pem',
      kind: 'bad input',
      vendor: 'github',
      fields: { authMode: 'app', appId: '12345', privateKey: 'not-a-pem', installationId: '67890' },
      preparedAnswers: [],
      expectOk: false,
    },
    ...stdCases('hubspot', { apiKey: 'pat-na1-invented-0000001' }, {
      okBody: { results: [] },
      extra: [
        { name: 'hubspot_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { message: 'Forbidden' })], expectOk: false },
        { name: 'hubspot_ratelimit_429', kind: 'refused', preparedAnswers: [jsonAns(429, { message: 'Too Many Requests' })], expectOk: false },
      ],
    }),
    ...stdCases('intercom', { accessToken: 'dG9rOmludmVudGVkXzAwMDE=' }, {
      okBody: { id: '1', type: 'admin' },
      answers500: [jsonAns(500, { error: 'Internal Server Error' }), jsonAns(500, { error: 'Internal Server Error' }), jsonAns(500, { error: 'Internal Server Error' })],
      answersTimeout: [timeoutAns(), timeoutAns(), timeoutAns()],
      extra: [
        { name: 'intercom_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { errors: [{ message: 'Forbidden' }] })], expectOk: false },
        { name: 'intercom_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { errors: [{ message: 'Not Found' }] })], expectOk: false },
      ],
    }),
    ...stdCases('jira', { domain: 'myco.atlassian.net', email: 'user@example.com', apiToken: 'at_invented_0001' }, {
      okBody: { accountId: 'u1' },
      extra: [
        { name: 'jira_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { errorMessages: ['Forbidden'] })], expectOk: false },
        { name: 'jira_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { errorMessages: ['Not Found'] })], expectOk: false },
        { name: 'jira_bad_domain', kind: 'bad input', fields: { domain: 'evil.example.com', email: 'user@example.com', apiToken: 'at_invented_0001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('linear', { apiKey: 'lin_api_invented_000000000001' }, {
      okBody: { data: { viewer: { id: 'u1', name: 'Test', email: 't@e.com' } } },
      extra: [
        { name: 'linear_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { errors: [{ message: 'Forbidden' }] })], expectOk: false },
        { name: 'linear_bad_prefix', kind: 'bad input', fields: { apiKey: 'bad_prefix_000000000001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('notion', { token: 'secret_invented_000000000001' }, {
      okBody: { object: 'user', id: 'u1' },
      extra: [
        { name: 'notion_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { object: 'error', status: 403, code: 'restricted_resource', message: 'Forbidden' })], expectOk: false },
        { name: 'notion_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { object: 'error', status: 404, code: 'object_not_found', message: 'Not Found' })], expectOk: false },
        { name: 'notion_bad_prefix', kind: 'bad input', fields: { token: 'bad_invented_000000000001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('slack', { botToken: 'xoxb-invented-0000000001' }, {
      okBody: { ok: true, user_id: 'U1' },
      extra: [
        { name: 'slack_invalid_auth_200', kind: 'refused', preparedAnswers: [jsonAns(200, { ok: false, error: 'invalid_auth' })], expectOk: false },
        { name: 'slack_missing_scope_200', kind: 'refused', preparedAnswers: [jsonAns(200, { ok: false, error: 'missing_scope' })], expectOk: false },
        { name: 'slack_bad_prefix', kind: 'bad input', fields: { botToken: 'xoxp-invented-0000000001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('stripe', { apiKey: 'sk_test_invented_000000001' }, {
      okBody: { object: 'list', data: [] },
      err401: { error: { type: 'invalid_request_error', message: 'Invalid API Key' } },
      err500: { error: { type: 'api_error', message: 'Server error' } },
      answers500: Array.from({ length: 4 }, () => jsonAns(500, { error: { type: 'api_error', message: 'Server error' } })),
      answersTimeout: Array.from({ length: 4 }, () => timeoutAns()),
      extra: [
        { name: 'stripe_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: { type: 'permission_error', message: 'No perm' } })], expectOk: false },
        { name: 'stripe_bad_prefix', kind: 'bad input', fields: { apiKey: 'bad_stripe_0000000001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
  ];
}

function buildG4G5Cases() {
  const dynFields = {
    tenantId: 'tenant-inv-1',
    clientId: 'cid-1',
    clientSecret: 'csec-1',
    accessToken: 'at-inv-1',
    refreshToken: 'rt-inv-1',
    dataverseUrl: 'https://orginv.crm.dynamics.com',
  };
  const msFields = {
    tenantId: 'tenant-inv-1',
    clientId: 'cid-1',
    clientSecret: 'csec-1',
    accessToken: 'at-inv-1',
    refreshToken: 'rt-inv-1',
  };
  return [
    { name: 'dynamics365_good_200', kind: 'good', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(200, { UserId: 'u1' })], expectOk: true },
    { name: 'dynamics365_401_refresh_ok', kind: 'good', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(200, { access_token: 'at-new-1' }), jsonAns(200, { UserId: 'u1' })], expectOk: true },
    { name: 'dynamics365_401_refresh_fail', kind: 'refused', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(400, { error: 'invalid_grant' })], expectOk: false },
    { name: 'dynamics365_401_refresh_retry_401', kind: 'refused', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(200, { access_token: 'at-new-1' }), jsonAns(401, { error: 'Unauthorized' })], expectOk: false },
    { name: 'dynamics365_refused_403', kind: 'refused', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
    { name: 'dynamics365_not_found_404', kind: 'refused', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
    { name: 'dynamics365_vendor_500', kind: 'vendor error', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [jsonAns(500, { error: 'Internal Server Error' })], expectOk: false },
    { name: 'dynamics365_timeout', kind: 'timeout', vendor: 'dynamics365', fields: dynFields, preparedAnswers: [timeoutAns()], expectOk: false },
    { name: 'dynamics365_bad_url', kind: 'bad input', vendor: 'dynamics365', fields: { ...dynFields, dataverseUrl: 'https://evil.example.com' }, preparedAnswers: [], expectOk: false },

    { name: 'm365_good_200', kind: 'good', vendor: 'm365', fields: msFields, preparedAnswers: [jsonAns(200, { id: 'u1' })], expectOk: true },
    { name: 'm365_401_refresh_ok', kind: 'good', vendor: 'm365', fields: msFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(200, { access_token: 'at-new-1' }), jsonAns(200, { id: 'u1' })], expectOk: true },
    { name: 'm365_401_refresh_fail', kind: 'refused', vendor: 'm365', fields: msFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(400, { error: 'invalid_grant' })], expectOk: false },
    { name: 'm365_401_refresh_retry_401', kind: 'refused', vendor: 'm365', fields: msFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(200, { access_token: 'at-new-1' }), jsonAns(401, { error: 'Unauthorized' })], expectOk: false },
    { name: 'm365_refused_403', kind: 'refused', vendor: 'm365', fields: msFields, preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
    { name: 'm365_vendor_500', kind: 'vendor error', vendor: 'm365', fields: msFields, preparedAnswers: [jsonAns(500, { error: 'Internal Server Error' })], expectOk: false },
    { name: 'm365_timeout', kind: 'timeout', vendor: 'm365', fields: msFields, preparedAnswers: [timeoutAns()], expectOk: false },

    { name: 'power-bi_good_200', kind: 'good', vendor: 'power-bi', fields: msFields, preparedAnswers: [jsonAns(200, { value: [] })], expectOk: true },
    { name: 'power-bi_401_refresh_ok', kind: 'good', vendor: 'power-bi', fields: msFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(200, { access_token: 'at-new-1' }), jsonAns(200, { value: [] })], expectOk: true },
    { name: 'power-bi_401_refresh_fail', kind: 'refused', vendor: 'power-bi', fields: msFields, preparedAnswers: [jsonAns(401, { error: 'Unauthorized' }), jsonAns(400, { error: 'invalid_grant' })], expectOk: false },
    { name: 'power-bi_refused_403', kind: 'refused', vendor: 'power-bi', fields: msFields, preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
    { name: 'power-bi_vendor_500', kind: 'vendor error', vendor: 'power-bi', fields: msFields, preparedAnswers: [jsonAns(500, { error: 'Internal Server Error' })], expectOk: false },
    { name: 'power-bi_timeout', kind: 'timeout', vendor: 'power-bi', fields: msFields, preparedAnswers: [timeoutAns()], expectOk: false },

    ...stdCases('youtube', { apiKey: 'AIza_invented_yt_0001' }, {
      okBody: { items: [] },
      extra: [
        { name: 'youtube_bad_request_400', kind: 'refused', preparedAnswers: [jsonAns(400, { error: { code: 400, message: 'Bad Request' } })], expectOk: false },
        { name: 'youtube_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: { code: 403, message: 'Forbidden', errors: [{ reason: 'forbidden' }] } })], expectOk: false },
        { name: 'youtube_quota_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: { code: 403, message: 'Quota exceeded', errors: [{ reason: 'quotaExceeded' }] } })], expectOk: false },
      ],
    }),
  ];
}

function buildG6bCases() {
  return [
    ...stdCases('auth0', { domain: 'mytenant.us.auth0.com', accessToken: 'eyJ_invented_auth0_1' }, {
      extra: [
        { name: 'auth0_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('canvas', { domain: 'canvas.example.edu', accessToken: 'cv_invented_0001' }, {
      extra: [
        { name: 'canvas_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'canvas_ssrf_loopback', kind: 'address refused', fields: { domain: '127.0.0.1', accessToken: 'cv_invented_0001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('docusign', { accessToken: 'ds_invented_0001', accountId: 'acc-1', baseUrl: 'https://demo.docusign.net/restapi' }, {
      extra: [
        { name: 'docusign_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'docusign_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
        { name: 'docusign_http_refused', kind: 'bad input', fields: { accessToken: 'ds_invented_0001', accountId: 'acc-1', baseUrl: 'http://demo.docusign.net/restapi' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('gitlab', { accessToken: 'glpat-invented_0001' }, {
      extra: [
        { name: 'gitlab_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'gitlab_custom_base_200', kind: 'good', fields: { accessToken: 'glpat-invented_0001', baseUrl: 'https://git.example.com' }, preparedAnswers: [jsonAns(200, { id: 1 })], expectOk: true },
        { name: 'gitlab_ssrf_loopback', kind: 'address refused', fields: { accessToken: 'glpat-invented_0001', baseUrl: 'http://127.0.0.1' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('magento', { domain: 'shop.example.com', accessToken: 'mg_invented_0001' }, {
      extra: [
        { name: 'magento_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'magento_ssrf_loopback', kind: 'address refused', fields: { domain: '127.0.0.1', accessToken: 'mg_invented_0001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('mailchimp', { apiKey: 'mc_invented_0001-us21' }, {
      okBody: { health_status: "Everything's Chimpy!" },
      extra: [
        { name: 'mailchimp_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'mailchimp_bad_format', kind: 'bad input', fields: { apiKey: 'nodash' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('okta', { domain: 'dev-inv.okta.com', apiKey: '00invented_okta_0001' }, {
      extra: [
        { name: 'okta_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'okta_ssrf_loopback', kind: 'address refused', fields: { domain: '127.0.0.1', apiKey: '00invented_okta_0001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('shopify', { shop: 'my-store.myshopify.com', accessToken: 'shpat_invented_0001' }, {
      okBody: { shop: { id: 1 } },
      extra: [
        { name: 'shopify_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { errors: 'Forbidden' })], expectOk: false },
        { name: 'shopify_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { errors: 'Not Found' })], expectOk: false },
        { name: 'shopify_bad_domain', kind: 'bad input', fields: { shop: 'evil.example.com', accessToken: 'shpat_invented_0001' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('shopware', { accessKey: 'SWIA_INV_1', secretKey: 'sec_inv_1', baseUrl: 'https://shop.example.com' }, {
      okBody: { access_token: 'tok_1' },
      extra: [
        { name: 'shopware_missing_token_200', kind: 'bad answer', preparedAnswers: [jsonAns(200, {})], expectOk: false },
        { name: 'shopware_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'shopware_ssrf_loopback', kind: 'address refused', fields: { accessKey: 'SWIA_INV_1', secretKey: 'sec_inv_1', baseUrl: 'http://127.0.0.1' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('splunk', { token: 'spl_invented_0001', baseUrl: 'https://splunk.example.com:8089' }, {
      extra: [
        { name: 'splunk_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'splunk_ssrf_loopback', kind: 'address refused', fields: { token: 'spl_invented_0001', baseUrl: 'http://127.0.0.1:8089' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('workable', { apiKey: 'wk_invented_0001', subdomain: 'myco' }, {
      extra: [
        { name: 'workable_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'workable_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
      ],
    }),
  ];
}

function buildG8Cases() {
  return [
    ...stdCases('dropbox', { apiKey: 'sl.invented_dropbox_0001' }, {
      extra: [
        { name: 'dropbox_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('facebook', { accessToken: 'EAAinvented_fb_token_0001' }, {
      okBody: { id: '1', name: 'Test' },
      extra: [
        { name: 'facebook_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: { message: 'Forbidden' } })], expectOk: false },
      ],
    }),
    ...stdCases('gusto', { companyUuid: 'comp-uuid-1', environment: 'production', accessToken: 'gus_at_inv_1', refreshToken: 'gus_rt_inv_1' }, {
      extra: [
        { name: 'gusto_demo_200', kind: 'good', fields: { companyUuid: 'comp-uuid-1', environment: 'demo', accessToken: 'gus_at_inv_1', refreshToken: 'gus_rt_inv_1' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'gusto_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'gusto_bad_env', kind: 'bad input', fields: { companyUuid: 'comp-uuid-1', environment: 'staging', accessToken: 'gus_at_inv_1', refreshToken: 'gus_rt_inv_1' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('instagram', { accessToken: 'EAAinvented_ig_token_0001' }, {
      okBody: { id: '1', name: 'Test' },
      extra: [
        { name: 'instagram_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: { message: 'Forbidden' } })], expectOk: false },
      ],
    }),
    ...stdCases('ironclad', { apiKey: 'ic_invented_key_0001' }, {
      extra: [
        { name: 'ironclad_eu_200', kind: 'good', fields: { apiKey: 'ic_invented_key_0001', environment: 'eu' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'ironclad_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('linkedin', { personId: 'urn-person-1', accessToken: 'li_at_invented_0001' }, {
      extra: [
        { name: 'linkedin_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('pinterest', { username: 'pinuser', accessToken: 'pin_at_inv_1', refreshToken: 'pin_rt_inv_1' }, {
      extra: [
        { name: 'pinterest_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('quickbooks', { realmId: '123456789012', accessToken: 'qb_at_inv_1', refreshToken: 'qb_rt_inv_1' }, {
      extra: [
        { name: 'quickbooks_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'quickbooks_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
        { name: 'quickbooks_bad_realm', kind: 'bad input', fields: { realmId: 'abc', accessToken: 'qb_at_inv_1', refreshToken: 'qb_rt_inv_1' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('ringcentral', { environment: 'production', accountId: 'acc-1', extensionId: 'ext-1', accessToken: 'rc_at_invented_0001', refreshToken: 'rc_rt_invented_0001' }, {
      extra: [
        { name: 'ringcentral_sandbox_200', kind: 'good', fields: { environment: 'sandbox', accountId: 'acc-1', extensionId: 'ext-1', accessToken: 'rc_at_invented_0001', refreshToken: 'rc_rt_invented_0001' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'ringcentral_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('smartsheet', { accessToken: 'ss_invented_token_0001' }, {
      extra: [
        { name: 'smartsheet_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('square', { merchantId: 'merch-1', environment: 'production', accessToken: 'sq_at_inv_1', refreshToken: 'sq_rt_inv_1' }, {
      extra: [
        { name: 'square_sandbox_200', kind: 'good', fields: { merchantId: 'merch-1', environment: 'sandbox', accessToken: 'sq_at_inv_1', refreshToken: 'sq_rt_inv_1' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'square_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('whatsapp', { accessToken: 'EAAinvented_wa_token_0001', phoneNumberId: '123456789012345' }, {
      okBody: { id: '123456789012345' },
      extra: [
        { name: 'whatsapp_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: { message: 'Does not exist' } })], expectOk: false },
        { name: 'whatsapp_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: { message: 'Forbidden' } })], expectOk: false },
        { name: 'whatsapp_bad_phone_id', kind: 'bad input', fields: { accessToken: 'EAAinvented_wa_token_0001', phoneNumberId: 'not-numeric' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('xero', { tenantId: '12345678-1234-1234-1234-123456789012', accessToken: 'xero_at_inv_1', refreshToken: 'xero_rt_inv_1' }, {
      extra: [
        { name: 'xero_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
        { name: 'xero_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
        { name: 'xero_bad_tenant', kind: 'bad input', fields: { tenantId: 'bad-uuid', accessToken: 'xero_at_inv_1', refreshToken: 'xero_rt_inv_1' }, preparedAnswers: [], expectOk: false },
      ],
    }),
    ...stdCases('zoom', { userId: 'zoom-user-1234', accountId: 'zoom-acc-1', accessToken: 'zoom_at_inv_1', refreshToken: 'zoom_rt_inv_1' }, {
      extra: [
        { name: 'zoom_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('zuora', { clientId: 'zu_cid_1', clientSecret: 'zu_csec_1', baseUrl: 'https://rest.zuora.com' }, {
      okBody: { access_token: 'zu_tok_1' },
      extra: [
        { name: 'zuora_bad_request_400', kind: 'refused', preparedAnswers: [jsonAns(400, { error: 'invalid' })], expectOk: false },
        { name: 'zuora_missing_token_200', kind: 'bad answer', preparedAnswers: [jsonAns(200, {})], expectOk: false },
        { name: 'zuora_http_refused', kind: 'bad input', fields: { clientId: 'zu_cid_1', clientSecret: 'zu_csec_1', baseUrl: 'http://rest.zuora.com' }, preparedAnswers: [], expectOk: false },
        { name: 'zuora_ssrf_loopback', kind: 'address refused', fields: { clientId: 'zu_cid_1', clientSecret: 'zu_csec_1', baseUrl: 'https://127.0.0.1' }, preparedAnswers: [], expectOk: false },
      ],
    }),
  ];
}

function buildG9Cases() {
  return [
    ...stdCases('aircall', { apiId: 'ac_id_1', apiToken: 'ac_tok_1' }, {
      extra: [
        { name: 'aircall_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('amplitude', { apiKey: 'amp_key_1', secretKey: 'amp_sec_1' }, {
      extra: [
        { name: 'amplitude_eu_200', kind: 'good', fields: { apiKey: 'amp_key_1', secretKey: 'amp_sec_1', region: 'eu' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'amplitude_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('bamboohr', { subdomain: 'myco', apiKey: 'bb_key_1' }, {
      extra: [
        { name: 'bamboohr_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('bitbucket', { username: 'user@example.com', appPassword: 'bb_app_pw_1' }, {
      extra: [
        { name: 'bitbucket_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('campaign-monitor', { apiKey: 'cm_key_1' }, {
      extra: [
        { name: 'campaign-monitor_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('chartmogul', { apiKey: 'cmog_key_1' }, {
      extra: [
        { name: 'chartmogul_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('circleci', { apiToken: 'cci_tok_1' }, {
      extra: [
        { name: 'circleci_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('docparser', { apiKey: 'dp_key_1' }, {
      extra: [
        { name: 'docparser_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('lever', { apiKey: 'lv_key_1' }, {
      extra: [
        { name: 'lever_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('mailgun', { apiKey: 'key-invented0001' }, {
      extra: [
        { name: 'mailgun_eu_200', kind: 'good', fields: { apiKey: 'key-invented0001', region: 'eu' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'mailgun_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('mixpanel', { username: 'sa_user', secret: 'sa_sec', projectId: '12345' }, {
      extra: [
        { name: 'mixpanel_eu_200', kind: 'good', fields: { username: 'sa_user', secret: 'sa_sec', projectId: '12345', region: 'eu' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'mixpanel_in_200', kind: 'good', fields: { username: 'sa_user', secret: 'sa_sec', projectId: '12345', region: 'in' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'mixpanel_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
      ],
    }),
    ...stdCases('qualaroo', { apiKey: 'qr_key_1', userToken: 'qr_utok_1' }, {
      extra: [
        { name: 'qualaroo_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('recurly', { apiKey: 'rec_key_1' }, {
      extra: [
        { name: 'recurly_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('segment', { writeKey: 'seg_wk_1', accessToken: 'seg_at_1' }, {
      extra: [
        { name: 'segment_eu_200', kind: 'good', fields: { writeKey: 'seg_wk_1', accessToken: 'seg_at_1', region: 'eu' }, preparedAnswers: [jsonAns(200, { ok: true })], expectOk: true },
        { name: 'segment_write_key_only', kind: 'good', fields: { writeKey: 'seg_wk_1' }, preparedAnswers: [], expectOk: true },
        { name: 'segment_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('shipstation', { apiKey: 'ss_k_1', apiSecret: 'ss_s_1' }, {
      extra: [
        { name: 'shipstation_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('toggl', { apiKey: 'tg_key_1' }, {
      extra: [
        { name: 'toggl_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
    ...stdCases('twilio', { accountSid: 'ACinvented0001', authToken: '00112233445566778899aabbccddeeff' }, {
      extra: [
        { name: 'twilio_not_found_404', kind: 'refused', preparedAnswers: [jsonAns(404, { error: 'Not Found' })], expectOk: false },
      ],
    }),
    ...stdCases('unbounce', { apiKey: 'ub_key_1' }, {
      extra: [
        { name: 'unbounce_refused_403', kind: 'refused', preparedAnswers: [jsonAns(403, { error: 'Forbidden' })], expectOk: false },
      ],
    }),
  ];
}

const GROUPS = {
  'g2-core': buildG2CoreCases,
  'g3': buildG3Cases,
  'g4-g5': buildG4G5Cases,
  'g6b': buildG6bCases,
  'g8': buildG8Cases,
  'g9': buildG9Cases,
};

async function main() {
  const { group, runnerCommit } = parseArgs(process.argv.slice(2));
  const builder = GROUPS[group];
  if (!builder) throw new Error(`Unknown group: ${group}. Known: ${Object.keys(GROUPS).join(', ')}`);

  const distRoot = process.env.KF_NODE_RUNNER_DIST;
  if (!distRoot) throw new Error('KF_NODE_RUNNER_DIST must be set');

  process.env.NODE_ENV = 'production';
  await installHooks(distRoot);

  const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);
  const { startProbeServer } = await load('probe/probeServer.js');
  const sharedNet = await import(pathToFileURL(path.join(distRoot, '../node_modules/@kineticflux/shared-dto/dist/network/index.js')).href);
  const canonicalFn = sharedNet.internalHmacCanonicalStringV2;

  const sign = (body, nonce) =>
    signV2(canonicalFn, PROBE_SECRET, 'POST', PROBE_PATH, body, FIXED_TS, nonce);

  const harness = makeFakeServerHarness();
  const silentLog = { info() {}, warn() {}, error() {} };
  const srv = await startProbeServer({
    host: '127.0.0.1',
    port: 0,
    auth: { token: PROBE_SECRET },
    log: silentLog,
  });
  harness.restore();
  const handler = harness.getHandler();
  if (!handler) throw new Error('Failed to capture probe handler');

  const file = `vendors-${group}.json`;
  const rawCases = builder();
  const recorded = [];
  let idx = 0;

  try {
    for (const c of rawCases) {
      idx += 1;
      const body = JSON.stringify({ vendor: c.vendor, fields: c.fields, organizationId: 'org-1' });
      const nonce = `pv-${group}-${String(idx).padStart(4, '0')}`;
      const reqHeaders = sign(body, nonce);
      const answers = c.preparedAnswers ?? [];
      resetCaseDeterminism(`probe::${file}::${c.name}`, answers);
      const res = await invokeInProcess(handler, {
        method: 'POST',
        path: PROBE_PATH,
        headers: reqHeaders,
        body,
      });
      const { requests: outboundRequests, fatalError } = finishCaseRecording();
      if (fatalError) {
        throw new Error(`[FATAL PROBE RECORDER ERROR] ${file} / ${c.name}: ${fatalError.message}`);
      }
      if (res.status !== 200) {
        throw new Error(`Expected 200 for ${c.name}, got ${res.status}: ${res.body}`);
      }
      const parsed = JSON.parse(res.body);
      if (parsed.ok !== c.expectOk) {
        throw new Error(`Expected ok=${c.expectOk} for ${c.name}, got ${res.body}`);
      }
      const sortedReqHeaders = Object.entries(reqHeaders)
        .map(([k, v]) => [k.toLowerCase(), String(v)])
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      recorded.push({
        name: c.name,
        kind: c.kind,
        request: {
          method: 'POST',
          path: PROBE_PATH,
          headers: sortedReqHeaders,
          body,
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
    endpoint: 'POST /probe/credential-test',
    needsConnectorCode: true,
    cases: recorded,
  };
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const serialized = `${JSON.stringify(doc, null, 2)}\n`;
  assertNoMachineLeaks(file, serialized, doc);
  fs.writeFileSync(path.join(OUT_DIR, file), serialized, 'utf8');
  console.log(`PROBE_VENDORS_RECORDED_OK: ${file} (${recorded.length} cases)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
