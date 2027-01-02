#!/usr/bin/env node
/**
 * Deterministic in-process recorder for the HTTP credential-test adapters of
 * the cloud vendors and MCP (14) against real Node `startProbeServer`.
 *
 * Zero real TCP sockets leave the process (`hooks.mjs` intercepts everything).
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-probe-clouds.mjs [--runner-commit <sha>]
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
      headers: sign(body, { nonce: `cloud-${vendor}-${suffix}` }),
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
  // Nothing from the AWS settings of this computer.
  for (const k of Object.keys(process.env)) if (k.startsWith('AWS_')) delete process.env[k];
  process.env.AWS_CONFIG_FILE = process.env.AWS_SHARED_CREDENTIALS_FILE = '/dev/null';
  process.env.AWS_EC2_METADATA_DISABLED = 'true';
  await installHooks(distRoot);

  const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);
  const { startProbeServer } = await load('probe/probeServer.js');
  const sharedNet = await import(pathToFileURL(path.join(distRoot, '../node_modules/@kineticflux/shared-dto/dist/network/index.js')).href);
  const canonicalFn = sharedNet.internalHmacCanonicalStringV2;

  const sign = (body, opts = {}) =>
    signV2(canonicalFn, PROBE_SECRET, opts.method ?? 'POST', opts.path ?? PROBE_PATH, body, FIXED_TS, opts.nonce);



  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
  const serviceAccount = { type: 'service_account', project_id: 'p1', private_key_id: 'kid1', private_key: privateKey, client_email: 'sa@p1.iam.gserviceaccount.com', client_id: '1', token_uri: 'https://oauth2.googleapis.com/token' };
  const sa = JSON.stringify(serviceAccount);
  const token = jsonAns(200, { access_token: 'ya29.invented', expires_in: 3600, token_type: 'Bearer' });
  const raw = (status, type, s, more = []) => ({ status, headers: [['content-type', type], ...more], bodyBase64: Buffer.from(s, 'utf8').toString('base64') });
  const xml = (status, s) => raw(status, 'text/xml', s);
  const stsError = (status, code, message) => xml(status, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>${code}</Code><Message>${message}</Message></Error><RequestId>r1</RequestId></ErrorResponse>`);
  const awsJson = (status, code, message) => raw(status, 'application/x-amz-json-1.1', JSON.stringify({ __type: code, message }), [['x-amzn-errortype', code]]);
  const aws = { accessKeyId: 'AKIAINVENTED00000001', secretAccessKey: 'aws_secret_invented_0000000000000000001', region: 'eu-central-1' };
  const cases = [];
  const add = (v, suffix, kind, fields, answers, ok) => cases.push(mkCase(sign, v, suffix, kind, fields, answers, ok));
  const missing = (v, fields, answers) => { for (const k of Object.keys(fields)) add(v, `missing_${k}`, 'missing', Object.fromEntries(Object.entries(fields).filter(([x]) => x !== k)), answers, undefined); };
  const away = (v, fields, before = []) => { add(v, 'net_refused', 'vendor away', fields, [...before, netRefused, netRefused, netRefused], false); add(v, 'net_timeout', 'timeout', fields, [...before, netTimeout, netTimeout, netTimeout], false); };
  const ERRORS = [[403, 'InvalidClientTokenId', 'The security token included in the request is invalid.'], [403, 'SignatureDoesNotMatch', 'The request signature we calculated does not match.'], [403, 'ExpiredToken', 'The security token has expired'], [403, 'AccessDenied', 'User AKIAINVENTED00000001 is not authorized'], [400, 'ValidationError', 'Something in the region is wrong'], [400, 'InvalidRegionException', 'no'], [400, 'UnrecognizedClientException', 'The security token included in the request is invalid.']];

  for (const v of ['aws-dynamodb', 'aws-kinesis', 'aws-lambda', 'aws-redshift', 'aws-sns']) {
    const good = xml(200, '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123:user/x</Arn><UserId>AIDA</UserId><Account>123</Account></GetCallerIdentityResult></GetCallerIdentityResponse>');
    add(v, 'good_200', 'good', aws, [good], true);
    for (const region of ['us-east-1', 'us-west-2', 'cn-north-1', 'us-gov-west-1', 'mars-1']) add(v, `region_${region}`, 'good', { ...aws, region }, [good], undefined);
    for (const [s, c, m] of ERRORS) add(v, `error_${c}`, `vendor ${s}`, aws, [stsError(s, c, m)], false);
    add(v, 'html_200', 'strange', aws, [raw(200, 'text/html', '<html>hi</html>')], undefined);
    add(v, 'empty_200', 'strange', aws, [xml(200, '')], undefined);
    add(v, 'json_500', 'strange', aws, [jsonAns(500, {}), jsonAns(500, {}), jsonAns(500, {})], false);
    add(v, 'throttled', 'busy', aws, [stsError(400, 'Throttling', 'Rate exceeded'), good], true);
    missing(v, aws, [good]);
    away(v, aws);
  }
  {
    const v = 'aws-comprehend';
    const good = awsJson(200, '', ''); good.bodyBase64 = Buffer.from('{"Languages":[{"LanguageCode":"en","Score":1}]}').toString('base64'); good.headers.pop();
    add(v, 'good_200', 'good', aws, [good], true);
    for (const [s, c, m] of ERRORS) add(v, `error_${c}`, `vendor ${s}`, aws, [awsJson(s, c, m)], false);
    add(v, 'html_200', 'strange', aws, [raw(200, 'text/html', '<html>hi</html>')], undefined);
    add(v, 'empty_200', 'strange', aws, [raw(200, 'application/x-amz-json-1.1', '')], undefined);
    missing(v, aws, [good]); away(v, aws);
  }
  {
    const v = 'aws-bedrock';
    const good = jsonAns(200, { modelSummaries: [] });
    add(v, 'good_200', 'good', aws, [good], true);
    add(v, 'region_cn', 'good', { ...aws, region: 'cn-north-1' }, [good], undefined);
    for (const [s, c, m] of ERRORS) add(v, `error_${c}`, `vendor ${s}`, aws, [awsJson(s, c, m)], false);
    add(v, 'html_200', 'strange', aws, [raw(200, 'text/html', '<html>hi</html>')], undefined);
    missing(v, aws, [good]); away(v, aws);
  }
  {
    const v = 's3', f = { ...aws, bucket: 'my-bucket' };
    const head = (status, more = []) => raw(status, 'application/xml', '', [['x-amz-request-id', 'R1'], ...more]);
    add(v, 'good_200', 'good', f, [head(200)], true);
    add(v, 'dots', 'good', { ...f, bucket: 'my.bucket' }, [head(200)], true);
    add(v, 'endpoint', 'good', { ...f, endpoint: 'https://minio.example.com/' }, [head(200)], true);
    add(v, 'endpoint_empty', 'good', { ...f, endpoint: '' }, [head(200)], undefined);
    add(v, 'endpoint_loopback', 'address', { ...f, endpoint: 'https://127.0.0.1:9000' }, [head(200)], false);
    add(v, 'endpoint_http', 'address', { ...f, endpoint: 'http://minio.example.com' }, [head(200)], undefined);
    add(v, 'endpoint_words', 'address', { ...f, endpoint: 'not an address' }, [head(200)], false);
    for (const s of [301, 400, 401, 403, 404]) add(v, `status_${s}`, `vendor ${s}`, f, [head(s, s === 301 ? [['x-amz-bucket-region', 'us-west-2']] : [])], false);
    add(v, 'status_500', 'vendor 500', f, [head(500), head(500), head(500)], false);
    missing(v, f, [head(200)]); away(v, f);
  }
  {
    const v = 'sqs', f = { ...aws, queueUrl: 'https://sqs.eu-central-1.amazonaws.com/123/q1' };
    const good = raw(200, 'application/x-amz-json-1.0', '{"Attributes":{"ApproximateNumberOfMessages":"0"}}');
    add(v, 'good_200', 'good', f, [good], true);
    for (const [s, c, m] of [...ERRORS, [400, 'AWS.SimpleQueueService.NonExistentQueue', 'The specified queue does not exist.']]) add(v, `error_${c}`, `vendor ${s}`, f, [awsJson(s, c, m)], false);
    add(v, 'loopback', 'address', { ...f, queueUrl: 'https://127.0.0.1/123/q' }, [good], false);
    add(v, 'words', 'address', { ...f, queueUrl: 'my queue' }, [good], false);
    missing(v, f, [good]); away(v, f);
  }
  {
    const v = 'azure-blob', f = { accountName: 'acmestore', accountKey: Buffer.from('azure-key-invented-1').toString('base64') };
    const list = xml(200, '<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint="https://acmestore.blob.core.windows.net/"><MaxResults>1</MaxResults><Containers /><NextMarker /></EnumerationResults>');
    const err = (s, c, m) => raw(s, 'application/xml', `<?xml version="1.0" encoding="utf-8"?><Error><Code>${c}</Code><Message>${m}</Message></Error>`, [['x-ms-error-code', c]]);
    add(v, 'good_200', 'good', f, [list], true);
    add(v, 'auth', 'refused', f, [err(403, 'AuthenticationFailed', 'Server failed to authenticate the request.')], false);
    add(v, 'status_401', 'refused', f, [err(401, 'InvalidAuthenticationInfo', 'no')], false);
    add(v, 'status_400', 'vendor 400', f, [err(400, 'InvalidQueryParameterValue', 'Value is wrong')], false);
    add(v, 'status_404', 'vendor 404', f, [err(404, 'ResourceNotFound', 'The specified resource does not exist.')], false);
    add(v, 'html_200', 'strange', f, [raw(200, 'text/html', '<html>hi</html>')], undefined);
    for (const [word, n] of [['upper', 'UPPER'], ['short', 'a'], ['dot', 'acme.store'], ['slash', 'acme/store']]) add(v, `name_${word}`, 'invalid', { ...f, accountName: n }, [list], false);
    missing(v, f, [list]);
  }
  {
    const v = 'azure-cosmos-db', f = { endpoint: 'https://acme.documents.azure.com:443/', key: Buffer.from('cosmos-key-invented-1').toString('base64') };
    const account = jsonAns(200, { id: 'acme', writableLocations: [{ name: 'West Europe', databaseAccountEndpoint: 'https://acme.documents.azure.com:443/' }], readableLocations: [{ name: 'West Europe', databaseAccountEndpoint: 'https://acme.documents.azure.com:443/' }], enableMultipleWriteLocations: false, userConsistencyPolicy: { defaultConsistencyLevel: 'Session' } });
    const dbs = jsonAns(200, { _rid: '', Databases: [], _count: 0 });
    add(v, 'good_200', 'good', f, [account, dbs], true);
    for (const s of [400, 401, 403, 404]) add(v, `status_${s}`, `vendor ${s}`, f, [account, jsonAns(s, { code: s === 401 ? 'Unauthorized' : 'Nope', message: 'The vendor says no' })], false);
    for (const [n, e] of [['http', 'http://acme.documents.azure.com'], ['foreign', 'https://example.com'], ['words', 'x y'], ['loopback', 'https://127.0.0.1:8081']]) add(v, `endpoint_${n}`, 'address', { ...f, endpoint: e }, [account, dbs], false);
    missing(v, f, [account, dbs]);
  }
  const google = { projectId: 'p1', serviceAccountJson: sa };
  const gErr = (s, message, reason) => jsonAns(s, { error: { code: s, message, status: 'X', errors: [{ message, reason, domain: 'global' }] } });
  const badFiles = [['words', 'not json'], ['empty_object', '{}'], ['user', JSON.stringify({ type: 'authorized_user' })], ['bad_key', JSON.stringify({ ...serviceAccount, private_key: 'nope' })], ['null', 'null'], ['list', '[]']];
  for (const [v, f, good] of [
    ['gcs', google, jsonAns(200, { kind: 'storage#buckets', items: [] })],
    ['bigquery', google, jsonAns(200, { kind: 'bigquery#queryResponse', jobComplete: true, jobReference: { projectId: 'p1', jobId: 'j1', location: 'US' }, schema: { fields: [{ name: 'test', type: 'INTEGER' }] }, rows: [{ f: [{ v: '1' }] }], totalRows: '1' })],
    ['vertex-ai', { ...google, location: 'europe-west1' }, jsonAns(200, {})],
  ]) {
    if (good) {
      add(v, 'good_200', 'good', f, [token, good], true);
      for (const s of [400, 401, 403, 404, 429]) add(v, `status_${s}`, `vendor ${s}`, f, [token, ...Array(6).fill(gErr(s, 'The vendor says no', 'because'))], false);
      add(v, 'net_refused', 'vendor away', f, [token, ...Array(6).fill(netRefused)], false);
    }
    for (const [n, t] of badFiles) add(v, `file_${n}`, 'invalid', { ...f, serviceAccountJson: t }, [], false);
    add(v, 'token_400', 'refused', f, [jsonAns(400, { error: 'invalid_grant', error_description: 'Invalid JWT Signature.' })], false);
    missing(v, f, good ? [token, good] : []);
  }
  for (const location of ['global', 'us', 'eu']) add('vertex-ai', `place_${location}`, 'good', { ...google, location }, [token, jsonAns(200, { totalTokens: 1 })], true);
  add('vertex-ai', 'place_odd', 'invalid', { ...google, location: 'a/b' }, [token, jsonAns(200, {})], undefined);
  // Node asks Pub/Sub over gRPC, which these hooks don't answer: only what fails before.
  for (const [n, t] of badFiles) if (n !== 'bad_key') add('pubsub', `file_${n}`, 'invalid', { ...google, serviceAccountJson: t }, [], false);
  add('pubsub', 'token_uri', 'invalid', { ...google, serviceAccountJson: JSON.stringify({ ...serviceAccount, token_uri: 'https://example.com/t' }) }, [], false);
  {
    const v = 'mcp', f = { serverUrl: 'https://mcp.example.com/mcp', token: 'mcp_tok_1' };
    for (const [n, u] of [['loopback', 'https://127.0.0.1/mcp'], ['http', 'http://mcp.example.com/mcp'], ['words', 'x y']]) add(v, `url_${n}`, 'address', { ...f, serverUrl: u }, [], false);
    for (const s of [401, 403, 404, 500]) add(v, `status_${s}`, `vendor ${s}`, f, [jsonAns(s, { error: 'no' }), jsonAns(s, { error: 'no' })], false);
    add(v, 'missing_serverUrl', 'missing', { token: 'x' }, [], false);
  }
  const wanted = process.env.KF_ONLY;
  if (wanted) cases.splice(0, cases.length, ...cases.filter((c) => c.name.startsWith(wanted)));

  const n = await runFile({ file: 'vendors-clouds.json', runnerCommit, startProbeServer, cases });
  console.log(`Recorded vendors-clouds.json: ${n} cases`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
