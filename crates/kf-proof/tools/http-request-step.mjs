// Node's side of `job34_http_step`: random HTTP Request steps, run through the real component against a server of its
// own on 127.0.0.1. Writes each step, the answers, the requests that arrived and the result. `{port}` stands for the
// port of the server, which Rust's side has too. Arguments: seed, number of cases.
import { registerHooks } from 'node:module';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import zlib from 'node:zlib';

process.env.NODE_ENV = 'development';
registerHooks({
  load(url, context, next) {
    if (!url.endsWith('/components/shared/http/fetchPinned.js')) return next(url, context);
    return { format: 'module', shortCircuit: true, source: `
      import { fetch, FormData } from 'undici';
      export const pinnedFetch = fetch;
      export const PinnedFormData = FormData;
      export async function resolveAndValidatePinnedTarget(raw) { const u = new URL(raw); return { url: u, addresses: [{ address: '127.0.0.1', family: 4 }] }; }
      export function buildPinnedAgent() { return undefined; }
      export async function pinnedDispatcherFor() { return undefined; }` };
  },
});
const load = (rel) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, rel)).href);
const { HttpRequestComponent } = await load('components/http-request/http-request.component.js');

let state = Number(process.argv[2] ?? 1) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const chance = (p) => random() < p;
const many = (low, high, make) => Array.from({ length: low + Math.floor(random() * (high - low + 1)) }, (_, i) => make(i));

const NAMES = ['name', 'a b', 'ü', '10', '2', 'q[]', 'x&y=', '+', ''];
const TEXTS = ['x', '', 'a b', 'é😀', 'a+b&c=d', '100%', '%41', '"q"', "it's", '~*()!', '\n'];
const leaf = () => pick([...TEXTS, 0, -0, 10.0, 1.5, 1e21, 1e-7, 12345678901234567890, true, null]);
const value = (depth = 0) => (depth < 2 && chance(0.35) ? (chance(0.5) ? many(0, 3, () => value(depth + 1)) : Object.fromEntries(many(0, 3, () => [pick(NAMES), value(depth + 1)]))) : leaf());
const HEADERS = ['X-Own', 'x-own', 'Content-Type', 'content-type', 'Authorization', 'X-Api-Key', 'Accept'];
const QUERIES = ['', '', '?', '?a=1', '?a=b c&a=%20', '?a', '?a=%zz&&b', '?q=é', '?a=1+2#part', '#part'];
const TYPES = ['application/json', 'application/json; charset=utf-8', 'APPLICATION/JSON', 'application/problem+json', 'application/jsonp', 'application/+json', 'text/json', 'text/plain', 'text/html; charset=utf-8', ''];
const BODIES = ['{"a":1,"b":[10.0,null]}', '[]', '"text"', '12', '', '  \n', '\ufeff', '{bad', 'plain é', '{"a":1}{', 'x'.repeat(5000), '{"2":1,"1":2,"x":1e2}', ...[[0xff, 0x61], [0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xe9, 0x22, 0x7d], [0xe2, 0x82], [0xed, 0xa0, 0x80]].map((b) => Buffer.from(b))].map((b) => Buffer.from(b).toString('base64'));
const good = () => ({ status: pick([200, 200, 200, 201, 202, 204]), type: pick(TYPES), body: pick(BODIES) });
const bad = () => ({ status: pick([400, 401, 404, 408, 409, 418, 429, 500, 501, 503]), type: pick(TYPES), body: pick(BODIES), ...(chance(0.2) ? { retryAfter: pick(['5', '0', 'soon']) } : {}) });
const redirect = () => ({ status: pick([301, 302, 303, 307, 308, 300, 304]), type: '', body: '', ...(chance(0.95) ? { location: pick(['/next', 'next?x=1', 'http://127.0.0.1:{port}/abs', 'http://localhost:{port}/other', '?only=query']) } : {}) });
const packed = (answer) => {
  if (chance(0.8)) return answer;
  const body = Buffer.from(answer.body, 'base64');
  const [encoding, bytes] = pick([
    () => ['gzip', zlib.gzipSync(body)], () => ['X-GZIP', zlib.gzipSync(body)], () => ['br', zlib.brotliCompressSync(body)], () => ['zstd', zlib.zstdCompressSync(body)],
    () => ['deflate', zlib.deflateSync(body)], () => ['deflate', zlib.deflateRawSync(body)], () => ['gzip, br', zlib.brotliCompressSync(zlib.gzipSync(body))],
    () => ['gzip', Buffer.concat([zlib.gzipSync(body), zlib.gzipSync(body)])], () => ['deflate', zlib.gzipSync(body)], () => ['compress', zlib.deflateSync(body)],
    () => ['gzip', zlib.gzipSync(body).subarray(0, -5)], () => ['gzip', body], () => ['br', body], () => ['deflate', body], () => ['zstd', body], () => ['identity', body], () => ['utf-8', body],
    () => ['gzip, other', zlib.gzipSync(body)], () => ['', body],
  ])();
  return { ...answer, encoding, body: bytes.toString('base64') };
};
const LOGINS = [{ authType: 'NONE', creds: {} }, { authType: 'BEARER', creds: { token: 'token-1234' } }, { authType: 'BASIC', creds: { username: 'usér', password: 'p:w' } }, { authType: 'API_KEY', creds: { headerName: 'X-Api-Key', value: 'key-12345' } }, { authType: 'OAUTH2_CLIENT_CREDENTIALS', creds: { accessToken: 'token-5678' } }];

function newCase() {
  const inputs = { method: pick(['GET', 'POST', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']), url: `http://127.0.0.1:{port}/${pick(['', 'a', 'a b', 'é', 'a%20b', 'x/../y', "a'b"])}${pick(QUERIES)}`, maxAttempts: 1 };
  if (chance(0.5)) inputs.queryParams = Object.fromEntries(many(0, 3, () => [pick(NAMES), pick(TEXTS)]));
  if (chance(0.5)) inputs.headers = Object.fromEntries(many(0, 3, () => { const name = pick(HEADERS); return [name, name.toLowerCase() === 'content-type' ? pick(['text/csv', 'application/xml', 'application/json']) : pick(['v', 'w x', 'Bearer own'])]; }));
  if (chance(0.85)) inputs.bodyType = pick(['none', 'json', 'raw', 'form-urlencoded', 'form-urlencoded']);
  if (chance(0.9)) inputs.body = inputs.bodyType === 'form-urlencoded' && chance(0.85) ? Object.fromEntries(many(0, 4, () => [pick(NAMES), value()])) : value();
  if (chance(0.5)) inputs.followRedirects = chance(0.9);
  if (chance(0.2)) inputs.retryNonIdempotent = true;
  const login = chance(0.5) ? pick(LOGINS) : undefined;
  if (login) inputs.connectorInstanceId = '01950000-0000-7000-8000-000000000001';
  const answers = [...(chance(0.35) ? many(1, chance(0.1) ? 7 : 2, redirect) : []), packed(chance(0.6) ? good() : bad())];
  return { inputs, login, answers };
}

let requests = [];
let answers = [];
let port = 0;
const server = createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    requests.push({ method: req.method, url: req.url, host: req.headers.host, headers: Object.fromEntries(Object.entries(req.headers).filter(([k]) => !['host', 'connection', 'keep-alive', 'transfer-encoding'].includes(k))), body: Buffer.concat(chunks).toString('base64') });
    const next = answers.shift() ?? { status: 200, type: 'text/plain', body: '' };
    if (next.type) res.setHeader('content-type', next.type);
    if (next.encoding) res.setHeader('content-encoding', next.encoding);
    if (next.location) res.setHeader('location', next.location.replace('{port}', port));
    if (next.retryAfter) res.setHeader('retry-after', next.retryAfter);
    res.statusCode = next.status;
    res.end(Buffer.from(next.body, 'base64'));
  });
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
port = server.address().port;
const general = (value) => JSON.parse(JSON.stringify(value).replaceAll(`:${port}`, ':{port}').replaceAll(`%3A${port}`, '%3A{port}'));

const out = [];
for (let n = Number(process.argv[3] ?? 50); n > 0; n--) {
  const test = JSON.parse(JSON.stringify(newCase()));
  requests = [];
  answers = structuredClone(test.answers);
  const inputs = JSON.parse(JSON.stringify(test.inputs).replaceAll('{port}', port));
  const valid = HttpRequestComponent.inputSchema.safeParse(inputs);
  if (!valid.success) continue;
  let node;
  try {
    const { body } = await new HttpRequestComponent().build({ inputs, signal: new AbortController().signal, connectorInstanceResolver: async () => ({ vendor: 'generic_http', ...test.login }) });
    node = { ok: JSON.stringify(body) };
  } catch (e) {
    node = { error: e.message, code: e.code ?? null, retryable: e.retryable === true, ...(e.retryAfterMs !== undefined ? { retryAfterMs: e.retryAfterMs } : {}) };
  }
  out.push({ ...test, requests: general(requests), node: general(node) });
}
server.close();
server.closeAllConnections();
process.stdout.write(JSON.stringify(out));
