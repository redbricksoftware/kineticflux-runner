/**
 * Zero-egress determinism & HTTP/SDK interception hooks for record-connectors.
 *
 * MUST be initialized via `installHooks(distRoot)` BEFORE importing any module
 * from `runner/dist`, so Node's `module.registerHooks` rewrites `fetchPinned.js`
 * and `hostLookup.js` at load time.
 */
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import module from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

export const FIXED_NOW_MS = Date.UTC(2026, 0, 1, 0, 0, 0, 0); // 2026-01-01T00:00:00.000Z
const PUBLIC_STUB_ADDRESS = { address: '93.184.216.34', family: 4 };
const REC_URL_HEADER = 'x-kf-rec-url';
const REC_STATE_KEY = Symbol.for('kf.connectorRecorder.state');

export const REAL_MACHINE_NEEDLES = [...new Set([
  os.homedir(),
  (() => { try { return os.userInfo().username; } catch { return ''; } })(),
  os.hostname(),
  process.env.USER || '',
  process.env.LOGNAME || '',
].filter((s) => typeof s === 'string' && s.length >= 3))];

function checkTextForMachineLeaks(label, where, text) {
  for (const needle of REAL_MACHINE_NEEDLES) {
    if (text.includes(needle)) {
      throw new Error(`[MACHINE LEAK] ${label} (${where}) contains machine identifier "${needle}"`);
    }
  }
}

function scanObjBase64ForMachineLeaks(label, val, loc) {
  if (!val || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) scanObjBase64ForMachineLeaks(label, val[i], `${loc}[${i}]`);
    return;
  }
  for (const [k, v] of Object.entries(val)) {
    const nextLoc = loc ? `${loc}.${k}` : k;
    if (k.endsWith('Base64') && typeof v === 'string' && v.length > 0) {
      const buf = Buffer.from(v, 'base64');
      checkTextForMachineLeaks(label, `${nextLoc}:base64`, buf.toString('utf8'));
      if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
        let gunzipped = null;
        try { gunzipped = zlib.gunzipSync(buf); } catch { /* intentionally invalid gzip fixture */ }
        if (gunzipped) {
          checkTextForMachineLeaks(label, `${nextLoc}:gzip`, gunzipped.toString('utf8'));
        }
      }
    } else if (v && typeof v === 'object') {
      scanObjBase64ForMachineLeaks(label, v, nextLoc);
    }
  }
}

export function assertNoMachineLeaks(label, serializedJson, parsedObj) {
  checkTextForMachineLeaks(label, 'raw', serializedJson);
  scanObjBase64ForMachineLeaks(label, parsedObj, '');
}

const realDate = globalThis.Date;
const realMathRandom = Math.random;
const realRandomUUID = crypto.randomUUID.bind(crypto);
const realRandomBytes = crypto.randomBytes.bind(crypto);
const realNetConnect = net.connect.bind(net);
const realNetCreateConnection = net.createConnection.bind(net);
const realNetSocketConnect = net.Socket.prototype.connect;
const realTlsConnect = tls.connect.bind(tls);
const realHttpRequest = http.request.bind(http);
const realHttpGet = http.get.bind(http);
const realHttpsRequest = https.request.bind(https);
const realHttpsGet = https.get.bind(https);
const realHttpAgentCreateConnection = http.Agent.prototype.createConnection;
const realHttpsAgentCreateConnection = https.Agent.prototype.createConnection;

function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function seedFromString(str) {
  const hash = crypto.createHash('sha256').update(str).digest();
  return hash.readUInt32BE(0);
}

function canonicalizeHeaders(headerEntries) {
  const pairs = [];
  for (const [k, v] of headerEntries) {
    const lk = String(k).toLowerCase();
    if (lk === REC_URL_HEADER) continue;
    if (Array.isArray(v)) {
      for (const item of v) pairs.push([lk, String(item)]);
    } else if (v !== undefined) {
      pairs.push([lk, String(v)]);
    }
  }
  pairs.sort((a, b) => {
    if (a[0] < b[0]) return -1;
    if (a[0] > b[0]) return 1;
    if (a[1] < b[1]) return -1;
    if (a[1] > b[1]) return 1;
    return 0;
  });
  return pairs;
}

function nodeHeadersToEntries(rawHeaders) {
  const out = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    out.push([rawHeaders[i], rawHeaders[i + 1]]);
  }
  return out;
}

function getState() {
  if (!globalThis[REC_STATE_KEY]) {
    globalThis[REC_STATE_KEY] = {
      active: false,
      caseLabel: '',
      preparedAnswers: [],
      answerIndex: 0,
      requests: [],
      fatalError: null,
      onRequest: null,
      rng: mulberry32(1),
      capturePort: 0,
      UndiciRequest: null,
      UndiciResponse: null,
    };
  }
  return globalThis[REC_STATE_KEY];
}

function recordFatal(err) {
  const st = getState();
  if (!st.fatalError) st.fatalError = err instanceof Error ? err : new Error(String(err));
  return st.fatalError;
}

function consumeAnswer(reqInfo) {
  const st = getState();
  st.requests.push(reqInfo);
  if (!st.active) {
    throw recordFatal(new Error(`Outbound request outside active recording case: ${reqInfo.method} ${reqInfo.url}`));
  }
  if (st.answerIndex >= st.preparedAnswers.length) {
    throw recordFatal(
      new Error(
        `Unprepared request in "${st.caseLabel}": #${st.answerIndex + 1} ${reqInfo.method} ${reqInfo.url} (only ${st.preparedAnswers.length} prepared answer(s))`,
      ),
    );
  }
  const ans = st.preparedAnswers[st.answerIndex++];
  if (typeof st.onRequest === 'function') st.onRequest(st.answerIndex, reqInfo);
  return ans;
}

function buildStreamResponseBody(ans, status) {
  if (isNullBodyStatus(status)) return null;
  const chunks = Array.isArray(ans.bodyChunksBase64) && ans.bodyChunksBase64.length > 0
    ? ans.bodyChunksBase64.map((b64) => Buffer.from(b64, 'base64'))
    : ans.bodyBase64
      ? [Buffer.from(ans.bodyBase64, 'base64')]
      : [];
  if (!ans.dropMidway && chunks.length <= 1) {
    return chunks.length === 1 ? chunks[0] : Buffer.alloc(0);
  }
  const emitChunks = ans.dropMidway && chunks.length === 1 && chunks[0].length > 1
    ? [chunks[0].subarray(0, Math.ceil(chunks[0].length / 2))]
    : chunks;
  let idx = 0;
  return new ReadableStream({
    pull(controller) {
      if (idx < emitChunks.length) {
        const part = emitChunks[idx++];
        if (part.length > 0) controller.enqueue(new Uint8Array(part));
        return;
      }
      if (ans.dropMidway) {
        const err = Object.assign(new Error('Premature close'), { code: 'ECONNRESET' });
        controller.error(err);
      } else {
        controller.close();
      }
    },
  });
}

function isNullBodyStatus(status) {
  return status === 101 || status === 204 || status === 205 || status === 304;
}

async function handleFetchIntercept(input, init = {}) {
  const st = getState();
  const UndiciRequest = st.UndiciRequest;
  const UndiciResponse = st.UndiciResponse;

  const url = input instanceof UndiciRequest || (typeof Request !== 'undefined' && input instanceof Request)
    ? input.url
    : String(input);

  const reqInit = { ...(init || {}) };
  const reqSignal = reqInit.signal ?? ((input instanceof UndiciRequest || (typeof Request !== 'undefined' && input instanceof Request)) ? input.signal : undefined);
  delete reqInit.dispatcher;

  if (reqSignal?.aborted) {
    throw reqSignal.reason ?? Object.assign(new Error('This operation was aborted'), { name: 'AbortError' });
  }

  let reqObj;
  if (input instanceof UndiciRequest) {
    reqObj = Object.keys(reqInit).length > 0 ? new UndiciRequest(input, reqInit) : input.clone();
  } else if (typeof Request !== 'undefined' && input instanceof Request) {
    const bodyBuf = input.body ? Buffer.from(await input.clone().arrayBuffer()) : undefined;
    reqObj = new UndiciRequest(input.url, {
      method: reqInit.method ?? input.method,
      headers: reqInit.headers ?? [...input.headers.entries()],
      body: reqInit.body ?? bodyBuf,
    });
  } else {
    if (
      typeof globalThis.FormData !== 'undefined' &&
      reqInit.body instanceof globalThis.FormData
    ) {
      // Serialize Node's global FormData with global Response so undici's npm Request
      // class doesn't coerce a foreign FormData instance to "[object FormData]".
      // PinnedFormData (npm undici's FormData) goes directly to UndiciRequest below,
      // because global Response would coerce IT to "[object FormData]".
      const serRes = new Response(reqInit.body);
      const serBuf = Buffer.from(await serRes.arrayBuffer());
      const serCt = serRes.headers.get('content-type');
      const hdrs = new Headers(reqInit.headers ?? undefined);
      if (serCt && (!hdrs.has('content-type') || hdrs.get('content-type')?.startsWith('text/plain'))) {
        hdrs.set('content-type', serCt);
      }
      reqObj = new UndiciRequest(url, {
        ...reqInit,
        headers: [...hdrs.entries()],
        body: serBuf,
      });
    } else {
      reqObj = new UndiciRequest(url, reqInit);
    }
  }

  let bodyBuf = reqObj.body ? Buffer.from(await reqObj.arrayBuffer()) : Buffer.alloc(0);
  const reqHeaders = canonicalizeHeaders(reqObj.headers.entries());
  const ctHeader = reqHeaders.find(([k]) => k === 'content-type');
  const bMatch = ctHeader && ctHeader[1].match(/boundary=(----formdata-undici-\d+)/);
  if (bMatch) {
    const fixedBoundary = '----formdata-undici-000000000000';
    ctHeader[1] = ctHeader[1].replace(bMatch[1], fixedBoundary);
    bodyBuf = Buffer.from(bodyBuf.toString('latin1').replaceAll(bMatch[1], fixedBoundary), 'latin1');
  }
  const reqInfo = {
    method: reqObj.method.toUpperCase(),
    url: reqObj.url,
    headers: reqHeaders,
    bodyBase64: bodyBuf.toString('base64'),
  };

  const ans = consumeAnswer(reqInfo);
  if (ans.networkError) {
    const err = new Error(ans.networkError.message || 'Simulated network error');
    if (ans.networkError.code) err.code = ans.networkError.code;
    throw err;
  }

  const status = ans.status ?? 200;
  const headers = ans.headers ?? [];
  const resHeaders = [];
  for (const [k, v] of headers) resHeaders.push([String(k), String(v)]);
  const body = buildStreamResponseBody(ans, status);
  const resInit = ans.statusText !== undefined
    ? { status, statusText: String(ans.statusText), headers: resHeaders }
    : { status, headers: resHeaders };
  return new UndiciResponse(body, resInit);
}

// Exposed on globalThis so module-hooked fetchPinned.js and fetcher.js can call them cleanly.
globalThis.__kfRecorderPinnedFetch = handleFetchIntercept;
globalThis.__kfRecorderUndiciRequest = async (url, opts = {}) => {
  const res = await handleFetchIntercept(url, opts);
  const headersObj = {};
  for (const [k, v] of res.headers.entries()) {
    const lk = k.toLowerCase();
    headersObj[lk] = lk in headersObj
      ? (Array.isArray(headersObj[lk]) ? [...headersObj[lk], v] : [headersObj[lk], v])
      : v;
  }
  const body = res.body ? Readable.fromWeb(res.body) : Readable.from([]);
  return { statusCode: res.status, headers: headersObj, body };
};

async function handleHttp2Intercept(request) {
  const proto = request.protocol || 'https:';
  const host = request.hostname || 'localhost';
  const port = request.port ? `:${request.port}` : '';
  const defaultPort = proto === 'https:' ? ':443' : ':80';
  const effPort = port === defaultPort ? '' : port;
  const urlObj = new URL(`${proto}//${host}${effPort}${request.path || '/'}`);
  if (request.query && typeof request.query === 'object') {
    for (const [k, v] of Object.entries(request.query)) {
      if (v === undefined || v === null) continue;
      if (Array.isArray(v)) for (const item of v) urlObj.searchParams.append(k, String(item));
      else urlObj.searchParams.append(k, String(v));
    }
  }
  let bodyBuf = Buffer.alloc(0);
  if (request.body !== undefined && request.body !== null) {
    if (typeof request.body === 'string') bodyBuf = Buffer.from(request.body, 'utf8');
    else if (Buffer.isBuffer(request.body)) bodyBuf = request.body;
    else if (request.body instanceof Uint8Array) bodyBuf = Buffer.from(request.body);
    else if (typeof request.body[Symbol.asyncIterator] === 'function') {
      const parts = [];
      for await (const chunk of request.body) parts.push(Buffer.from(chunk));
      bodyBuf = Buffer.concat(parts);
    }
  }
  const reqInfo = {
    method: String(request.method || 'POST').toUpperCase(),
    url: urlObj.href,
    headers: canonicalizeHeaders(Object.entries(request.headers || {})),
    bodyBase64: bodyBuf.toString('base64'),
  };
  const ans = consumeAnswer(reqInfo);
  if (ans.networkError) {
    const err = new Error(ans.networkError.message || 'Simulated network error');
    if (ans.networkError.code) err.code = ans.networkError.code;
    throw err;
  }
  const statusCode = ans.status ?? 200;
  const rawBody = ans.bodyBase64 && !isNullBodyStatus(statusCode)
    ? Buffer.from(ans.bodyBase64, 'base64')
    : Buffer.alloc(0);
  const resHeaders = {};
  for (const [k, v] of ans.headers ?? []) {
    resHeaders[String(k).toLowerCase()] = String(v);
  }
  return {
    response: {
      statusCode,
      reason: http.STATUS_CODES[statusCode] || '',
      headers: resHeaders,
      body: Readable.from(rawBody.length > 0 ? [rawBody] : []),
    },
  };
}

globalThis.__kfRecorderHttp2Handle = handleHttp2Intercept;

let captureServer = null;
let installed = false;

export function resetCaseDeterminism(caseLabel, preparedAnswers = [], onRequest = null) {
  for (const fn of globalThis.__kfRecorderCacheClearers ?? []) fn();
  const st = getState();
  st.active = true;
  st.caseLabel = caseLabel;
  st.preparedAnswers = preparedAnswers;
  st.answerIndex = 0;
  st.requests = [];
  st.fatalError = null;
  st.onRequest = onRequest;
  st.rng = mulberry32(seedFromString(caseLabel));
}

export function finishCaseRecording() {
  const st = getState();
  st.active = false;
  return {
    requests: st.requests,
    fatalError: st.fatalError,
    unusedAnswers: Math.max(0, st.preparedAnswers.length - st.answerIndex),
  };
}

function makeDeterministicDate() {
  function DeterministicDate(...args) {
    if (new.target) {
      if (args.length === 0) return new realDate(FIXED_NOW_MS);
      return new realDate(...args);
    }
    return new realDate(FIXED_NOW_MS).toString();
  }
  DeterministicDate.now = () => FIXED_NOW_MS;
  DeterministicDate.parse = realDate.parse;
  DeterministicDate.UTC = realDate.UTC;
  DeterministicDate.prototype = realDate.prototype;
  Object.setPrototypeOf(DeterministicDate, realDate);
  return DeterministicDate;
}

function deterministicBytes(size) {
  const st = getState();
  const buf = Buffer.allocUnsafe(size);
  for (let i = 0; i < size; i++) {
    buf[i] = Math.floor(st.rng() * 256) & 0xff;
  }
  return buf;
}

function deterministicUUID() {
  const bytes = deterministicBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function normalizeRequestArgs(defaultProto, args) {
  let urlObj;
  let options = {};
  let cb;
  if (typeof args[0] === 'string' || args[0] instanceof URL) {
    urlObj = new URL(String(args[0]));
    if (typeof args[1] === 'function') {
      cb = args[1];
    } else if (args[1] && typeof args[1] === 'object') {
      options = { ...args[1] };
      cb = args[2];
    }
  } else {
    options = { ...(args[0] || {}) };
    cb = args[1];
    const proto = options.protocol || defaultProto;
    const host = options.hostname || options.host || 'localhost';
    const port = options.port ? `:${options.port}` : '';
    const defaultPort = proto === 'https:' ? ':443' : ':80';
    const effPort = port === defaultPort ? '' : port;
    const pathStr = options.path || '/';
    const cleanHost = host.includes(':') && !host.startsWith('[') && !options.port ? host : `${host}${effPort}`;
    urlObj = new URL(`${proto}//${cleanHost}${pathStr}`);
  }
  return { urlObj, options, cb };
}

function makeInProcessHttpRequest(defaultProto, args) {
  const { urlObj, options, cb } = normalizeRequestArgs(defaultProto, args);
  const reqHeaders = new Map();
  const addHeader = (k, v) => {
    if (v === undefined) return;
    reqHeaders.set(String(k).toLowerCase(), Array.isArray(v) ? v.map(String) : String(v));
  };
  if (options.headers) {
    for (const [k, v] of Object.entries(options.headers)) addHeader(k, v);
  }
  if (!reqHeaders.has('host')) addHeader('host', urlObj.host);

  const method = String(options.method || 'GET').toUpperCase();
  const chunks = [];
  let ended = false;
  let destroyed = false;

  const fakeSocket = new EventEmitter();
  Object.assign(fakeSocket, {
    encrypted: urlObj.protocol === 'https:',
    authorized: true,
    remoteAddress: '93.184.216.34',
    remotePort: urlObj.protocol === 'https:' ? 443 : 80,
    destroyed: false,
    setTimeout() { return this; },
    setNoDelay() { return this; },
    setKeepAlive() { return this; },
    ref() { return this; },
    unref() { return this; },
    destroy(err) {
      this.destroyed = true;
      if (err) this.emit('error', err);
      this.emit('close');
      return this;
    },
  });

  const req = new EventEmitter();
  if (typeof cb === 'function') req.once('response', cb);

  const dispatch = () => {
    if (destroyed) return;
    const bodyBuf = Buffer.concat(chunks);
    const headerEntries = [];
    for (const [k, v] of reqHeaders.entries()) {
      if (Array.isArray(v)) for (const item of v) headerEntries.push([k, item]);
      else headerEntries.push([k, v]);
    }
    const reqInfo = {
      method,
      url: urlObj.href,
      headers: canonicalizeHeaders(headerEntries),
      bodyBase64: bodyBuf.toString('base64'),
    };
    let ans;
    try {
      ans = consumeAnswer(reqInfo);
    } catch (err) {
      recordFatal(err);
      queueMicrotask(() => req.emit('error', err));
      return;
    }
    if (ans.networkError) {
      const netErr = new Error(ans.networkError.message || 'Simulated network error');
      if (ans.networkError.code) netErr.code = ans.networkError.code;
      queueMicrotask(() => req.emit('error', netErr));
      return;
    }
    const status = ans.status ?? 200;
    const rawChunks = isNullBodyStatus(status)
      ? []
      : Array.isArray(ans.bodyChunksBase64) && ans.bodyChunksBase64.length > 0
        ? ans.bodyChunksBase64.map((b64) => Buffer.from(b64, 'base64'))
        : ans.bodyBase64
          ? [Buffer.from(ans.bodyBase64, 'base64')]
          : [];
    const emitChunks = ans.dropMidway && rawChunks.length === 1 && rawChunks[0].length > 1
      ? [rawChunks[0].subarray(0, Math.ceil(rawChunks[0].length / 2))]
      : rawChunks;
    const resHeaders = {};
    const resRawHeaders = [];
    for (const [k, v] of ans.headers ?? []) {
      const lk = String(k).toLowerCase();
      const sv = String(v);
      resRawHeaders.push(String(k), sv);
      if (lk in resHeaders) {
        resHeaders[lk] = Array.isArray(resHeaders[lk]) ? [...resHeaders[lk], sv] : [resHeaders[lk], sv];
      } else {
        resHeaders[lk] = sv;
      }
    }
    let chunkIdx = 0;
    const res = new Readable({
      read() {
        if (chunkIdx < emitChunks.length) {
          const part = emitChunks[chunkIdx++];
          if (part.length > 0) this.push(part);
          return;
        }
        if (ans.dropMidway) {
          const dropErr = Object.assign(new Error('Premature close'), { code: 'ECONNRESET' });
          this.destroy(dropErr);
        } else {
          this.push(null);
        }
      },
    });
    Object.assign(res, {
      statusCode: status,
      statusMessage: http.STATUS_CODES[status] || '',
      headers: resHeaders,
      rawHeaders: resRawHeaders,
      httpVersion: '1.1',
      httpVersionMajor: 1,
      httpVersionMinor: 1,
      complete: true,
      url: '',
      req,
      socket: fakeSocket,
      connection: fakeSocket,
      aborted: false,
    });
    queueMicrotask(() => {
      if (destroyed) return;
      req.emit('response', res);
      req.emit('finish');
    });
  };

  Object.assign(req, {
    method,
    path: `${urlObj.pathname}${urlObj.search}`,
    host: urlObj.hostname,
    protocol: urlObj.protocol,
    socket: fakeSocket,
    connection: fakeSocket,
    headersSent: false,
    writableEnded: false,
    destroyed: false,
    setHeader(k, v) { addHeader(k, v); return this; },
    getHeader(k) { return reqHeaders.get(String(k).toLowerCase()); },
    getHeaderNames() { return [...reqHeaders.keys()]; },
    getHeaders() { return Object.fromEntries(reqHeaders.entries()); },
    hasHeader(k) { return reqHeaders.has(String(k).toLowerCase()); },
    removeHeader(k) { reqHeaders.delete(String(k).toLowerCase()); },
    setTimeout(_ms, fn) { if (typeof fn === 'function') this.once('timeout', fn); return this; },
    setNoDelay() { return this; },
    setSocketKeepAlive() { return this; },
    flushHeaders() { this.headersSent = true; },
    write(chunk, encoding, callback) {
      if (typeof encoding === 'function') { callback = encoding; encoding = 'utf8'; }
      if (chunk !== undefined && chunk !== null && chunk.length > 0) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8'));
      }
      if (typeof callback === 'function') callback();
      return true;
    },
    end(chunk, encoding, callback) {
      if (typeof chunk === 'function') { callback = chunk; chunk = undefined; }
      else if (typeof encoding === 'function') { callback = encoding; encoding = undefined; }
      if (ended) return this;
      ended = true;
      this.writableEnded = true;
      this.headersSent = true;
      if (chunk !== undefined && chunk !== null && chunk.length > 0) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8'));
      }
      if (typeof callback === 'function') callback();
      dispatch();
      return this;
    },
    abort() { this.destroy(); },
    destroy(err) {
      if (destroyed) return this;
      destroyed = true;
      this.destroyed = true;
      if (err) queueMicrotask(() => this.emit('error', err));
      queueMicrotask(() => this.emit('close'));
      return this;
    },
  });

  if (options.signal) {
    if (options.signal.aborted) {
      queueMicrotask(() => req.destroy(options.signal.reason || new Error('Aborted')));
    } else {
      options.signal.addEventListener('abort', () => req.destroy(options.signal.reason || new Error('Aborted')), { once: true });
    }
  }
  return req;
}

function isLoopbackHost(h) {
  if (!h) return false;
  const clean = String(h).replace(/^\[|\]$/g, '').toLowerCase();
  return clean === '127.0.0.1' || clean === '::1' || clean === 'localhost';
}

function targetHostFromSocketArgs(args) {
  const first = args[0];
  if (first && typeof first === 'object') {
    if (Array.isArray(first)) return first[0]?.host || first[0]?.hostname || '';
    return first.host || first.hostname || '';
  }
  if (typeof args[1] === 'string') return args[1];
  return 'localhost';
}

export async function installHooks(distRoot, opts = {}) {
  if (installed) return;
  installed = true;
  const allowLoopbackTcp = opts.allowLoopbackTcp === true;
  const allowRealSharp = opts.allowRealSharp === true;
  const serverContainerMode = opts.serverContainerMode || null;
  globalThis.__kfRecorderServerContainerMode = serverContainerMode;
  // Prevent snowflake-sdk's import-time platform detection from firing background IMDS/GCE metadata calls.
  process.env.SNOWFLAKE_DISABLE_PLATFORM_DETECTION = 'true';

  // 0. Fixed machine-independent process/os identity (A8).
  process.argv[1] = '/kf-recorder/record.mjs';
  Object.defineProperty(process, 'platform', { value: 'linux', configurable: true, writable: false, enumerable: true });
  Object.defineProperty(process, 'arch', { value: 'x64', configurable: true, writable: false, enumerable: true });
  Object.defineProperty(process, 'version', { value: 'v22.0.0', configurable: true, writable: false, enumerable: true });
  Object.defineProperty(process, 'versions', {
    value: { node: '22.0.0', v8: '12.4.254.20', uv: '1.48.0', zlib: '1.3.0', openssl: '3.0.13', modules: '127' },
    configurable: true,
    writable: false,
    enumerable: true,
  });
  os.platform = () => 'linux';
  os.arch = () => 'x64';
  os.release = () => '6.1.0';
  os.type = () => 'Linux';
  os.version = () => '#1 SMP';
  os.hostname = () => 'kf-recorder';

  const st = getState();
  const requireFromRunner = module.createRequire(path.join(distRoot, 'index.js'));
  const undici = requireFromRunner('undici');
  st.UndiciRequest = undici.Request;
  st.UndiciResponse = undici.Response;

  // 1. Deterministic clock and RNG.
  globalThis.Date = makeDeterministicDate();
  Math.random = () => getState().rng();
  crypto.randomUUID = deterministicUUID;
  if (globalThis.crypto) {
    Object.defineProperty(globalThis.crypto, 'randomUUID', { value: deterministicUUID, configurable: true, writable: true });
    Object.defineProperty(globalThis.crypto, 'getRandomValues', {
      value: (arr) => {
        const b = deterministicBytes(arr.byteLength);
        new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength).set(b);
        return arr;
      },
      configurable: true,
      writable: true,
    });
  }
  crypto.randomBytes = (size, cb) => {
    const buf = deterministicBytes(size);
    if (typeof cb === 'function') {
      queueMicrotask(() => cb(null, buf));
      return;
    }
    return buf;
  };

  // 2. Offline DNS lookup stubs (non-blocked names resolve to 93.184.216.34;
  //    loopback names resolve to 127.0.0.1 when allowLoopbackTcp or serverContainerMode is enabled;
  //    serverContainerMode.privateHost resolves to 10.0.0.1 so real SSRF guards reject it).
  const LOOPBACK_STUB_ADDRESS = { address: '127.0.0.1', family: 4 };
  const PRIVATE_STUB_ADDRESS = { address: '10.0.0.1', family: 4 };
  const stubAddrFor = (host) => {
    if (serverContainerMode && host === serverContainerMode.privateHost) return PRIVATE_STUB_ADDRESS;
    if (serverContainerMode && host === serverContainerMode.publicHost) return PUBLIC_STUB_ADDRESS;
    if ((allowLoopbackTcp || serverContainerMode) && isLoopbackHost(host)) return LOOPBACK_STUB_ADDRESS;
    return PUBLIC_STUB_ADDRESS;
  };
  const lookupPromiseStub = (host, options) => {
    const addr = stubAddrFor(host);
    return Promise.resolve(options && options.all ? [addr] : addr);
  };
  const lookupCbStub = (host, options, cb) => {
    const done = typeof options === 'function' ? options : cb;
    const all = typeof options === 'object' && options !== null && options.all;
    const addr = stubAddrFor(host);
    queueMicrotask(() => {
      if (all) done(null, [addr]);
      else done(null, addr.address, addr.family);
    });
  };
  Object.assign(dns.promises, { lookup: lookupPromiseStub });
  Object.assign(dns, { lookup: lookupCbStub });

  // 3. Intercept globalThis.fetch.
  globalThis.fetch = handleFetchIntercept;

  // 4. Intercept node:http & node:https IN-PROCESS (no TCP sockets — works inside sandbox!).
  //    When allowLoopbackTcp is enabled (record-triggers.mjs), loopback HTTP/net traffic passes through
  //    so a real WebSocket client can talk to startTriggersServer on 127.0.0.1 while SQS stays mocked.
  http.request = (...args) => {
    if (allowLoopbackTcp) {
      const { urlObj } = normalizeRequestArgs('http:', args);
      if (isLoopbackHost(urlObj.hostname)) return realHttpRequest(...args);
    }
    return makeInProcessHttpRequest('http:', args);
  };
  http.get = (...args) => {
    if (allowLoopbackTcp) {
      const { urlObj } = normalizeRequestArgs('http:', args);
      if (isLoopbackHost(urlObj.hostname)) return realHttpGet(...args);
    }
    const req = makeInProcessHttpRequest('http:', args);
    req.end();
    return req;
  };
  https.request = (...args) => makeInProcessHttpRequest('https:', args);
  https.get = (...args) => {
    const req = makeInProcessHttpRequest('https:', args);
    req.end();
    return req;
  };

  // 5. Zero-egress hard guard on raw net/tls sockets (NO non-loopback socket allowed out of process).
  //    Under serverContainerMode, connections to PUBLIC_STUB_ADDRESS (93.184.216.34) or publicHost
  //    rewrite to 127.0.0.1 so real connector SSRF guards pass while sockets hit only the local kf-ext-a2-* container.
  const isAllowedContainerHost = (h) => (
    isLoopbackHost(h)
    || h === PUBLIC_STUB_ADDRESS.address
    || Boolean(serverContainerMode && h === serverContainerMode.publicHost)
  );
  const shouldRewriteContainerHost = (h) => (
    h === PUBLIC_STUB_ADDRESS.address
    || Boolean(serverContainerMode && h === serverContainerMode.publicHost)
  );
  const rewriteStubToLoopback = (args, kind) => {
    const out = [...args];
    const first = out[0];
    if (first && typeof first === 'object' && !Array.isArray(first)) {
      const target = first.host ?? first.hostname;
      if (shouldRewriteContainerHost(target)) {
        const next = { ...first };
        if (shouldRewriteContainerHost(next.host)) next.host = '127.0.0.1';
        if (shouldRewriteContainerHost(next.hostname)) next.hostname = '127.0.0.1';
        if (kind === 'tls.connect' && serverContainerMode && target === serverContainerMode.publicHost && next.servername == null) {
          next.servername = serverContainerMode.publicHost;
        }
        out[0] = next;
      }
    } else if (Array.isArray(first) && first[0] && typeof first[0] === 'object') {
      const o = first[0];
      const target = o.host ?? o.hostname;
      if (shouldRewriteContainerHost(target)) {
        const next = { ...o };
        if (shouldRewriteContainerHost(next.host)) next.host = '127.0.0.1';
        if (shouldRewriteContainerHost(next.hostname)) next.hostname = '127.0.0.1';
        if (kind === 'tls.connect' && serverContainerMode && target === serverContainerMode.publicHost && next.servername == null) {
          next.servername = serverContainerMode.publicHost;
        }
        out[0] = [next, ...first.slice(1)];
      }
    } else if (shouldRewriteContainerHost(out[1])) {
      out[1] = '127.0.0.1';
    }
    return out;
  };
  const guardSocket = (kind, fallback) => function (...args) {
    const targetHost = targetHostFromSocketArgs(args);
    if (allowLoopbackTcp && fallback && isLoopbackHost(targetHost)) {
      return fallback.apply(this, args);
    }
    if (serverContainerMode && fallback && isAllowedContainerHost(targetHost)) {
      return fallback.apply(this, rewriteStubToLoopback(args, kind));
    }
    const target = typeof args[0] === 'object' && args[0] !== null ? `${args[0].host || args[0].hostname}:${args[0].port}` : String(args[0]);
    throw recordFatal(new Error(`Zero-egress guard blocked ${kind} to ${target}`));
  };
  net.connect = guardSocket('net.connect', realNetConnect);
  net.createConnection = guardSocket('net.createConnection', realNetCreateConnection);
  tls.connect = guardSocket('tls.connect', serverContainerMode ? realTlsConnect : null);
  http.Agent.prototype.createConnection = guardSocket('http.Agent.createConnection', realHttpAgentCreateConnection);
  https.Agent.prototype.createConnection = guardSocket('https.Agent.createConnection', null);
  if (serverContainerMode) {
    net.Socket.prototype.connect = function (...args) {
      const first = args[0];
      const host = first && typeof first === 'object' && !Array.isArray(first)
        ? (first.host || first.hostname || '')
        : Array.isArray(first) && first[0] && typeof first[0] === 'object'
          ? (first[0].host || first[0].hostname || '')
          : typeof args[1] === 'string'
            ? args[1]
            : '';
      // Ignore Unix domain sockets (path-based).
      const isIpc = (first && typeof first === 'object' && !Array.isArray(first) && typeof first.path === 'string')
        || (typeof first === 'string' && !/^\d+$/.test(first));
      if (isIpc) return realNetSocketConnect.apply(this, args);
      if (isAllowedContainerHost(host)) {
        return realNetSocketConnect.apply(this, rewriteStubToLoopback(args, 'net.Socket.connect'));
      }
      throw recordFatal(new Error(`Zero-egress guard blocked net.Socket.connect to ${host}`));
    };
  }

  // 7. ESM module.registerHooks for runner/dist/components/shared/http/fetchPinned.js,
  //    runner/dist/components/shared/net/hostLookup.js, and retry.js (instant sleep).
  const fetchPinnedUrl = pathToFileURL(path.join(distRoot, 'components/shared/http/fetchPinned.js')).href;
  const fetcherUrl = pathToFileURL(path.join(distRoot, 'components/shared/http/fetcher.js')).href;
  const hostLookupUrl = pathToFileURL(path.join(distRoot, 'components/shared/net/hostLookup.js')).href;
  const retryUrl = pathToFileURL(path.join(distRoot, 'components/shared/http/retry.js')).href;
  const ollamaClientUrl = pathToFileURL(path.join(distRoot, 'components/llm/ollama.client.js')).href;
  const mistralClientUrl = pathToFileURL(path.join(distRoot, 'components/llm/mistral.client.js')).href;
  const salesforceSharedUrl = pathToFileURL(path.join(distRoot, 'connectors/salesforce/_shared.js')).href;
  const salesforceTransportUrl = pathToFileURL(path.join(distRoot, 'connectors/salesforce/pinnedTransport.js')).href;
  const tableauSharedUrl = pathToFileURL(path.join(distRoot, 'connectors/tableau/_shared.js')).href;

  module.registerHooks({
    load(url, context, nextLoad) {
      if (!allowRealSharp && url.endsWith('/sharp/dist/index.mjs')) {
        return {
          format: 'module',
          shortCircuit: true,
          source: 'export default function Sharp() { throw new Error("sharp stubbed during connector recording"); }\n',
        };
      }
      if (url.endsWith('/openai/internal/utils/sleep.mjs')) {
        return {
          format: 'module',
          shortCircuit: true,
          source: `export const sleep = (ms, ...signals) => new Promise((resolve, reject) => {
  const active = signals.filter((s) => s != null);
  if (active.some((s) => s.aborted)) return reject();
  if (ms <= 60000) return resolve();
  const onAbort = () => { clearTimeout(t); cleanup(); reject(); };
  const cleanup = () => { for (const s of active) s.removeEventListener('abort', onAbort); };
  const t = setTimeout(() => { cleanup(); resolve(); }, ms);
  t.unref?.();
  for (const s of active) s.addEventListener('abort', onAbort, { once: true });
});\n`,
        };
      }
      if (url.endsWith('/@anthropic-ai/sdk/internal/utils/sleep.mjs')) {
        return {
          format: 'module',
          shortCircuit: true,
          source: `export const sleep = (ms, signal) => new Promise((resolve) => {
  if (signal?.aborted || ms <= 60000) return resolve();
  const onAbort = () => { clearTimeout(t); resolve(); };
  const t = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
  t.unref?.();
  signal?.addEventListener('abort', onAbort, { once: true });
});\n`,
        };
      }
      if (url.endsWith('/openai/internal/utils/sleep.js')) {
        return {
          format: 'commonjs',
          shortCircuit: true,
          source: `exports.sleep = (ms, ...signals) => new Promise((resolve, reject) => {
  const active = signals.filter((s) => s != null);
  if (active.some((s) => s.aborted)) return reject();
  if (ms <= 60000) return resolve();
  const onAbort = () => { clearTimeout(t); cleanup(); reject(); };
  const cleanup = () => { for (const s of active) s.removeEventListener('abort', onAbort); };
  const t = setTimeout(() => { cleanup(); resolve(); }, ms);
  t.unref?.();
  for (const s of active) s.addEventListener('abort', onAbort, { once: true });
});\n`,
        };
      }
      if (url.endsWith('/@anthropic-ai/sdk/internal/utils/sleep.js')) {
        return {
          format: 'commonjs',
          shortCircuit: true,
          source: `exports.sleep = (ms, signal) => new Promise((resolve) => {
  if (signal?.aborted || ms <= 60000) return resolve();
  const onAbort = () => { clearTimeout(t); resolve(); };
  const t = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
  t.unref?.();
  signal?.addEventListener('abort', onAbort, { once: true });
});\n`,
        };
      }
      if (url === fetchPinnedUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'export const pinnedFetch = undiciFetchImpl;',
          'export const pinnedFetch = (...args) => globalThis.__kfRecorderPinnedFetch(...args);',
        );
        if (patched === src) {
          throw new Error('Failed to patch pinnedFetch in fetchPinned.js');
        }
        return { ...res, source: patched };
      }
      if (url === fetcherUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'request(requestUrl,',
          '(globalThis.__kfRecorderUndiciRequest ?? request)(requestUrl,',
        );
        if (patched === src) {
          throw new Error('Failed to patch request in fetcher.js');
        }
        return { ...res, source: patched };
      }
      if (url === ollamaClientUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          "import { fetch } from 'undici';",
          'const fetch = (...args) => globalThis.__kfRecorderPinnedFetch(...args);',
        );
        if (patched === src) {
          throw new Error('Failed to patch fetch in ollama.client.js');
        }
        return { ...res, source: patched };
      }
      if (url === mistralClientUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          "import { setTimeout as sleep } from 'node:timers/promises';",
          `const sleep = (ms, val, opts) => new Promise((resolve, reject) => {
  if (opts?.signal?.aborted) return reject(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' }));
  if (ms <= 60000) return resolve(val);
  const onAbort = () => { clearTimeout(t); reject(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' })); };
  const t = setTimeout(() => { opts?.signal?.removeEventListener('abort', onAbort); resolve(val); }, ms);
  t.unref?.();
  opts?.signal?.addEventListener('abort', onAbort, { once: true });
});`,
        );
        if (patched === src) {
          throw new Error('Failed to patch sleep in mistral.client.js');
        }
        return { ...res, source: patched };
      }
      if (url === hostLookupUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'const addresses = await dnsLookup(host, { all: true });',
          'const addresses = globalThis.__kfRecorderServerContainerMode && host === globalThis.__kfRecorderServerContainerMode.privateHost ? [{ address: "10.0.0.1", family: 4 }] : globalThis.__kfRecorderServerContainerMode && (host === "127.0.0.1" || host === "localhost" || host === "::1") ? [{ address: "127.0.0.1", family: 4 }] : [{ address: "93.184.216.34", family: 4 }];',
        );
        if (patched === src) {
          throw new Error('Failed to patch lookupHost in hostLookup.js');
        }
        return { ...res, source: patched };
      }
      if (url === retryUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          /export function abortAwareSleep\(ms, signal\) \{[\s\S]*?\n\}/,
          'export function abortAwareSleep(_ms, signal) { signal?.throwIfAborted(); return Promise.resolve(); }',
        );
        if (patched === src) {
          throw new Error('Failed to patch abortAwareSleep in retry.js');
        }
        return { ...res, source: patched };
      }
      if (url === salesforceSharedUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        return { ...res, source: `${src}\n;(globalThis.__kfRecorderCacheClearers ??= []).push(() => __salesforceSessionCache.clear());\n` };
      }
      if (url === salesforceTransportUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'const sleep = (ms) => new Promise((r) => setTimeout(r, ms));',
          'const sleep = (_ms) => Promise.resolve();',
        );
        return { ...res, source: patched };
      }
      if (url === tableauSharedUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        return { ...res, source: `${src}\n;(globalThis.__kfRecorderCacheClearers ??= []).push(() => sessions.clear());\n` };
      }
      if (url.includes('/@smithy/core/') && url.includes('/retry')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src
          .replaceAll('setTimeout(resolve, delay)', 'queueMicrotask(resolve)')
          .replaceAll('setTimeout(r, retryDelay)', 'queueMicrotask(r)')
          .replaceAll('setTimeout(r, longPollBackoff)', 'queueMicrotask(r)')
          .replaceAll('DefaultRateLimiter.setTimeoutFn(resolve, delay)', 'queueMicrotask(resolve)');
        return patched === src ? res : { ...res, source: patched };
      }
      if (url.includes('/@azure/core-util/') && url.endsWith('/delay.js')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replaceAll('token = setTimeout(resolve, timeInMs);', 'token = null; queueMicrotask(resolve);');
        return patched === src ? res : { ...res, source: patched };
      }
      if (url.includes('/@azure/cosmos/') && url.includes('/retry/')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src
          .replaceAll('await sleep(retryPolicy.retryAfterInMs);', 'await Promise.resolve();')
          .replaceAll('await (0, import_helper.sleep)(retryPolicy.retryAfterInMs);', 'await Promise.resolve();');
        return patched === src ? res : { ...res, source: patched };
      }
      if (url.includes('/gaxios/') && url.endsWith('/retry.js')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replaceAll('setTimeout(resolve, delay);', 'queueMicrotask(resolve);');
        return patched === src ? res : { ...res, source: patched };
      }
      if (url.includes('/@smithy/node-http-handler/')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'async handle(request, { abortSignal, requestTimeout, isEventStream } = {}) {',
          'async handle(request, { abortSignal, requestTimeout, isEventStream } = {}) { if (globalThis.__kfRecorderHttp2Handle) return globalThis.__kfRecorderHttp2Handle(request);',
        );
        return patched === src ? res : { ...res, source: patched };
      }
      if (url.includes('/snowflake-sdk/dist/lib/')) {
        const res = nextLoad(url, context);
        if (url.endsWith('/minicore/minicore.js')) {
          return {
            ...res,
            source: `"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.minicoreStatus = { version: "0.0.1", binaryName: "sf_mini_core_0.0.1.linux-x64.node", errorType: null, errorDetails: null };
exports.getBinaryName = () => exports.minicoreStatus.binaryName;
exports.getMinicoreStatus = () => exports.minicoreStatus;
`,
          };
        }
        if (url.endsWith('/telemetry/libc_details.js')) {
          return {
            ...res,
            source: `"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.getLibcDetails = () => ({ family: null, version: null });
`,
          };
        }
        if (url.endsWith('/telemetry/os_details/index.js')) {
          return {
            ...res,
            source: `"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.getOsDetails = () => null;
`,
          };
        }
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = (url.endsWith('/logger/node.js')
          ? src.replace("const defaultFilePath = 'snowflake.log';", "const defaultFilePath = 'STDOUT';")
          : src)
          .replaceAll('setTimeout(sendRequest, sleep * 1000);', 'queueMicrotask(sendRequest);')
          .replaceAll('setTimeout(sendRequest, nextSendRequestWaitTimeMs);', 'queueMicrotask(sendRequest);')
          .replaceAll('setTimeout(() => resolve(), asyncRetryInMilliseconds * asyncRetryPattern[retryPatternPos]);', 'queueMicrotask(() => resolve());')
          .replaceAll('return new Promise((resolve) => setTimeout(resolve, sleepTimeMs));', 'return Promise.resolve();')
          .replaceAll('await Util.sleep(sleepTime * 1000);', 'await Promise.resolve();');
        return patched === src ? res : { ...res, source: patched };
      }
      if (url.includes('/retry-request/index.js')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replaceAll('setTimeout(makeRequest, nextRetryDelay);', 'queueMicrotask(makeRequest);');
        return patched === src ? res : { ...res, source: patched };
      }
      return nextLoad(url, context);
    },
  });

  module.syncBuiltinESMExports();
}

export async function closeHooks() {
  if (captureServer) {
    captureServer.closeAllConnections?.();
    await new Promise((resolve) => captureServer.close(resolve));
    captureServer = null;
  }
}

export function getUndiciPinnedFetch() {
  return handleFetchIntercept;
}
