/**
 * Zero-egress determinism & HTTP/SDK interception hooks for core-step parity tests.
 *
 * Mirrors `record-connectors/hooks.mjs`.
 * MUST be initialized via `installHooks(distRoot)` BEFORE importing any module
 * from `runner/dist`, so Node's `module.registerHooks` rewrites `fetchPinned.js`,
 * `hostLookup.js`, and `retry.js` at load time.
 */
import crypto from 'node:crypto';
import dns from 'node:dns';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import module from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';

export const FIXED_NOW_MS = Date.UTC(2026, 0, 1, 0, 0, 0, 0); // 2026-01-01T00:00:00.000Z
const PUBLIC_STUB_ADDRESS = { address: '93.184.216.34', family: 4 };
const REC_STATE_KEY = Symbol.for('kf.coreStepParity.hookState');

const realDate = globalThis.Date;
const realNetConnect = net.connect.bind(net);
const realNetCreateConnection = net.createConnection.bind(net);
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

function getState() {
  if (!globalThis[REC_STATE_KEY]) {
    globalThis[REC_STATE_KEY] = {
      active: false,
      caseLabel: '',
      preparedAnswers: [],
      answerIndex: 0,
      requests: [],
      fatalError: null,
      allowLocalTcp: false,
      rng: mulberry32(1),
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
    throw recordFatal(new Error(`Outbound request outside active parity case: ${reqInfo.method} ${reqInfo.url}`));
  }
  if (st.answerIndex >= st.preparedAnswers.length) {
    throw recordFatal(
      new Error(
        `Unprepared request in "${st.caseLabel}": #${st.answerIndex + 1} ${reqInfo.method} ${reqInfo.url} (only ${st.preparedAnswers.length} prepared answer(s))`,
      ),
    );
  }
  return st.preparedAnswers[st.answerIndex++];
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
  delete reqInit.dispatcher;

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
    reqObj = new UndiciRequest(url, reqInit);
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
  const rawBody = ans.bodyBase64 ? Buffer.from(ans.bodyBase64, 'base64') : Buffer.alloc(0);
  const resHeaders = [];
  for (const [k, v] of headers) resHeaders.push([String(k), String(v)]);
  let body = null;
  if (!isNullBodyStatus(status)) {
    if (rawBody.length > 16384) {
      // Stream large mock bodies in 16 KiB TLS-record-sized chunks (mirrors real TCP sockets
      // instead of delivering one giant buffer that trips single-chunk truncation checks).
      const CHUNK = 16384;
      body = new ReadableStream({
        start(controller) {
          for (let off = 0; off < rawBody.length; off += CHUNK) {
            controller.enqueue(rawBody.subarray(off, Math.min(off + CHUNK, rawBody.length)));
          }
          controller.close();
        },
      });
    } else {
      body = rawBody;
    }
  }
  return new UndiciResponse(body, { status, headers: resHeaders });
}

globalThis.__kfCoreParityPinnedFetch = handleFetchIntercept;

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
    const rawBody = ans.bodyBase64 && !isNullBodyStatus(status)
      ? Buffer.from(ans.bodyBase64, 'base64')
      : Buffer.alloc(0);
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
    const res = new Readable({
      read() {
        if (rawBody.length > 0) this.push(rawBody);
        this.push(null);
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

export function resetCaseDeterminism(caseLabel, preparedAnswers = [], opts = {}) {
  const st = getState();
  st.active = true;
  st.caseLabel = caseLabel;
  st.preparedAnswers = preparedAnswers;
  st.answerIndex = 0;
  st.requests = [];
  st.fatalError = null;
  st.allowLocalTcp = opts.allowLocalTcp === true;
  st.rng = mulberry32(seedFromString(caseLabel));
}

export function finishCaseRecording() {
  const st = getState();
  st.active = false;
  const out = {
    requests: st.requests,
    fatalError: st.fatalError,
    unusedAnswers: Math.max(0, st.preparedAnswers.length - st.answerIndex),
  };
  st.allowLocalTcp = false;
  return out;
}

let installed = false;

export async function installHooks(distRoot) {
  if (installed) return;
  installed = true;

  const st = getState();
  const requireFromRunner = module.createRequire(path.join(distRoot, 'index.js'));
  const undici = requireFromRunner('undici');
  st.UndiciRequest = undici.Request;
  st.UndiciResponse = undici.Response;

  // Deterministic clock & RNG.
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

  // Offline DNS lookup stubs (private/loopback literals stay blocked by real SSRF guards;
  // when allowLocalTcp is enabled for loopback SMTP tests, loopback names resolve to 127.0.0.1).
  const LOOPBACK_STUB_ADDRESS = { address: '127.0.0.1', family: 4 };
  const stubAddrFor = (host) => (
    getState().allowLocalTcp && isLoopbackHost(host) ? LOOPBACK_STUB_ADDRESS : PUBLIC_STUB_ADDRESS
  );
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

  // Intercept globalThis.fetch, node:http, node:https.
  globalThis.fetch = handleFetchIntercept;
  http.request = (...args) => {
    if (getState().allowLocalTcp) {
      const { urlObj } = normalizeRequestArgs('http:', args);
      if (isLoopbackHost(urlObj.hostname)) return realHttpRequest(...args);
    }
    return makeInProcessHttpRequest('http:', args);
  };
  http.get = (...args) => {
    if (getState().allowLocalTcp) {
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

  // Zero-egress guard on raw net/tls sockets (loopback allowed only when allowLocalTcp is set for SMTP tests).
  const guardSocket = (kind, fallback) => function (...args) {
    const targetHost = targetHostFromSocketArgs(args);
    if (getState().allowLocalTcp && fallback && isLoopbackHost(targetHost)) {
      return fallback.apply(this, args);
    }
    const target = typeof args[0] === 'object' && args[0] !== null ? `${args[0].host || args[0].hostname}:${args[0].port}` : String(args[0]);
    throw recordFatal(new Error(`Zero-egress guard blocked ${kind} to ${target}`));
  };
  net.connect = guardSocket('net.connect', realNetConnect);
  net.createConnection = guardSocket('net.createConnection', realNetCreateConnection);
  tls.connect = guardSocket('tls.connect', null);
  http.Agent.prototype.createConnection = guardSocket('http.Agent.createConnection', realHttpAgentCreateConnection);
  https.Agent.prototype.createConnection = guardSocket('https.Agent.createConnection', realHttpsAgentCreateConnection);

  // Module hooks for runner/dist fetchPinned.js, hostLookup.js, and retry.js.
  const fetchPinnedUrl = pathToFileURL(path.join(distRoot, 'components/shared/http/fetchPinned.js')).href;
  const hostLookupUrl = pathToFileURL(path.join(distRoot, 'components/shared/net/hostLookup.js')).href;
  const retryUrl = pathToFileURL(path.join(distRoot, 'components/shared/http/retry.js')).href;

  module.registerHooks({
    load(url, context, nextLoad) {
      if (url === fetchPinnedUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'export const pinnedFetch = undiciFetchImpl;',
          'export const pinnedFetch = (...args) => globalThis.__kfCoreParityPinnedFetch(...args);',
        );
        if (patched === src) {
          throw new Error('Failed to patch pinnedFetch in fetchPinned.js');
        }
        return { ...res, source: patched };
      }
      if (url === hostLookupUrl) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const patched = src.replace(
          'const addresses = await dnsLookup(host, { all: true });',
          'const addresses = [{ address: "93.184.216.34", family: 4 }];',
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
      return nextLoad(url, context);
    },
  });
}
