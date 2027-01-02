#!/usr/bin/env node
/**
 * Job 11: Measure exact write-repeat counts, `code`, `retryable`, and `repeatUnsafe`
 * in real Node across all live `unsafe` and `dynamic` connector steps in G2–G13
 * (with `POST`, `PUT`, `PATCH`, and `DELETE` for every `*_api_request` passthrough)
 * under three faulty vendor behaviors:
 *   (a) close_after_read: connection resets right after request is sent
 *   (b) http_503: vendor responds 503 Service Unavailable
 *   (c) mid_body_eof: vendor starts 200 OK JSON body and drops connection midway
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/kineticflux-runner-node/dist \
 *     sandbox-exec -f crates/kf-proof/tools/local-only.sb \
 *     node crates/kf-proof/tools/r4-write-repeats.mjs
 */
process.on('unhandledRejection', () => {});

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const ALL_GROUPS = ['g2', 'g3', 'g4', 'g5', 'g6a', 'g6b', 'g7', 'g8', 'g9', 'g10', 'g11', 'g12', 'g13', 'g14', 'g15', 'g16'];
const PASSTHROUGH_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
const REPEAT_UNSAFE_SYM = Symbol.for('kineticflux.engine.repeatUnsafe');

const repo = process.argv[2] || path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const dist = nodeRunnerDist;
const groups = (process.argv[3] || ALL_GROUPS.join(','))
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const outName =
  groups.length === ALL_GROUPS.length && groups.every((g, i) => g === ALL_GROUPS[i])
    ? 'write-repeats-g2-g16.json'
    : `write-repeats-${groups.join('-')}.json`;
const outPath = path.join(repo, 'crates/kf-proof/recordings', outName);

const RC = path.join(repo, 'crates/kf-proof/tools/record-connectors');
const imp = (f) => import(pathToFileURL(path.join(RC, f)).href);
const { installHooks, closeHooks, resetCaseDeterminism, finishCaseRecording } = await imp('hooks.mjs');
const { loadRunner } = await imp('engine-runner.mjs');
const { TEST_RSA_PRIVATE_KEY } = await imp('suites/_test-rsa-key.mjs');
const expandTestRsa = (v) => {
  if (typeof v === 'string') {
    if (v === '$TEST_RSA_PRIVATE_KEY_PEM') return TEST_RSA_PRIVATE_KEY;
    if (v.includes('$TEST_RSA_PRIVATE_KEY_PEM')) {
      return v.replaceAll('$TEST_RSA_PRIVATE_KEY_PEM', JSON.stringify(TEST_RSA_PRIVATE_KEY).slice(1, -1));
    }
    return v;
  }
  if (Array.isArray(v)) return v.map(expandTestRsa);
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).map(([k, val]) => [k, expandTestRsa(val)]));
  }
  return v;
};

const realSetTimeout = globalThis.setTimeout;
// Accelerate vendor SDK retry backoffs (>= 20ms) without changing retry counts.
globalThis.setTimeout = function fastTimeout(fn, delay, ...args) {
  const ms = typeof delay === 'number' && Number.isFinite(delay) ? delay : 0;
  return realSetTimeout(fn, Math.min(ms, 5), ...args);
};

await installHooks(dist);
const runner = await loadRunner(dist);

const MODES = {
  close_after_read: () => ({
    networkError: { message: 'fetch failed', code: 'ECONNRESET' },
  }),
  http_503: () => ({
    status: 503,
    headers: [['content-type', 'application/json']],
    bodyBase64: Buffer.from('{"error":"unavailable 503"}').toString('base64'),
  }),
  mid_body_eof: () => ({
    status: 200,
    headers: [
      ['content-type', 'application/json'],
      ['content-length', '4096'],
    ],
    bodyChunksBase64: [Buffer.from('{"partial":true,').toString('base64')],
    dropMidway: true,
  }),
};

function decodeFileHandles(value) {
  if (Array.isArray(value)) return value.map(decodeFileHandles);
  if (value && typeof value === 'object') {
    if (value.handleType === 'file' && typeof value.bytes === 'string') {
      return { ...value, bytes: Buffer.from(value.bytes, 'base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        Object.defineProperty(out, k, {
          value: decodeFileHandles(v),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      } else {
        out[k] = decodeFileHandles(v);
      }
    }
    return out;
  }
  return value;
}

function isErrorRepeatUnsafe(err) {
  return typeof err === 'object' && err !== null && err[REPEAT_UNSAFE_SYM] === true;
}

async function runWriteRepeatCase(Step, componentId, caseName, inputsText, connSpec, preparedAnswers) {
  const manifest = runner.manifestOf(Step);
  const parsedRawInputs = JSON.parse(inputsText);
  const decodedInputs = decodeFileHandles(parsedRawInputs);
  const withDefaults = manifest ? runner.applyDefaultInputs(decodedInputs, manifest) : decodedInputs;

  const controller = new AbortController();
  resetCaseDeterminism(`${componentId}::${caseName}`, preparedAnswers, null);

  const cleanups = [];
  const runDisposers = [];
  const safety = runner.resolveRepeatSafety(Step.repeatSafety, withDefaults);
  const scope = new runner.EffectScope('v1', safety);

  let status = 'ok';
  let errCode = null;
  let errRetryable = null;
  let errRepeatUnsafe = false;
  let scopeRepeatUnsafe = false;
  let errMessage = '';

  try {
    const inputSchema = Step.inputSchema;
    if (inputSchema) {
      const parsed = inputSchema.safeParse(withDefaults);
      if (!parsed.success) {
        throw new runner.EngineValidationError(
          'v1',
          'input',
          parsed.error.issues.map((issue) => ({
            path: issue.path.map((seg) => (typeof seg === 'symbol' ? seg.toString() : seg)),
            message: issue.message,
          })),
        );
      }
    }

    const ctx = {
      inputs: withDefaults,
      vertexId: 'v1',
      organizationId: 'org-rec',
      flowRunId: 'run-rec',
      actorUserId: 'user-rec',
      signal: controller.signal,
      connectorInstanceResolver: (id) => {
        if (!connSpec) {
          return Promise.reject(new Error(`No connector instance configured for "${id}"`));
        }
        if (connSpec.missing) {
          return Promise.reject(new Error(`Connector instance not found: ${id}`));
        }
        const entry = { authType: connSpec.authType, creds: connSpec.creds ?? {} };
        if (connSpec.vendor !== undefined) entry.vendor = connSpec.vendor;
        return Promise.resolve(entry);
      },
      budget: { assertCanProceed: () => Promise.resolve() },
      rateLimit: { consume: () => Promise.resolve({ allowed: true }) },
      recordConnectorApiCall: () => {},
      recordLlmUsage: () => {},
      emit: () => {},
      emitContentBlock: () => {},
      trackApiCall: () => {},
      registerCleanup: (fn) => cleanups.push(fn),
      registerRunDisposer: (fn) => runDisposers.push(fn),
      logger: { debug() {}, info() {}, warn() {}, error() {} },
      log: { debug() {}, info() {}, warn() {}, error() {} },
    };

    await scope.run(async () => {
      await new Step().build(ctx);
    });
  } catch (err) {
    status = 'error';
    const isObj = err && typeof err === 'object';
    errCode = isObj && typeof err.code === 'string' ? err.code : null;
    errRetryable = isObj && typeof err.retryable === 'boolean' ? err.retryable : null;
    errRepeatUnsafe = isErrorRepeatUnsafe(err);
    scopeRepeatUnsafe = !scope.mayRepeatAfter(err);
    errMessage = String(isObj && typeof err.message === 'string' ? err.message : err).slice(0, 200);
  } finally {
    for (const fn of cleanups.reverse()) {
      try {
        await fn();
      } catch {
        // ignore
      }
    }
    for (const fn of runDisposers.reverse()) {
      try {
        await fn();
      } catch {
        // ignore
      }
    }
  }

  const { requests, fatalError } = finishCaseRecording();
  if (fatalError) {
    throw new Error(`[FATAL RECORDER ERROR] ${componentId} / "${caseName}": ${fatalError.message}`);
  }
  return {
    effectiveSafety: safety,
    requests,
    status,
    errCode,
    errRetryable,
    errRepeatUnsafe,
    scopeRepeatUnsafe,
    errMessage,
  };
}

function synthesizeUnsafeDynamic(component, baseCase) {
  const inp = JSON.parse(baseCase.inputs);
  if (component === 'splunk.splunk_search') {
    inp.search = 'search index=main | outputlookup kf_test.csv';
  } else if (component === 'dropbox.dropbox_upload_file') {
    inp.mode = 'add';
    inp.autorename = true;
  } else if (component === 'treasuredata.treasuredata_run_query') {
    inp.query = 'INSERT INTO kf_test VALUES (1)';
  } else if (component === 'quickbase.quickbase_update_record') {
    inp.recordData = '[{"6":{"value":"a"}}]';
  }
  return { ...baseCase, inputs: JSON.stringify(inp) };
}

function pickCases(doc, Step) {
  const okCases = doc.cases.filter((c) => c.outcome?.status === 'ok');
  if (doc.repeatSafety === 'dynamic' && doc.component.endsWith('_api_request')) {
    const out = [];
    for (const method of PASSTHROUGH_METHODS) {
      const exactOk = okCases.find((c) => {
        try {
          const inp = JSON.parse(c.inputs);
          return String(inp.method || 'GET').toUpperCase() === method;
        } catch {
          return false;
        }
      });
      const base = exactOk || okCases[0];
      if (!base) continue;
      const inp = JSON.parse(base.inputs);
      inp.method = method;
      inp.raiseOnStatus = true;
      if (method === 'DELETE') {
        delete inp.body;
      } else {
        inp.body = inp.body ?? { ping: true };
      }
      out.push({ method, caseObj: { ...base, inputs: JSON.stringify(inp) } });
    }
    return out;
  }
  if (doc.repeatSafety === 'dynamic') {
    // Prefer an ok case whose resolved repeatSafety is 'unsafe'.
    for (const c of okCases) {
      try {
        const inp = JSON.parse(c.inputs);
        if (runner.resolveRepeatSafety(Step.repeatSafety, inp) === 'unsafe') {
          return [{ method: null, caseObj: c }];
        }
      } catch {
        // ignore
      }
    }
    if (okCases[0]) {
      const synth = synthesizeUnsafeDynamic(doc.component, okCases[0]);
      const synthInp = JSON.parse(synth.inputs);
      if (runner.resolveRepeatSafety(Step.repeatSafety, synthInp) !== 'unsafe') {
        throw new Error(`Synthesized input for ${doc.component} did not resolve to unsafe`);
      }
      return [{ method: null, caseObj: synth }];
    }
  }
  return okCases[0] ? [{ method: null, caseObj: okCases[0] }] : [];
}

function extractOrigins(doc, base) {
  const origins = new Set();
  for (const c of doc.cases) {
    for (const r of c.requests || []) {
      try {
        origins.add(new URL(r.url).origin);
      } catch { /* ignore */ }
    }
  }
  for (const r of base.requests || []) {
    try {
      origins.add(new URL(r.url).origin);
    } catch { /* ignore */ }
  }
  return [...origins].sort();
}

const entries = [];
const gt1 = [];

for (const group of groups) {
  const dir = path.join(repo, 'crates/kf-proof/recordings', group);
  for (const f of fs.readdirSync(dir).sort()) {
    if (!f.endsWith('.json')) continue;
    const doc = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    if (doc.kind === 'TRIGGER') continue;
    if (doc.repeatSafety !== 'unsafe' && doc.repeatSafety !== 'dynamic') continue;
    // Snowflake uses Decision B1 SQL API v2 (covered directly by Rust test in r4_write_repeats.rs).
    if (doc.component.startsWith('snowflake.')) continue;
    // BigQuery query is dynamic over `read-only | idempotent` (fixed job id), never `unsafe`.
    if (doc.component === 'bigquery.bigquery-query') continue;
    const Step = runner.byId.get(doc.component);
    if (!Step) continue;

    for (const { method, caseObj: base } of pickCases(doc, Step)) {
      const origins = extractOrigins(doc, base);
      const modes = {};
      let effectiveSafety = null;
      const label = method ? `${doc.component}#${method}` : doc.component;

      for (const [modeName, makeAns] of Object.entries(MODES)) {
        // Supply plenty of identical answers so we capture the true retry count without hitting unprepared-answer errors.
        const preparedAnswers = Array.from({ length: 12 }, () => makeAns());
        let t;
        let rec;
        try {
          rec = await Promise.race([
            runWriteRepeatCase(
              Step,
              label,
              `wr_${modeName}`,
              base.inputs,
              expandTestRsa(base.connection),
              preparedAnswers,
            ),
            new Promise((_, rej) => {
              t = realSetTimeout(() => rej(new Error('write-repeat timeout')), 3000);
            }),
          ]).finally(() => clearTimeout(t));
        } catch (err) {
          modes[modeName] = {
            nodeRequests: -1,
            nodeStatus: 'timeout',
            nodeError: String(err?.message || err),
          };
          continue;
        }
        effectiveSafety = rec.effectiveSafety;
        const reqCount = (rec.requests || []).length;
        if (reqCount > 1) {
          gt1.push({ component: doc.component, method, mode: modeName, nodeRequests: reqCount });
        }
        modes[modeName] = {
          nodeRequests: reqCount,
          nodeStatus: rec.status,
          nodeCode: rec.errCode,
          nodeRetryable: rec.errRetryable,
          nodeRepeatUnsafe: rec.errRepeatUnsafe,
          nodeScopeRepeatUnsafe: rec.scopeRepeatUnsafe,
          nodeMessage: rec.errMessage,
        };
      }

      entries.push({
        group,
        component: doc.component,
        method,
        version: doc.version,
        repeatSafety: doc.repeatSafety,
        effectiveSafety,
        inputs: base.inputs,
        connection: base.connection,
        origins,
        modes,
      });
    }
  }
}

const out = {
  formatVersion: 2,
  groups,
  entriesCount: entries.length,
  cases: entries.length * Object.keys(MODES).length,
  nodeGt1: gt1,
  entries,
};

fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
console.log(JSON.stringify({ outPath, entriesCount: out.entriesCount, cases: out.cases, nodeGt1: gt1 }, null, 2));
await closeHooks();
process.exit(0);
