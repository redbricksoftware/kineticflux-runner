/**
 * Executes a single connector step case faithfully matching `runner/src/engine/executor.ts`.
 *
 * Caller MUST invoke `installHooks(distRoot)` before calling `loadRunner(distRoot)`.
 */
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { finishCaseRecording, resetCaseDeterminism } from './hooks.mjs';
import { TEST_RSA_PRIVATE_KEY } from './suites/_test-rsa-key.mjs';

const TEST_RSA_PLACEHOLDER = '$TEST_RSA_PRIVATE_KEY_PEM';
const TEST_RSA_JSON_ESCAPED = JSON.stringify(TEST_RSA_PRIVATE_KEY).slice(1, -1);

function scrubTestKeys(value) {
  if (typeof value === 'string') {
    return value
      .replaceAll(TEST_RSA_PRIVATE_KEY, TEST_RSA_PLACEHOLDER)
      .replaceAll(TEST_RSA_JSON_ESCAPED, TEST_RSA_PLACEHOLDER);
  }
  if (Array.isArray(value)) return value.map(scrubTestKeys);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = scrubTestKeys(v);
    return out;
  }
  return value;
}

export async function loadRunner(distRoot) {
  const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);
  const [connectorsMod, engineMod, defaultInputsMod, repeatSafetyMod, triggerFilterMod, errorsMod] =
    await Promise.all([
      load('connectors/index.js'),
      load('engine/index.js'),
      load('engine/default-inputs.js'),
      load('engine/repeat-safety.js'),
      load('engine/triggerEventFilter.js'),
      load('engine/errors.js'),
    ]);

  const byId = new Map();
  for (const Step of connectorsMod.ALL_COMPONENTS) {
    byId.set(`${Step.vendor}.${Step.componentName}`, Step);
  }

  return {
    byId,
    manifestOf: engineMod.manifestOf,
    applyDefaultInputs: defaultInputsMod.applyDefaultInputs,
    EffectScope: repeatSafetyMod.EffectScope,
    resolveRepeatSafety: repeatSafetyMod.resolveRepeatSafety,
    explainOutcome: repeatSafetyMod.explainOutcome,
    MAY_HAVE_CHANGED_NOTICE: repeatSafetyMod.MAY_HAVE_CHANGED_NOTICE,
    filterHeaders: triggerFilterMod.filterHeaders,
    EngineValidationError: errorsMod.EngineValidationError,
  };
}

function decodeFileHandles(value) {
  if (Array.isArray(value)) return value.map(decodeFileHandles);
  if (value && typeof value === 'object') {
    if (value.handleType === 'file' && typeof value.bytes === 'string') {
      return { ...value, bytes: Buffer.from(value.bytes, 'base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        Object.defineProperty(out, k, { value: decodeFileHandles(v), enumerable: true, writable: true, configurable: true });
      } else {
        out[k] = decodeFileHandles(v);
      }
    }
    return out;
  }
  return value;
}

function encodeOutputValue(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return Buffer.from(value).toString('base64');
  }
  if (Array.isArray(value)) return value.map(encodeOutputValue);
  if (value && typeof value === 'object') {
    if (typeof value.invoke === 'function' && typeof value.name === 'string' && typeof value.description === 'string') {
      const toolOut = { name: value.name, description: value.description };
      if (value.inputSchema !== undefined) toolOut.inputSchema = encodeOutputValue(value.inputSchema);
      return toolOut;
    }
    if (value.handleType === 'file' && (Buffer.isBuffer(value.bytes) || value.bytes instanceof Uint8Array)) {
      return { ...value, bytes: Buffer.from(value.bytes).toString('base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        Object.defineProperty(out, k, { value: encodeOutputValue(v), enumerable: true, writable: true, configurable: true });
      } else {
        out[k] = encodeOutputValue(v);
      }
    }
    return out;
  }
  return value;
}

function evaluateEventFilter(Step, manifest, rawInputsObj, runner) {
  const isTrigger = String(Step.kind).toLowerCase() === 'trigger';
  if (!isTrigger) return null;

  const accepts = typeof Step.acceptsEvent === 'function' ? Step.acceptsEvent : null;
  const filteredHeaders = runner.filterHeaders(rawInputsObj?.headers);
  const configObj = {};
  if (rawInputsObj && typeof rawInputsObj === 'object') {
    for (const [k, v] of Object.entries(rawInputsObj)) {
      if (k !== 'body' && k !== 'data' && k !== 'headers') configObj[k] = v;
    }
  }

  if (!accepts) {
    return {
      hasFilter: false,
      config: JSON.stringify(configObj),
      headers: filteredHeaders,
      accepted: true,
      declined: false,
    };
  }

  // Exact mirror of executor.ts isEventDeclined (lines 2145-2154)
  let declined = false;
  try {
    const event = rawInputsObj?.body ?? rawInputsObj?.data;
    if (event !== undefined && event !== '') {
      const raw = typeof event === 'string' ? JSON.parse(event) : event;
      const settings = manifest ? runner.applyDefaultInputs(configObj, manifest) : configObj;
      declined = !accepts({ settings, raw, headers: filteredHeaders });
    }
  } catch {
    declined = false;
  }

  return {
    hasFilter: true,
    config: JSON.stringify(configObj),
    headers: filteredHeaders,
    accepted: !declined,
    declined,
  };
}

function formatError(err, runner) {
  const isObj = err && typeof err === 'object';
  const type = isObj ? (err.constructor?.name || err.name || 'Error') : typeof err;
  const code = isObj && typeof err.code === 'string' ? err.code : null;
  const message = isObj && typeof err.message === 'string' ? err.message : String(err);
  const retryable = isObj && typeof err.retryable === 'boolean' ? err.retryable : null;
  const retryAfterMs =
    isObj && typeof err.retryAfterMs === 'number' && Number.isFinite(err.retryAfterMs)
      ? err.retryAfterMs
      : null;

  let zodFirstPath = null;
  if (err instanceof runner.EngineValidationError && Array.isArray(err.issues) && err.issues.length > 0) {
    zodFirstPath = err.issues[0].path.map((seg) => (typeof seg === 'symbol' ? seg.toString() : seg));
  } else if (isObj && err.name === 'ZodError' && Array.isArray(err.issues) && err.issues.length > 0) {
    zodFirstPath = err.issues[0].path.map((seg) => (typeof seg === 'symbol' ? seg.toString() : seg));
  } else if (isObj && Array.isArray(err.issues) && err.issues.length > 0 && Array.isArray(err.issues[0]?.path)) {
    zodFirstPath = err.issues[0].path.map((seg) => (typeof seg === 'symbol' ? seg.toString() : seg));
  }

  return {
    type,
    code,
    message,
    retryable,
    retryAfterMs,
    zodFirstPath,
  };
}

export async function runRecordedCase(Step, componentId, caseSpec, runner) {
  const manifest = runner.manifestOf(Step);
  const inputsText = typeof caseSpec.inputs === 'string' ? caseSpec.inputs : JSON.stringify(caseSpec.inputs ?? {});
  const parsedRawInputs = JSON.parse(inputsText);
  const decodedInputs = decodeFileHandles(parsedRawInputs);
  const withDefaults = manifest ? runner.applyDefaultInputs(decodedInputs, manifest) : decodedInputs;
  const preparedAnswers = caseSpec.preparedAnswers ?? [];

  const eventFilter = evaluateEventFilter(Step, manifest, parsedRawInputs, runner);

  const controller = new AbortController();
  const onRequest = typeof caseSpec.abortAfterRequest === 'number'
    ? (idx) => {
        if (idx === caseSpec.abortAfterRequest) queueMicrotask(() => controller.abort());
      }
    : null;
  resetCaseDeterminism(`${componentId}::${caseSpec.name}`, preparedAnswers, onRequest);

  const cleanups = [];
  const runDisposers = [];
  let outcome;
  try {
    // 1. Validate inputs against inputSchema (without swapping parsed.data, matching executor.ts:1379)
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

    // 2. Build inside EffectScope with strict connectorInstanceResolver
    const safety = runner.resolveRepeatSafety(Step.repeatSafety, withDefaults);
    const scope = new runner.EffectScope('v1', safety);
    const connSpec = caseSpec.connection ?? null;
    const ctx = {
      inputs: withDefaults,
      vertexId: 'v1',
      organizationId: 'org-rec',
      flowRunId: 'run-rec',
      actorUserId: caseSpec.actorUserId ?? 'user-rec',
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

    const output = await scope.run(async () => {
      const built = await new Step().build(ctx);
      // 3. Validate output against outputSchema (matching executor.ts:1743-1760)
      const outputSchema = Step.outputSchema;
      if (outputSchema) {
        const parsed = outputSchema.safeParse(built);
        if (!parsed.success) {
          const valErr = new runner.EngineValidationError(
            'v1',
            'output',
            parsed.error.issues.map((issue) => ({
              path: issue.path.map((seg) => (typeof seg === 'symbol' ? seg.toString() : seg)),
              message: issue.message,
            })),
          );
          throw scope.mayHaveChanged()
            ? runner.explainOutcome(valErr, valErr.message, runner.MAY_HAVE_CHANGED_NOTICE)
            : valErr;
        }
      }
      return built;
    });

    outcome = {
      status: 'ok',
      output: JSON.stringify(encodeOutputValue(output)),
    };
  } catch (err) {
    outcome = {
      status: 'error',
      error: formatError(err, runner),
    };
  } finally {
    for (const fn of cleanups.reverse()) {
      try {
        await fn();
      } catch {
        // Ignore cleanup errors during recording.
      }
    }
    for (const fn of runDisposers.reverse()) {
      try {
        await fn();
      } catch {
        // Ignore run disposer errors during recording.
      }
    }
  }

  if (typeof caseSpec.abortAfterRequest === 'number') {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }

  const { requests, fatalError } = finishCaseRecording();
  if (fatalError) {
    throw new Error(`[FATAL RECORDER ERROR] ${componentId} / "${caseSpec.name}": ${fatalError.message}`);
  }

  if (caseSpec.kind === 'ordinary' && outcome.status !== 'ok') {
    throw new Error(
      `[ORDINARY CASE FAILED] ${componentId} / "${caseSpec.name}": ${outcome.error.type}: ${outcome.error.message}`,
    );
  }

  if (caseSpec.kind === 'ordinary') {
    const BAD_TOKENS = ['undefined', 'NaN', '[object Object]', '%5Bobject%20Object%5D', '%5Bobject+Object%5D'];
    for (let i = 0; i < requests.length; i++) {
      const req = requests[i];
      const url = req.url ?? '';
      const hdrs = (req.headers ?? []).map(([k, v]) => `${k}: ${v}`).join('\n');
      const body = req.bodyBase64 ? Buffer.from(req.bodyBase64, 'base64').toString('utf8') : '';
      for (const tok of BAD_TOKENS) {
        const where = url.includes(tok) ? 'url' : hdrs.includes(tok) ? 'headers' : body.includes(tok) ? 'body' : null;
        if (where) {
          throw new Error(
            `[BAD ORDINARY REQUEST] ${componentId} / "${caseSpec.name}": request #${i + 1} (${req.method} ${url}) contains "${tok}" in ${where}`,
          );
        }
      }
    }
  }

  const record = {
    name: caseSpec.name,
    kind: caseSpec.kind,
    inputs: inputsText,
    connection: scrubTestKeys(caseSpec.connection ?? null),
  };
  if (eventFilter !== null) record.eventFilter = eventFilter;
  record.preparedAnswers = preparedAnswers;
  record.volatile = caseSpec.volatile ?? [];
  record.requests = requests;
  record.outcome = outcome;
  return record;
}
