#!/usr/bin/env node
/**
 * Records deterministic Node execution fixtures for A12 core AI/service steps:
 *   kineticflux.llm, kineticflux.llm-extract, core.llm-router, core.embedding,
 *   kineticflux.memory, core.rag, core.speech-to-text, core.text-to-speech,
 *   core.image-resize, kineticflux.http_request_tool, kineticflux.agent
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record-core-a12.mjs [--out-dir <dir>] [--only <regex>] [--self-test]
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { closeHooks, finishCaseRecording, installHooks, resetCaseDeterminism } from './hooks.mjs';
import { TEST_RSA_PRIVATE_KEY } from './suites/_test-rsa-key.mjs';
import { nodeRunnerDist } from '../node-runner.mjs';

const VERTEX_SA_JSON = JSON.stringify({
  type: 'service_account',
  project_id: 'inv-proj-1',
  private_key_id: 'inv-key-id-0001',
  private_key: TEST_RSA_PRIVATE_KEY,
  client_email: 'inv-sa@inv-proj-1.iam.gserviceaccount.com',
  client_id: '100000000000000000001',
  auth_uri: 'https://accounts.google.com/o/oauth2/auth',
  token_uri: 'https://oauth2.googleapis.com/token',
});

function sanitizePemPlaceholders(raw) {
  const escaped = JSON.stringify(TEST_RSA_PRIVATE_KEY).slice(1, -1);
  return raw
    .replaceAll(escaped, '$TEST_RSA_PRIVATE_KEY_PEM')
    .replaceAll(TEST_RSA_PRIVATE_KEY, '$TEST_RSA_PRIVATE_KEY_PEM');
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_RUNNER_DIST = nodeRunnerDist;
const DEFAULT_OUT_DIR = path.resolve(__dirname, '../../recordings/core');

const RUNNER_COMMIT = '805aa6476fa782f0b2e8c1f745a5065b11d1e53b';
const UUID = {
  openai: '01950000-0000-7000-8000-000000000101',
  anthropic: '01950000-0000-7000-8000-000000000102',
  gemini: '01950000-0000-7000-8000-000000000103',
  mistral: '01950000-0000-7000-8000-000000000104',
  ollama: '01950000-0000-7000-8000-000000000105',
  cohere: '01950000-0000-7000-8000-000000000106',
  deepgram: '01950000-0000-7000-8000-000000000107',
  elevenlabs: '01950000-0000-7000-8000-000000000108',
  azureOpenai: '01950000-0000-7000-8000-000000000109',
  bedrock: '01950000-0000-7000-8000-000000000110',
  vertexAi: '01950000-0000-7000-8000-000000000111',
  missing: '01950000-0000-7000-8000-000000000199',
  wrong: '01950000-0000-7000-8000-000000000198',
  httpTool: '01950000-0000-7000-8000-000000000201',
};

const CREDS = {
  [UUID.openai]: { authType: 'API_KEY', creds: { apiKey: 'inv-openai-key-0001' } },
  [UUID.anthropic]: { authType: 'API_KEY', creds: { apiKey: 'inv-anthropic-key-0001' } },
  [UUID.gemini]: { authType: 'API_KEY', creds: { apiKey: 'inv-gemini-key-0001' } },
  [UUID.mistral]: { authType: 'API_KEY', creds: { apiKey: 'inv-mistral-key-0001' } },
  [UUID.ollama]: { authType: 'OLLAMA_CONNECTION', creds: { baseUrl: 'https://ollama.example.invalid' } },
  [UUID.cohere]: { authType: 'API_KEY', creds: { apiKey: 'inv-cohere-key-0001' } },
  [UUID.deepgram]: { authType: 'API_KEY', creds: { apiKey: 'inv-deepgram-key-0001' } },
  [UUID.elevenlabs]: { authType: 'API_KEY', creds: { apiKey: 'inv-elevenlabs-key-0001' } },
  [UUID.azureOpenai]: { authType: 'API_KEY', creds: { apiKey: 'inv-azure-openai-key-0001', endpoint: 'https://inv-test.openai.azure.com' } },
  [UUID.bedrock]: { authType: 'AWS_ACCESS_KEY', creds: { accessKeyId: 'INV_AWS_ACCESS_KEY_0001', secretAccessKey: 'inv-aws-secret-key-0001', region: 'us-east-1' } },
  [UUID.vertexAi]: { authType: 'GOOGLE_SERVICE_ACCOUNT', creds: { projectId: 'inv-proj-1', location: 'us-central1', serviceAccountJson: VERTEX_SA_JSON } },
  [UUID.wrong]: { authType: 'BOT_TOKEN', creds: { token: 'inv-wrong-token-0001' } },
  [UUID.httpTool]: { authType: 'API_KEY', vendor: 'generic_http', creds: { headerName: 'x-api-key', value: 'inv-http-tool-key-0001' } },
};

const JSON_HDR = [['content-type', 'application/json']];
const jsonAnswer = (obj, status = 200, extraHeaders = []) => ({
  status,
  headers: [...JSON_HDR, ...extraHeaders],
  bodyBase64: Buffer.from(JSON.stringify(obj), 'utf8').toString('base64'),
});
const chunkedJsonAnswer = (obj, parts = 3, dropMidway = false, status = 200) => {
  const buf = Buffer.from(JSON.stringify(obj), 'utf8');
  const size = Math.max(1, Math.ceil(buf.length / parts));
  const chunks = [];
  for (let i = 0; i < buf.length; i += size) {
    chunks.push(buf.subarray(i, Math.min(buf.length, i + size)).toString('base64'));
  }
  const bodyChunksBase64 = dropMidway ? chunks.slice(0, Math.max(1, chunks.length - 1)) : chunks;
  return { status, headers: JSON_HDR, bodyChunksBase64, ...(dropMidway ? { dropMidway: true } : {}) };
};
const bytesAnswer = (buf, contentType = 'audio/mpeg', status = 200, chunks = 1, dropMidway = false) => {
  if (chunks <= 1 && !dropMidway) {
    return { status, headers: [['content-type', contentType]], bodyBase64: buf.toString('base64') };
  }
  const size = Math.max(1, Math.ceil(buf.length / Math.max(2, chunks)));
  const arr = [];
  for (let i = 0; i < buf.length; i += size) {
    arr.push(buf.subarray(i, Math.min(buf.length, i + size)).toString('base64'));
  }
  return {
    status,
    headers: [['content-type', contentType]],
    bodyChunksBase64: dropMidway ? arr.slice(0, Math.max(1, arr.length - 1)) : arr,
    ...(dropMidway ? { dropMidway: true } : {}),
  };
};

function makeTinyWavBuffer(durationSec = 0.25, sampleRate = 16000) {
  const numChannels = 1;
  const bitsPerSample = 16;
  const numSamples = Math.floor(sampleRate * durationSec);
  const dataSize = numSamples * numChannels * (bitsPerSample / 8);
  const buf = Buffer.alloc(44 + dataSize);
  buf.write('RIFF', 0);
  buf.writeUInt32LE(36 + dataSize, 4);
  buf.write('WAVE', 8);
  buf.write('fmt ', 12);
  buf.writeUInt32LE(16, 16); // PCM chunk size
  buf.writeUInt16LE(1, 20);  // PCM format
  buf.writeUInt16LE(numChannels, 22);
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * numChannels * (bitsPerSample / 8), 28);
  buf.writeUInt16LE(numChannels * (bitsPerSample / 8), 32);
  buf.writeUInt16LE(bitsPerSample, 34);
  buf.write('data', 36);
  buf.writeUInt32LE(dataSize, 40);
  // Deterministic low-amplitude square wave
  for (let i = 0; i < numSamples; i += 1) {
    buf.writeInt16LE(i % 64 < 32 ? 1200 : -1200, 44 + i * 2);
  }
  return buf;
}

function encodeValue(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return Buffer.from(value).toString('base64');
  }
  if (Array.isArray(value)) return value.map(encodeValue);
  if (value && typeof value === 'object') {
    if (typeof value.invoke === 'function' && typeof value.name === 'string') {
      return {
        $tool: {
          name: value.name,
          description: value.description,
          inputSchema: encodeValue(value.inputSchema),
        },
      };
    }
    if (typeof value.chat === 'function' && typeof value.provider === 'string') {
      return {
        $llmHandle: {
          provider: value.provider,
          model: value.model,
          ...(value.defaultTemperature !== undefined ? { defaultTemperature: value.defaultTemperature } : {}),
          ...(value.defaultMaxTokens !== undefined ? { defaultMaxTokens: value.defaultMaxTokens } : {}),
          ...(value.maxContextTokens !== undefined ? { maxContextTokens: value.maxContextTokens } : {}),
        },
      };
    }
    if (value.handleType === 'file' && (Buffer.isBuffer(value.bytes) || value.bytes instanceof Uint8Array)) {
      return { ...value, bytes: Buffer.from(value.bytes).toString('base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      out[k] = encodeValue(v);
    }
    return out;
  }
  return value;
}

function decodeFiles(value) {
  if (Array.isArray(value)) return value.map(decodeFiles);
  if (value && typeof value === 'object') {
    if (value.handleType === 'file' && typeof value.bytes === 'string') {
      return { ...value, bytes: Buffer.from(value.bytes, 'base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = decodeFiles(v);
    return out;
  }
  return value;
}

function serializeError(err) {
  if (!err || typeof err !== 'object') {
    return { type: 'Error', code: null, message: String(err), retryable: false, retryAfterMs: null, zodFirstPath: null };
  }
  const zodFirstPath = Array.isArray(err.issues) && err.issues[0] && Array.isArray(err.issues[0].path)
    ? err.issues[0].path
    : null;
  const out = {
    type: err.constructor?.name && err.constructor.name !== 'Object' ? err.constructor.name : (err.name || 'Error'),
    code: err.code ?? null,
    message: err.message || String(err),
    retryable: Boolean(err.retryable),
    retryAfterMs: err.retryAfterMs ?? null,
    zodFirstPath,
  };
  if (err.statusCode !== undefined) out.statusCode = err.statusCode;
  if (err.usage !== undefined) out.usage = encodeValue(err.usage);
  return out;
}

function inferCaseConnection(spec) {
  if (spec.connection !== undefined) return spec.connection;
  try {
    const inp = JSON.parse(spec.inputs);
    const ids = [
      inp.openaiCredential,
      inp.anthropicCredential,
      inp.geminiCredential,
      inp.mistralCredential,
      inp.ollamaConnection,
      inp.cohereCredential,
      inp.deepgramCredential,
      inp.elevenlabsCredential,
      inp.embeddingOpenaiCredential,
      inp.embeddingCohereCredential,
      inp.connectorInstanceId,
    ].filter((x) => typeof x === 'string');
    if (ids.length === 0) return null;
    const id = ids[0];
    if (id === UUID.missing) return { missing: true };
    const entry = (spec.connections ?? CREDS)[id];
    return entry ? structuredClone(entry) : null;
  } catch {
    return null;
  }
}

function parseArgs(argv) {
  const opts = { runnerDist: DEFAULT_RUNNER_DIST, outDir: DEFAULT_OUT_DIR, only: null, selfTest: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--out-dir') opts.outDir = path.resolve(argv[++i]);
    else if (a === '--only') opts.only = new RegExp(argv[++i]);
    else if (a === '--self-test') opts.selfTest = true;
    else throw new Error(`Unknown flag: ${a}`);
  }
  return opts;
}

function openaiChatReply(content, finishReason = 'stop', usage = { prompt_tokens: 18, completion_tokens: 12 }, toolCalls = null) {
  const msg = { role: 'assistant', content };
  if (toolCalls) msg.tool_calls = toolCalls;
  return {
    id: 'chatcmpl-rec-1',
    object: 'chat.completion',
    created: 1700000000,
    model: 'gpt-4o-mini',
    choices: [{ index: 0, message: msg, finish_reason: finishReason }],
    usage,
  };
}

function anthropicMsgReply(contentBlocks, stopReason = 'end_turn', usage = { input_tokens: 20, output_tokens: 14 }, extra = {}) {
  return {
    id: 'msg_rec_1',
    type: 'message',
    role: 'assistant',
    model: 'claude-3-5-sonnet-20241022',
    content: contentBlocks,
    stop_reason: stopReason,
    stop_sequence: null,
    usage,
    ...extra,
  };
}

function sha256Dir(dir) {
  const h = createHash('sha256');
  for (const f of readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
    h.update(f);
    h.update('\0');
    h.update(readFileSync(path.join(dir, f)));
    h.update('\0');
  }
  return h.digest('hex');
}

function runSelfTest(outDir, expectedFiles) {
  const files = readdirSync(outDir).filter((f) => f.endsWith('.json')).sort();
  if (files.length !== expectedFiles.length) {
    throw new Error(`Expected ${expectedFiles.length} core recording files, got ${files.length}: ${files.join(', ')}`);
  }
  const leakRe = /\/Users\/|\/private\/tmp\/|darwin|sk-[A-Za-z0-9]{16,}|xoxb-|AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{20,}/i;
  let totalCases = 0;
  let ordinaryOk = 0;
  for (const f of files) {
    const raw = readFileSync(path.join(outDir, f), 'utf8');
    if (leakRe.test(raw)) throw new Error(`Leak/secret pattern detected in ${f}`);
    const doc = JSON.parse(raw);
    for (const c of doc.cases) {
      totalCases += 1;
      if (c.unusedAnswers && c.unusedAnswers > 0) {
        throw new Error(`Unused preparedAnswers (${c.unusedAnswers}) in ${doc.component}::${c.name}`);
      }
      if (c.kind === 'ordinary') {
        if (c.outcome?.status !== 'ok') {
          throw new Error(`Ordinary case failed: ${doc.component}::${c.name}: ${JSON.stringify(c.outcome?.error)}`);
        }
        ordinaryOk += 1;
      }
      if (
        doc.component === 'kineticflux.agent' &&
        (c.name === 'openai_tool_two_rounds' || c.name === 'anthropic_tool_two_rounds')
      ) {
        const hitWeather = c.requests.some(
          (r) => r.method === 'GET' && r.url === 'https://weather.example.invalid/v1/current',
        );
        if (!hitWeather || c.requests.length !== 3) {
          throw new Error(
            `Agent case ${c.name} did not execute 3-request round trip with weather tool (got ${c.requests.length} reqs)`,
          );
        }
      }
    }
  }
  console.log(`SELF_TEST_OK files=${files.length} cases=${totalCases} ordinaryOk=${ordinaryOk} leaks=0`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  // Import sharp BEFORE installHooks sets process.platform/arch to linux/x64.
  const sharpUrl = pathToFileURL(path.resolve(opts.runnerDist, '../node_modules/sharp/dist/index.mjs')).href;
  const sharpMod = await import(sharpUrl);
  const sharp = sharpMod.default;
  const tinyPngBuf = await sharp({
    create: { width: 8, height: 6, channels: 4, background: { r: 24, g: 128, b: 220, alpha: 1 } },
  })
    .png({ compressionLevel: 9 })
    .toBuffer();
  const rect12x6Png = await sharp({
    create: { width: 12, height: 6, channels: 4, background: { r: 200, g: 80, b: 40, alpha: 1 } },
  })
    .png({ compressionLevel: 9 })
    .toBuffer();
  const small4x3Png = await sharp({
    create: { width: 4, height: 3, channels: 4, background: { r: 40, g: 180, b: 90, alpha: 1 } },
  })
    .png({ compressionLevel: 9 })
    .toBuffer();
  const tall10x1000Png = await sharp({
    create: { width: 10, height: 1000, channels: 3, background: { r: 10, g: 20, b: 30 } },
  })
    .png({ compressionLevel: 9 })
    .toBuffer();
  const exifRotJpeg = await sharp({
    create: { width: 12, height: 6, channels: 3, background: { r: 220, g: 60, b: 60 } },
  })
    .withMetadata({ orientation: 6 })
    .jpeg({ quality: 90 })
    .toBuffer();
  const transRaw = Buffer.alloc(8 * 6 * 4);
  for (let y = 0; y < 6; y += 1) {
    for (let x = 0; x < 8; x += 1) {
      const i = (y * 8 + x) * 4;
      transRaw[i] = 20;
      transRaw[i + 1] = 150;
      transRaw[i + 2] = 240;
      transRaw[i + 3] = x < 4 ? 0 : 128;
    }
  }
  const transparentPng = await sharp(transRaw, { raw: { width: 8, height: 6, channels: 4 } })
    .png({ compressionLevel: 9 })
    .toBuffer();
  const animGifBuf = await sharp({
    create: { width: 8, height: 12, channels: 4, background: { r: 10, g: 200, b: 120, alpha: 1 } },
  })
    .gif({ pageHeight: 6, delay: [100, 100] })
    .toBuffer();
  const tinyWavBuf = makeTinyWavBuffer(0.25, 16000);
  const fakeMp3Buf = Buffer.from('ID3\x03\x00\x00\x00\x00\x00\x00SYNTH_MP3_AUDIO_BYTES_0123456789ABCDEF');

  await installHooks(opts.runnerDist, { allowRealSharp: true });

  const load = (rel) => import(pathToFileURL(path.join(opts.runnerDist, rel)).href);
  const [idxMod, inMemMod, engineMod] = await Promise.all([
    load('index.js'),
    load('components/vector-search/in-memory.client.js'),
    load('engine/index.js'),
  ]);

  const byId = new Map();
  for (const Step of idxMod.ALL_COMPONENTS) {
    byId.set(`${Step.vendor}.${Step.componentName}`, Step);
  }

  const makeCtx = async (label, spec, resolvedInputs, abortCtrl, extras) => {
    const billingUsage = [];
    const contentBlocks = [];
    const logs = [];
    const conversationOps = [];
    const cleanup = [];
    const runDisposers = [];

    const connMap = spec.connections ?? CREDS;
    const connectorInstanceResolver = async (id) => {
      if (id === UUID.missing) throw new Error(`Connector instance not found: ${id}`);
      const entry = connMap[id];
      if (!entry) throw new Error(`Connector instance not configured in recorder: ${id}`);
      return structuredClone(entry);
    };

    const tierModelResolver = spec.tierConfig
      ? async (req) => {
          extras.tierRequests.push(req);
          if (spec.tierConfig.error) throw new Error(spec.tierConfig.error);
          return structuredClone(spec.tierConfig.resolved);
        }
      : async (req) => {
          throw new Error(`No tierModelResolver configured for ${req.tierKey}`);
        };

    const conversationStore = spec.conversationStore
      ? {
          loadWindow: async (o) => {
            conversationOps.push({ op: 'loadWindow', args: o });
            const cfg = spec.conversationStore;
            const convId = cfg.conversationId ?? 'conv-rec-1';
            const summary = cfg.summary ?? cfg.window?.summary ?? null;
            const through = cfg.summarizedThroughSeq ?? cfg.window?.summarizedThroughSeq ?? 0;
            const allMsgs = cfg.allMessages ?? cfg.window?.messages ?? [];
            if (o.afterSeq !== undefined) {
              const filtered = allMsgs.filter((m) => m.seq > o.afterSeq);
              const slice = filtered.slice(0, o.n);
              return structuredClone({
                conversationId: convId,
                summary,
                summarizedThroughSeq: through,
                afterSeq: o.afterSeq,
                messages: slice,
                hasMore: filtered.length > slice.length,
              });
            }
            if (cfg.allMessages) {
              const above = allMsgs.filter((m) => m.seq > through);
              const slice = above.slice(Math.max(0, above.length - o.n));
              return structuredClone({
                conversationId: convId,
                summary,
                summarizedThroughSeq: through,
                messages: slice,
                hasMore: above.length > slice.length,
              });
            }
            return structuredClone(cfg.window);
          },
          append: async (o) => {
            conversationOps.push({ op: 'append', args: o });
            const baseSeq = spec.conversationStore.nextSeq ?? 1;
            const appendedSeqs = o.messages.map((_, i) => baseSeq + i);
            return { conversationId: spec.conversationStore.conversationId ?? 'conv-rec-1', appendedSeqs };
          },
          saveSummary: async (o) => {
            conversationOps.push({ op: 'saveSummary', args: o });
          },
        }
      : undefined;

    const ctx = {
      inputs: resolvedInputs,
      vertexId: spec.vertexId ?? 'v-rec-1',
      organizationId: 'org-rec-1',
      flowRunId: 'run-rec-1',
      flowId: 'flow-rec-1',
      sessionId: spec.sessionId ?? 'sess-rec-1',
      signal: abortCtrl.signal,
      budget: { assertCanProceed: async () => {} },
      rateLimit: { consume: async () => ({ allowed: true }) },
      log: {
        debug: (m) => logs.push({ level: 'debug', message: String(m) }),
        info: (m) => logs.push({ level: 'info', message: String(m) }),
        warn: (m) => logs.push({ level: 'warn', message: String(m) }),
        error: (m) => logs.push({ level: 'error', message: String(m) }),
      },
      emit: (ev) => logs.push(ev),
      emitContentBlock: (blk) => contentBlocks.push(encodeValue(blk)),
      recordLlmUsage: (u) => billingUsage.push(encodeValue(u)),
      recordArtifact: () => {},
      trackApiCall: () => {},
      registerCleanup: (fn) => cleanup.push(fn),
      registerRunDisposer: (fn) => runDisposers.push(fn),
      connectorInstanceResolver,
      tierModelResolver,
      ...(conversationStore ? { conversationStore } : {}),
    };
    return { ctx, billingUsage, contentBlocks, logs, conversationOps, cleanup, runDisposers };
  };

  async function buildLlmHandle(llmSpec, abortCtrl, extras) {
    const LlmStep = byId.get('kineticflux.llm');
    const step = new LlmStep();
    const { ctx } = await makeCtx('helper-llm', llmSpec, LlmStep.inputSchema.parse(llmSpec.inputs), abortCtrl, extras);
    const out = await step.build(ctx);
    return out.llm;
  }

  async function buildHttpToolHandle(toolSpec, abortCtrl) {
    const ToolStep = byId.get('kineticflux.http_request_tool');
    const step = new ToolStep();
    const { ctx } = await makeCtx('helper-tool', toolSpec, ToolStep.inputSchema.parse(toolSpec.inputs), abortCtrl, { tierRequests: [] });
    const out = await step.build(ctx);
    return out.tools;
  }

  async function executeCase(compId, spec) {
    const Step = byId.get(compId);
    if (!Step) throw new Error(`Missing component: ${compId}`);
    const label = `${compId}::${spec.name}`;
    const abortCtrl = new AbortController();
    const preparedAnswers = spec.preparedAnswers ?? [];

    inMemMod.resetInMemoryStore();
    if (Array.isArray(spec.seedVectors) && spec.seedVectors.length > 0) {
      await inMemMod.upsert({
        organizationId: 'org-rec-1',
        namespace: spec.seedNamespace ?? 'default',
        documents: spec.seedVectors,
      });
    }

    const onRequest = spec.abortAfterRequest
      ? (count) => {
          if (count >= spec.abortAfterRequest) abortCtrl.abort(new Error('Cancelled by user'));
        }
      : spec.abortBeforeRun
        ? null
        : null;

    resetCaseDeterminism(label, preparedAnswers, onRequest);
    const extras = { tierRequests: [] };
    let recorded = { requests: [], unusedAnswers: 0 };
    let outcome;
    let ctxState = null;

    try {
      const rawInputs = decodeFiles(JSON.parse(spec.inputs));
      if (spec.llmHandle) {
        rawInputs.llm = await buildLlmHandle(spec.llmHandle, abortCtrl, extras);
      }
      if (spec.summarizerLlmHandle) {
        rawInputs.summarizerLlm = await buildLlmHandle(spec.summarizerLlmHandle, abortCtrl, extras);
      }
      if (spec.toolHandles) {
        const built = [];
        for (const ts of spec.toolHandles) built.push(await buildHttpToolHandle(ts, abortCtrl));
        rawInputs.tools = built;
      }
      if (spec.abortBeforeRun) abortCtrl.abort(new Error('Cancelled before start'));

      const parsed = Step.inputSchema.safeParse(rawInputs);
      if (!parsed.success) {
        throw new engineMod.EngineValidationError(spec.vertexId ?? 'v-rec-1', 'input', parsed.error.issues);
      }
      ctxState = await makeCtx(label, spec, parsed.data, abortCtrl, extras);
      const step = new Step();
      const rawOut = await step.build(ctxState.ctx);
      const checkedOut = Step.outputSchema ? Step.outputSchema.safeParse(rawOut) : { success: true, data: rawOut };
      if (!checkedOut.success) {
        throw new engineMod.EngineValidationError(spec.vertexId ?? 'v-rec-1', 'output', checkedOut.error.issues);
      }
      outcome = { status: 'ok', output: JSON.stringify(encodeValue(checkedOut.data)) };
      for (const fn of ctxState.cleanup) await fn();
      for (const fn of ctxState.runDisposers) await fn();
    } catch (err) {
      outcome = { status: 'error', error: serializeError(err) };
      if (ctxState) {
        for (const fn of ctxState.cleanup) { try { await fn(); } catch {} }
        for (const fn of ctxState.runDisposers) { try { await fn(); } catch {} }
      }
    } finally {
      recorded = finishCaseRecording();
    }
    if (recorded.fatalError) {
      throw recorded.fatalError;
    }

    const outCase = {
      name: spec.name,
      kind: spec.kind,
      inputs: spec.inputs,
      connection: inferCaseConnection(spec),
      eventFilter: null,
      ...(spec.llmConfig ? { llmConfig: spec.llmConfig } : (spec.llmHandle ? { llmConfig: spec.llmHandle.inputs } : {})),
      ...(spec.summarizerLlmHandle ? { summarizerLlmConfig: spec.summarizerLlmHandle.inputs } : {}),
      ...(spec.toolHandles ? { toolConfigs: spec.toolHandles.map((t) => t.inputs) } : {}),
      ...(spec.tierConfig ? { tierConfig: spec.tierConfig } : {}),
      ...(spec.seedVectors ? { seedVectors: spec.seedVectors } : {}),
      ...(spec.abortAfterRequest ? { abortAfterRequest: spec.abortAfterRequest } : {}),
      preparedAnswers,
      volatile: spec.volatile ?? [],
      requests: recorded.requests,
      ...(recorded.unusedAnswers > 0 ? { unusedAnswers: recorded.unusedAnswers } : {}),
      billingUsage: ctxState?.billingUsage ?? [],
      contentBlocks: ctxState?.contentBlocks ?? [],
      logs: ctxState?.logs ?? [],
      ...(ctxState?.conversationOps?.length ? { conversationOps: ctxState.conversationOps } : {}),
      ...(extras.tierRequests.length ? { tierRequests: extras.tierRequests } : {}),
      outcome,
    };
    return outCase;
  }

  const openaiHandle = (model = 'gpt-4o-mini', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'openai', model, openaiCredential: UUID.openai, ...extra },
  });
  const anthropicHandle = (model = 'claude-3-5-sonnet-20241022', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'anthropic', model, anthropicCredential: UUID.anthropic, ...extra },
  });
  const kfTierResolved = {
    tierKey: 'FOCUS',
    tierVersion: 'v1',
    candidates: [
      {
        provider: 'openai',
        modelSlug: 'gpt-4o-mini',
        config: {},
        capabilities: { maxContextTokens: 128000, supportsToolCalling: true, supportsStructuredOutput: true, supportsStreaming: true, supportsVision: false },
        credential: { kind: 'api_key', apiKey: 'inv-openai-key-0001', baseUrl: null },
      },
      {
        provider: 'anthropic',
        modelSlug: 'claude-3-5-sonnet-20241022',
        config: {},
        capabilities: { maxContextTokens: 200000, supportsToolCalling: true, supportsStructuredOutput: true, supportsStreaming: true, supportsVision: false },
        credential: { kind: 'api_key', apiKey: 'inv-anthropic-key-0001', baseUrl: null },
      },
    ],
  };
  const kfTierHandle = {
    inputs: { modelSource: 'KF_TIER', tier: 'FOCUS' },
    tierConfig: { resolved: kfTierResolved },
  };
  const weatherToolSpec = {
    inputs: {
      toolName: 'get_weather',
      toolDescription: 'Fetch current weather',
      method: 'GET',
      url: 'https://weather.example.invalid/v1/current',
      connectorInstanceId: UUID.httpTool,
      timeout: 5,
    },
  };
  const timeToolSpec = {
    inputs: {
      toolName: 'get_time',
      toolDescription: 'Fetch current time',
      method: 'GET',
      url: 'https://time.example.invalid/v1/now',
      connectorInstanceId: UUID.httpTool,
      timeout: 5,
    },
  };

  const azureHandle = (model = 'gpt-4o-mini', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'azure-openai', model, azureOpenaiCredential: UUID.azureOpenai, azureDeployment: 'dep-gpt4o', ...extra },
  });
  const geminiHandle = (model = 'gemini-2.5-flash', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'gemini', model, geminiCredential: UUID.gemini, ...extra },
  });
  const vertexHandle = (model = 'gemini-2.5-flash', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'vertex-ai', model, vertexAiCredential: UUID.vertexAi, ...extra },
  });
  const mistralHandle = (model = 'mistral-small-latest', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'mistral', model, mistralCredential: UUID.mistral, ...extra },
  });
  const ollamaHandle = (model = 'llama3.2', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'ollama', model, ollamaConnection: UUID.ollama, ...extra },
  });
  const bedrockHandle = (model = 'anthropic.claude-3-5-sonnet-20241022-v2:0', extra = {}) => ({
    inputs: { modelSource: 'BYO', provider: 'aws-bedrock', model, bedrockCredential: UUID.bedrock, ...extra },
  });

  const BEDROCK_VOLATILE = [
    'requests[*].headers.authorization',
    'requests[*].headers.x-amz-date',
    'requests[*].headers.x-amz-content-sha256',
    'requests[*].headers.amz-sdk-invocation-id',
  ];
  const VERTEX_VOLATILE = [
    'requests[0].bodyBase64',
    'requests[*].headers.authorization',
  ];
  const oauthTokenReply = () => jsonAnswer({ access_token: 'inv-vertex-oauth-token-0001', expires_in: 3600, token_type: 'Bearer' });
  const openaiResponsesReply = (output, status = 'completed', usage = { input_tokens: 30, output_tokens: 15 }, extra = {}) => ({
    id: 'resp_rec_1',
    object: 'response',
    created_at: 1700000000,
    model: 'gpt-5.2',
    status,
    output,
    usage,
    ...extra,
  });
  const geminiReply = (parts, finishReason = 'STOP', usageMetadata = { promptTokenCount: 25, candidatesTokenCount: 12 }, extra = {}) => ({
    candidates: [{ content: { role: 'model', parts }, finishReason, index: 0 }],
    usageMetadata,
    ...extra,
  });
  const mistralReply = (message, finish_reason = 'stop', usage = { prompt_tokens: 22, completion_tokens: 11, total_tokens: 33 }) => ({
    id: 'cmpl-mistral-1',
    object: 'chat.completion',
    created: 1700000000,
    model: 'mistral-small-latest',
    choices: [{ index: 0, message, finish_reason }],
    usage,
  });
  const ollamaReply = (message, done_reason = 'stop', prompt_eval_count = 18, eval_count = 9) => ({
    model: 'llama3.2',
    message,
    done: true,
    done_reason,
    prompt_eval_count,
    eval_count,
  });
  const bedrockReply = (content, stopReason = 'end_turn', usage = { inputTokens: 28, outputTokens: 14 }) => ({
    output: { message: { role: 'assistant', content } },
    stopReason,
    usage,
    metrics: { latencyMs: 10 },
  });
  const simpleExtractSchema = {
    type: 'object',
    properties: { id: { type: 'string' }, total: { type: 'number' } },
    required: ['id', 'total'],
    additionalProperties: false,
  };
  const simpleExtractInputs = JSON.stringify({ data: 'Order INV-9 total 42', instructions: 'Extract id and total', schema: simpleExtractSchema });

  const SUITES = {
    'kineticflux.llm': [
      { name: 'byo_openai', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'openai', model: 'gpt-4o-mini', openaiCredential: UUID.openai, temperature: 0.2, maxTokens: 256 }) },
      { name: 'byo_anthropic', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'anthropic', model: 'claude-3-5-sonnet-20241022', anthropicCredential: UUID.anthropic, maxTokens: 512 }) },
      { name: 'byo_gemini', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'gemini', model: 'gemini-2.0-flash', geminiCredential: UUID.gemini }) },
      { name: 'byo_mistral', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'mistral', model: 'mistral-small-latest', mistralCredential: UUID.mistral }) },
      { name: 'byo_ollama', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'ollama', model: 'llama3.2', ollamaConnection: UUID.ollama }) },
      { name: 'byo_azure_openai', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'azure-openai', model: 'gpt-4o-mini', azureOpenaiCredential: UUID.azureOpenai, azureDeployment: 'dep-gpt4o' }) },
      { name: 'byo_bedrock', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'aws-bedrock', model: 'anthropic.claude-3-5-sonnet-20241022-v2:0', bedrockCredential: UUID.bedrock }) },
      { name: 'byo_vertex_ai', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'vertex-ai', model: 'gemini-2.5-flash', vertexAiCredential: UUID.vertexAi }) },
      { name: 'rejects_temperature_openai_reasoning', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'openai', model: 'gpt-5.2', openaiCredential: UUID.openai, temperature: 0.7 }) },
      { name: 'rejects_temperature_gemini3', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'gemini', model: 'gemini-3.0-pro', geminiCredential: UUID.gemini, temperature: 0.7 }) },
      { name: 'rejects_temperature_claude47', kind: 'ordinary', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'anthropic', model: 'claude-sonnet-4-7', anthropicCredential: UUID.anthropic, temperature: 0.7 }) },
      { name: 'kf_tier_focus', kind: 'ordinary', tierConfig: { resolved: kfTierResolved }, inputs: JSON.stringify({ modelSource: 'KF_TIER', tier: 'FOCUS' }) },
      { name: 'missing_cred', kind: 'sign-in', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'openai', model: 'gpt-4o-mini', openaiCredential: UUID.missing }) },
      { name: 'wrong_auth_type', kind: 'sign-in', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'openai', model: 'gpt-4o-mini', openaiCredential: UUID.wrong }) },
      { name: 'invalid_no_cred', kind: 'odd input', inputs: JSON.stringify({ modelSource: 'BYO', provider: 'openai', model: 'gpt-4o-mini' }) },
    ],

    'kineticflux.llm-extract': [
      {
        name: 'openai_ordinary',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ data: 'Invoice INV-42 total $19.95', instructions: 'Extract invoice id and total', schema: { type: 'object', properties: { id: { type: 'string' }, total: { type: 'number' } }, required: ['id', 'total'], additionalProperties: false } }),
        preparedAnswers: [jsonAnswer(openaiChatReply('{"id":"INV-42","total":19.95}', 'stop', { prompt_tokens: 40, completion_tokens: 15 }))],
      },
      {
        name: 'anthropic_ordinary',
        kind: 'ordinary',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ data: 'Alice <alice@example.org>', instructions: 'Extract name and email', schema: { type: 'object', properties: { name: { type: 'string' }, email: { type: 'string' } }, required: ['name', 'email'], additionalProperties: false } }),
        preparedAnswers: [jsonAnswer(anthropicMsgReply([{ type: 'tool_use', id: 'tu_1', name: 'extract', input: { name: 'Alice', email: 'alice@example.org' } }], 'tool_use', { input_tokens: 55, output_tokens: 20, cache_creation_input_tokens: 30 }))],
      },
      {
        name: 'openai_chunked_stream',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ data: 'Item Widget-9 qty 3', instructions: 'Extract item', schema: { type: 'object', properties: { item: { type: 'string' }, qty: { type: 'number' } }, required: ['item', 'qty'], additionalProperties: false } }),
        preparedAnswers: [chunkedJsonAnswer(openaiChatReply('{"item":"Widget-9","qty":3}'), 4, false)],
      },
      {
        name: 'openai_stream_drop_midway',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ data: 'Item Widget-9', instructions: 'Extract item', schema: { type: 'object', properties: { item: { type: 'string' } }, required: ['item'], additionalProperties: false } }),
        preparedAnswers: [
          chunkedJsonAnswer(openaiChatReply('{"item":"Widget-9"}'), 4, true),
        ],
      },
      {
        name: 'openai_429_rate_limit',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ data: 'x', instructions: 'Extract', schema: { type: 'object', properties: { a: { type: 'string' } } } }),
        preparedAnswers: [
          jsonAnswer({ error: { message: 'Rate limit reached', type: 'rate_limit_error' } }, 429, [['retry-after', '1']]),
          jsonAnswer({ error: { message: 'Rate limit reached', type: 'rate_limit_error' } }, 429, [['retry-after', '1']]),
        ],
      },
      {
        name: 'anthropic_500_error',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ data: 'x', instructions: 'Extract', schema: { type: 'object', properties: { a: { type: 'string' } } } }),
        preparedAnswers: [
          jsonAnswer({ type: 'error', error: { type: 'api_error', message: 'Internal server error' } }, 500),
          jsonAnswer({ type: 'error', error: { type: 'api_error', message: 'Internal server error' } }, 500),
        ],
      },
      {
        name: 'anthropic_refusal',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ data: 'unsafe request', instructions: 'Extract', schema: { type: 'object', properties: { a: { type: 'string' } } } }),
        preparedAnswers: [jsonAnswer(anthropicMsgReply([{ type: 'text', text: 'Cannot comply' }], 'refusal', { input_tokens: 12, output_tokens: 4 }, { stop_details: { category: 'bio' } }))],
      },
      {
        name: 'openai_truncated_max_tokens',
        kind: 'vendor error',
        llmHandle: openaiHandle('gpt-4o-mini', { maxTokens: 16 }),
        inputs: JSON.stringify({ data: 'long doc', instructions: 'Extract', schema: { type: 'object', properties: { summary: { type: 'string' } }, required: ['summary'], additionalProperties: false } }),
        preparedAnswers: [jsonAnswer(openaiChatReply('{"summary":"cut off', 'length', { prompt_tokens: 25, completion_tokens: 16 }))],
      },
      {
        name: 'openai_cancelled_mid_flight',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        abortAfterRequest: 1,
        inputs: JSON.stringify({ data: 'x', instructions: 'Extract', schema: { type: 'object', properties: { a: { type: 'string' } } } }),
        preparedAnswers: [jsonAnswer({ error: { message: 'Temporary failure' } }, 500)],
      },
      {
        name: 'kf_tier_failover_429_to_anthropic',
        kind: 'ordinary',
        llmHandle: kfTierHandle,
        tierConfig: { resolved: kfTierResolved },
        inputs: JSON.stringify({ data: 'Order 7', instructions: 'Extract order', schema: { type: 'object', properties: { id: { type: 'number' } }, required: ['id'], additionalProperties: false } }),
        preparedAnswers: [
          jsonAnswer({ error: { message: 'Too many requests' } }, 429),
          jsonAnswer({ error: { message: 'Too many requests' } }, 429),
          jsonAnswer(anthropicMsgReply([{ type: 'tool_use', id: 'tu_fb', name: 'extract', input: { id: 7 } }], 'tool_use', { input_tokens: 30, output_tokens: 10 })),
        ],
      },
      // ── A12b: Azure OpenAI ──
      {
        name: 'azure_openai_ordinary',
        kind: 'ordinary',
        llmHandle: azureHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(openaiChatReply('{"id":"INV-9","total":42}', 'stop', { prompt_tokens: 35, completion_tokens: 12 }))],
      },
      {
        name: 'azure_openai_429',
        kind: 'vendor error',
        llmHandle: azureHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
        ],
      },
      {
        name: 'azure_openai_500',
        kind: 'vendor error',
        llmHandle: azureHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ error: { message: 'server error' } }, 500),
          jsonAnswer({ error: { message: 'server error' } }, 500),
        ],
      },
      {
        name: 'azure_openai_truncated',
        kind: 'vendor error',
        llmHandle: azureHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(openaiChatReply('{"id":"INV', 'length', { prompt_tokens: 20, completion_tokens: 10 }))],
      },
      {
        name: 'azure_openai_refused',
        kind: 'vendor error',
        llmHandle: azureHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(openaiChatReply(null, 'content_filter', { prompt_tokens: 20, completion_tokens: 0 }))],
      },
      // ── A12b: OpenAI Responses API (gpt-5.2) ──
      {
        name: 'openai_responses_ordinary',
        kind: 'ordinary',
        llmHandle: openaiHandle('gpt-5.2'),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(openaiChatReply('{"id":"INV-9","total":42}', 'stop', { prompt_tokens: 32, completion_tokens: 14 }))],
      },
      {
        name: 'openai_responses_429',
        kind: 'vendor error',
        llmHandle: openaiHandle('gpt-5.2'),
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
        ],
      },
      {
        name: 'openai_responses_500',
        kind: 'vendor error',
        llmHandle: openaiHandle('gpt-5.2'),
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ error: { message: 'server error' } }, 500),
          jsonAnswer({ error: { message: 'server error' } }, 500),
        ],
      },
      {
        name: 'openai_responses_truncated',
        kind: 'vendor error',
        llmHandle: openaiHandle('gpt-5.2'),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(openaiChatReply('{"id":"INV', 'length', { prompt_tokens: 22, completion_tokens: 12 }))],
      },
      {
        name: 'openai_responses_refused',
        kind: 'vendor error',
        llmHandle: openaiHandle('gpt-5.2'),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(openaiChatReply(null, 'content_filter', { prompt_tokens: 22, completion_tokens: 0 }))],
      },
      // ── A12b: Gemini ──
      {
        name: 'gemini_ordinary',
        kind: 'ordinary',
        llmHandle: geminiHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(geminiReply([{ text: '{"id":"INV-9","total":42}' }], 'STOP', { promptTokenCount: 28, candidatesTokenCount: 11, thoughtsTokenCount: 5 }))],
      },
      {
        name: 'gemini_429',
        kind: 'vendor error',
        llmHandle: geminiHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer({ error: { code: 429, message: 'RESOURCE_EXHAUSTED', status: 'RESOURCE_EXHAUSTED' } }, 429)],
      },
      {
        name: 'gemini_500',
        kind: 'vendor error',
        llmHandle: geminiHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer({ error: { code: 500, message: 'INTERNAL', status: 'INTERNAL' } }, 500)],
      },
      {
        name: 'gemini_truncated',
        kind: 'vendor error',
        llmHandle: geminiHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(geminiReply([], 'MAX_TOKENS', { promptTokenCount: 20, candidatesTokenCount: 16 }))],
      },
      {
        name: 'gemini_refused',
        kind: 'vendor error',
        llmHandle: geminiHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(geminiReply([], 'SAFETY', { promptTokenCount: 20, candidatesTokenCount: 0 }))],
      },
      // ── A12b: Vertex AI (signed JWT + OAuth2) ──
      {
        name: 'vertex_ai_ordinary',
        kind: 'ordinary',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer(geminiReply([{ text: '{"id":"INV-9","total":42}' }], 'STOP', { promptTokenCount: 26, candidatesTokenCount: 10 })),
        ],
      },
      {
        name: 'vertex_ai_429',
        kind: 'vendor error',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer({ error: { code: 429, message: 'Quota exceeded', status: 'RESOURCE_EXHAUSTED' } }, 429),
        ],
      },
      {
        name: 'vertex_ai_500',
        kind: 'vendor error',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer({ error: { code: 500, message: 'Internal error', status: 'INTERNAL' } }, 500),
        ],
      },
      {
        name: 'vertex_ai_truncated',
        kind: 'vendor error',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer(geminiReply([], 'MAX_TOKENS', { promptTokenCount: 20, candidatesTokenCount: 16 })),
        ],
      },
      {
        name: 'vertex_ai_refused',
        kind: 'vendor error',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer(geminiReply([], 'SAFETY', { promptTokenCount: 20, candidatesTokenCount: 0 })),
        ],
      },
      // ── A12b: Mistral ──
      {
        name: 'mistral_ordinary',
        kind: 'ordinary',
        llmHandle: mistralHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(mistralReply({ role: 'assistant', content: '', tool_calls: [{ id: 'tc_m_ext', type: 'function', function: { name: 'extract', arguments: '{"id":"INV-9","total":42}' } }] }, 'tool_calls'))],
      },
      {
        name: 'mistral_429',
        kind: 'vendor error',
        llmHandle: mistralHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ message: 'Rate limit exceeded' }, 429),
          jsonAnswer({ message: 'Rate limit exceeded' }, 429),
        ],
      },
      {
        name: 'mistral_500',
        kind: 'vendor error',
        llmHandle: mistralHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ message: 'Internal server error' }, 500),
          jsonAnswer({ message: 'Internal server error' }, 500),
        ],
      },
      {
        name: 'mistral_truncated',
        kind: 'vendor error',
        llmHandle: mistralHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(mistralReply({ role: 'assistant', content: '{"id":"INV' }, 'length', { prompt_tokens: 20, completion_tokens: 12, total_tokens: 32 }))],
      },
      {
        name: 'mistral_refused',
        kind: 'vendor error',
        llmHandle: mistralHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(mistralReply({ role: 'assistant', content: '' }, 'content_filter', { prompt_tokens: 20, completion_tokens: 0, total_tokens: 20 }))],
      },
      // ── A12b: Ollama ──
      {
        name: 'ollama_ordinary',
        kind: 'ordinary',
        llmHandle: ollamaHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(ollamaReply({ role: 'assistant', content: '{"id":"INV-9","total":42}' }))],
      },
      {
        name: 'ollama_429',
        kind: 'vendor error',
        llmHandle: ollamaHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer({ error: 'too many requests' }, 429)],
      },
      {
        name: 'ollama_500',
        kind: 'vendor error',
        llmHandle: ollamaHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer({ error: 'model crashed' }, 500)],
      },
      {
        name: 'ollama_truncated',
        kind: 'vendor error',
        llmHandle: ollamaHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(ollamaReply({ role: 'assistant', content: '{"id":"INV' }, 'length', 18, 12))],
      },
      {
        name: 'ollama_empty_response',
        kind: 'vendor error',
        llmHandle: ollamaHandle(),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(ollamaReply({ role: 'assistant', content: '' }, 'stop', 18, 0))],
      },
      // ── A12b: AWS Bedrock (SigV4 signed) ──
      {
        name: 'bedrock_ordinary',
        kind: 'ordinary',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(bedrockReply([{ toolUse: { toolUseId: 'tu_br_1', name: 'extract', input: { id: 'INV-9', total: 42 } } }], 'tool_use'))],
      },
      {
        name: 'bedrock_429',
        kind: 'vendor error',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ message: 'Too many requests' }, 429, [['x-amzn-errortype', 'ThrottlingException']]),
          jsonAnswer({ message: 'Too many requests' }, 429, [['x-amzn-errortype', 'ThrottlingException']]),
        ],
      },
      {
        name: 'bedrock_500',
        kind: 'vendor error',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [
          jsonAnswer({ message: 'Internal error' }, 500, [['x-amzn-errortype', 'InternalServerException']]),
          jsonAnswer({ message: 'Internal error' }, 500, [['x-amzn-errortype', 'InternalServerException']]),
        ],
      },
      {
        name: 'bedrock_truncated',
        kind: 'vendor error',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(bedrockReply([{ text: 'partial' }], 'max_tokens', { inputTokens: 20, outputTokens: 16 }))],
      },
      {
        name: 'bedrock_refused',
        kind: 'vendor error',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(bedrockReply([], 'guardrail_intervened', { inputTokens: 20, outputTokens: 0 }))],
      },
      // ── A12b: strict-schema.ts & model-params.ts ──
      {
        name: 'openai_strict_optional_restore',
        kind: 'ordinary',
        llmHandle: openaiHandle('gpt-4o-mini'),
        inputs: JSON.stringify({
          data: 'Alice',
          instructions: 'Extract name and optional nickname',
          schema: {
            type: 'object',
            $defs: { tag: { type: 'object', properties: { label: { type: 'string' } }, required: ['label'], additionalProperties: false } },
            properties: {
              name: { type: 'string' },
              nickname: { type: 'string' },
              meta: { anyOf: [{ $ref: '#/$defs/tag' }, { type: 'null' }] },
            },
            required: ['name'],
            additionalProperties: false,
          },
        }),
        preparedAnswers: [jsonAnswer(openaiChatReply('{"name":"Alice","nickname":null,"meta":null}', 'stop', { prompt_tokens: 40, completion_tokens: 12 }))],
      },
      {
        name: 'openai_strict_fallback_non_expressible',
        kind: 'ordinary',
        llmHandle: openaiHandle('gpt-4o-mini'),
        inputs: JSON.stringify({
          data: 'Item A',
          instructions: 'Extract with open object',
          schema: { type: 'object', properties: { name: { type: 'string' } }, additionalProperties: true },
        }),
        preparedAnswers: [jsonAnswer(openaiChatReply('{"name":"Item A","extra":1}', 'stop', { prompt_tokens: 30, completion_tokens: 10 }))],
      },
      {
        name: 'azure_restricted_strict_strips_constraints',
        kind: 'ordinary',
        llmHandle: azureHandle('gpt-4o-mini'),
        inputs: JSON.stringify({
          data: 'Code AB12 count 5',
          instructions: 'Extract code and count',
          schema: {
            type: 'object',
            properties: {
              code: { type: 'string', minLength: 2, maxLength: 10 },
              count: { type: 'integer', minimum: 1, maximum: 100 },
            },
            required: ['code', 'count'],
            additionalProperties: false,
          },
        }),
        preparedAnswers: [jsonAnswer(openaiChatReply('{"code":"AB12","count":5}', 'stop', { prompt_tokens: 34, completion_tokens: 10 }))],
      },
      {
        name: 'anthropic_claude55_rejects_forced_tool_choice',
        kind: 'ordinary',
        llmHandle: anthropicHandle('claude-sonnet-5-5'),
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(anthropicMsgReply([{ type: 'tool_use', id: 'tu_55', name: 'extract', input: { id: 'INV-9', total: 42 } }], 'tool_use', { input_tokens: 40, output_tokens: 15 }))],
      },
      {
        name: 'bedrock_claude_opus45_effort_and_signed',
        kind: 'ordinary',
        llmHandle: bedrockHandle('anthropic.claude-opus-4-5-20251101-v1:0'),
        volatile: BEDROCK_VOLATILE,
        inputs: simpleExtractInputs,
        preparedAnswers: [jsonAnswer(bedrockReply([{ toolUse: { toolUseId: 'tu_op45', name: 'extract', input: { id: 'INV-9', total: 42 } } }], 'tool_use', { inputTokens: 32, outputTokens: 14 }))],
      },
    ],

    'core.llm-router': [
      {
        name: 'openai_ordinary',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ inputText: 'My invoice was charged twice', categories: [{ name: 'billing', description: 'Billing issues' }, { name: 'support', description: 'General help' }] }),
        preparedAnswers: [jsonAnswer(openaiChatReply('{"category":"billing","confidence":0.95}'))],
      },
      {
        name: 'anthropic_ordinary',
        kind: 'ordinary',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ inputText: 'How do I reset password?', categories: [{ name: 'billing', description: 'Billing' }, { name: 'auth', description: 'Login and auth' }] }),
        preparedAnswers: [jsonAnswer(anthropicMsgReply([{ type: 'text', text: '{"category":"auth","confidence":0.9}' }]))],
      },
      {
        name: 'openai_chunked_stream',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ inputText: 'Need a refund', categories: [{ name: 'billing', description: 'Billing' }, { name: 'tech', description: 'Technical' }] }),
        preparedAnswers: [chunkedJsonAnswer(openaiChatReply('{"category":"billing","confidence":0.88}'), 3, false)],
      },
      {
        name: 'openai_stream_drop_midway',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ inputText: 'Need help', categories: [{ name: 'a', description: 'A' }, { name: 'b', description: 'B' }] }),
        preparedAnswers: [
          chunkedJsonAnswer(openaiChatReply('{"category":"a"}'), 3, true),
        ],
      },
      {
        name: 'openai_429',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ inputText: 'x', categories: [{ name: 'a', description: 'A' }, { name: 'b', description: 'B' }] }),
        preparedAnswers: [
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
        ],
      },
      {
        name: 'anthropic_500',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ inputText: 'x', categories: [{ name: 'a', description: 'A' }, { name: 'b', description: 'B' }] }),
        preparedAnswers: [
          jsonAnswer({ type: 'error', error: { type: 'api_error', message: 'boom' } }, 500),
          jsonAnswer({ type: 'error', error: { type: 'api_error', message: 'boom' } }, 500),
        ],
      },
      {
        name: 'anthropic_refusal',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ inputText: 'x', categories: [{ name: 'a', description: 'A' }, { name: 'b', description: 'B' }] }),
        preparedAnswers: [jsonAnswer(anthropicMsgReply([], 'refusal', { input_tokens: 10, output_tokens: 0 }, { stop_details: { category: 'other' } }))],
      },
      {
        name: 'openai_truncated',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ inputText: 'x', categories: [{ name: 'a', description: 'A' }, { name: 'b', description: 'B' }] }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply('{"cat', 'length', { prompt_tokens: 15, completion_tokens: 5 })),
          jsonAnswer(openaiChatReply('{"cat', 'length', { prompt_tokens: 18, completion_tokens: 5 })),
        ],
      },
      {
        name: 'openai_cancelled',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        abortAfterRequest: 1,
        inputs: JSON.stringify({ inputText: 'x', categories: [{ name: 'a', description: 'A' }, { name: 'b', description: 'B' }] }),
        preparedAnswers: [jsonAnswer({ error: { message: 'err' } }, 500)],
      },
    ],

    'core.embedding': [
      {
        name: 'openai_single',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'hello world', openaiCredential: UUID.openai, dimensions: 4 }),
        preparedAnswers: [jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [0.1, 0.2, 0.3, 0.4] }], usage: { prompt_tokens: 2, total_tokens: 2 } })],
      },
      {
        name: 'cohere_query',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'cohere', model: 'embed-english-v3.0', text: 'find docs', cohereCredential: UUID.cohere, inputType: 'search_query' }),
        preparedAnswers: [jsonAnswer({ id: 'emb-1', embeddings: [[0.5, 0.25, -0.25, 0.75]], meta: { billed_units: { input_tokens: 3 } } })],
      },
      {
        name: 'ollama_ordinary',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'ollama', model: 'nomic-embed-text', text: 'local embed', ollamaConnection: UUID.ollama }),
        preparedAnswers: [jsonAnswer({ model: 'nomic-embed-text', embedding: [0.2, 0.4, 0.6, 0.8], prompt_eval_count: 4 })],
      },
      {
        name: 'openai_chunked_stream',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'streamed', openaiCredential: UUID.openai }),
        preparedAnswers: [chunkedJsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [0.1, 0.2, 0.3, 0.4] }], usage: { prompt_tokens: 2, total_tokens: 2 } }, 3, false)],
      },
      {
        name: 'openai_stream_drop_midway',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'drop', openaiCredential: UUID.openai }),
        preparedAnswers: [chunkedJsonAnswer({ data: [{ embedding: [0.1] }] }, 3, true)],
      },
      {
        name: 'openai_429',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'rate', openaiCredential: UUID.openai }),
        preparedAnswers: [jsonAnswer({ error: { message: 'rate limit' } }, 429)],
      },
      {
        name: 'openai_500',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'boom', openaiCredential: UUID.openai }),
        preparedAnswers: [jsonAnswer({ error: { message: 'server error' } }, 500)],
      },
      {
        name: 'openai_cancelled',
        kind: 'vendor error',
        abortBeforeRun: true,
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'cancel', openaiCredential: UUID.openai }),
        preparedAnswers: [],
      },
      {
        name: 'missing_cred',
        kind: 'sign-in',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: 'x', openaiCredential: UUID.missing }),
        preparedAnswers: [],
      },
      // ── A12b: multi-text & over-batch-limit ──
      {
        name: 'openai_multi_text',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: JSON.stringify(['alpha', 'beta', 'gamma']), openaiCredential: UUID.openai }),
        preparedAnswers: [jsonAnswer({
          object: 'list',
          model: 'text-embedding-3-small',
          data: [
            { object: 'embedding', index: 0, embedding: [1, 0] },
            { object: 'embedding', index: 1, embedding: [0, 1] },
            { object: 'embedding', index: 2, embedding: [0.5, 0.5] },
          ],
          usage: { prompt_tokens: 6, total_tokens: 6 },
        })],
      },
      {
        name: 'cohere_multi_text',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'cohere', model: 'embed-english-v3.0', text: JSON.stringify(['one', 'two', 'three']), cohereCredential: UUID.cohere }),
        preparedAnswers: [jsonAnswer({
          id: 'emb-m1',
          embeddings: [[1, 0], [0, 1], [0.5, 0.5]],
          meta: { billed_units: { input_tokens: 6 } },
        })],
      },
      {
        name: 'ollama_multi_text',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'ollama', model: 'nomic-embed-text', text: JSON.stringify(['first', 'second']), ollamaConnection: UUID.ollama }),
        preparedAnswers: [
          jsonAnswer({ model: 'nomic-embed-text', embedding: [0.1, 0.9] }),
          jsonAnswer({ model: 'nomic-embed-text', embedding: [0.9, 0.1] }),
        ],
      },
      {
        name: 'cohere_over_batch_limit_100',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'cohere', model: 'embed-english-v3.0', text: JSON.stringify(Array.from({ length: 100 }, (_, i) => `doc-${i}`)), cohereCredential: UUID.cohere }),
        preparedAnswers: [
          jsonAnswer({ id: 'emb-b1', embeddings: Array.from({ length: 96 }, (_, i) => [i / 100, 1]), meta: { billed_units: { input_tokens: 96 } } }),
          jsonAnswer({ id: 'emb-b2', embeddings: Array.from({ length: 4 }, (_, i) => [(96 + i) / 100, 1]), meta: { billed_units: { input_tokens: 4 } } }),
        ],
      },
      {
        name: 'openai_over_batch_limit_2050',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: JSON.stringify(Array.from({ length: 2050 }, (_, i) => `t${i}`)), openaiCredential: UUID.openai }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: Array.from({ length: 2048 }, (_, i) => ({ object: 'embedding', index: i, embedding: [i, 0] })), usage: { prompt_tokens: 2048, total_tokens: 2048 } }),
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: Array.from({ length: 2 }, (_, i) => ({ object: 'embedding', index: i, embedding: [2048 + i, 0] })), usage: { prompt_tokens: 2, total_tokens: 2 } }),
        ],
      },
      {
        name: 'empty_list_zero_cost',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: '[]', openaiCredential: UUID.openai }),
        preparedAnswers: [],
      },
      {
        name: 'list_with_empty_item_error',
        kind: 'odd input',
        inputs: JSON.stringify({ provider: 'openai', model: 'text-embedding-3-small', text: '["ok",""]', openaiCredential: UUID.openai }),
        preparedAnswers: [],
      },
    ],

    'kineticflux.memory': [
      {
        name: 'retrieve_empty',
        kind: 'ordinary',
        conversationStore: { conversationId: 'conv-1', window: { conversationId: 'conv-1', summary: null, summarizedThroughSeq: 0, messages: [], hasMore: false } },
        inputs: JSON.stringify({ mode: 'RETRIEVE', sessionId: 'sess-1', n: 10, tokenCap: 4000 }),
      },
      {
        name: 'retrieve_with_summary_and_history',
        kind: 'ordinary',
        conversationStore: {
          conversationId: 'conv-1',
          window: {
            conversationId: 'conv-1',
            summary: 'User asked about billing.',
            summarizedThroughSeq: 2,
            messages: [
              { seq: 3, role: 'USER', senderName: 'Alice', senderPrincipalId: 'u1', text: 'Where is my invoice?', contentBlocks: null },
              { seq: 4, role: 'ASSISTANT', senderName: null, senderPrincipalId: null, text: 'I emailed INV-42.', contentBlocks: null },
            ],
            hasMore: true,
          },
        },
        inputs: JSON.stringify({ mode: 'RETRIEVE', sessionId: 'sess-1', n: 10, tokenCap: 4000 }),
      },
      {
        name: 'store_append_turns',
        kind: 'ordinary',
        conversationStore: {
          conversationId: 'conv-1',
          nextSeq: 5,
          window: { conversationId: 'conv-1', summary: null, summarizedThroughSeq: 0, messages: [], hasMore: false },
        },
        inputs: JSON.stringify({ mode: 'STORE', sessionId: 'sess-1', userText: 'Thanks!', assistantText: 'You are welcome!', senderName: 'Alice', channelKind: 'SLACK' }),
      },
      {
        name: 'store_with_summarizer_llm',
        kind: 'ordinary',
        summarizerLlmHandle: openaiHandle(),
        conversationStore: {
          conversationId: 'conv-1',
          summary: 'Prior summary.',
          summarizedThroughSeq: 2,
          nextSeq: 9,
          allMessages: Array.from({ length: 6 }, (_, i) => ({
            seq: 3 + i,
            role: i % 2 === 0 ? 'USER' : 'ASSISTANT',
            senderName: i % 2 === 0 ? 'Alice' : null,
            senderPrincipalId: null,
            text: `Turn ${i + 1}: ` + 'x'.repeat(20),
            contentBlocks: null,
          })),
        },
        inputs: JSON.stringify({ mode: 'STORE', sessionId: 'sess-1', n: 4, tokenCap: 100, userText: 'Summarize now', assistantText: 'Done summarizing.' }),
        preparedAnswers: [jsonAnswer(openaiChatReply('Updated rolling summary.', 'stop', { prompt_tokens: 90, completion_tokens: 15 }))],
      },
      {
        name: 'missing_conversation_store',
        kind: 'odd input',
        inputs: JSON.stringify({ mode: 'RETRIEVE', sessionId: 'sess-1' }),
      },
    ],

    'core.rag': [
      {
        name: 'openai_inmemory_ordinary',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        seedVectors: [{ id: 'd1', text: 'Refunds take 5 business days.', embedding: [1, 0, 0, 0], metadata: { source: 'policy' } }],
        inputs: JSON.stringify({ query: 'How long do refunds take?', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory', topK: 2 }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [1, 0, 0, 0] }], usage: { prompt_tokens: 6, total_tokens: 6 } }),
          jsonAnswer(openaiChatReply('Refunds take 5 business days [1].', 'stop', { prompt_tokens: 45, completion_tokens: 9 })),
        ],
      },
      {
        name: 'cohere_anthropic_custom_prompt_no_context_warn',
        kind: 'ordinary',
        llmHandle: anthropicHandle(),
        seedVectors: [{ id: 'd2', text: 'Support hours are 9-5.', embedding: [0, 1, 0, 0], metadata: { source: 'faq' } }],
        inputs: JSON.stringify({ query: 'When is support open?', embeddingProvider: 'cohere', embeddingModel: 'embed-english-v3.0', embeddingCohereCredential: UUID.cohere, vectorProvider: 'inMemory', systemPromptTemplate: 'Answer briefly.' }),
        preparedAnswers: [
          jsonAnswer({ id: 'e2', embeddings: [[0, 1, 0, 0]], meta: { billed_units: { input_tokens: 5 } } }),
          jsonAnswer(anthropicMsgReply([{ type: 'text', text: '9-5 weekdays.' }], 'end_turn', { input_tokens: 30, output_tokens: 5 })),
        ],
      },
      {
        name: 'openai_chunked_stream',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        seedVectors: [{ id: 'd1', text: 'Docs line.', embedding: [1, 0, 0, 0], metadata: {} }],
        inputs: JSON.stringify({ query: 'Docs?', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory' }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [1, 0, 0, 0] }], usage: { prompt_tokens: 2, total_tokens: 2 } }),
          chunkedJsonAnswer(openaiChatReply('From docs [1].'), 3, false),
        ],
      },
      {
        name: 'openai_embed_429',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ query: 'q', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory' }),
        preparedAnswers: [jsonAnswer({ error: { message: 'rate limit' } }, 429)],
      },
      {
        name: 'openai_llm_stream_drop_midway',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        seedVectors: [{ id: 'd1', text: 'Doc.', embedding: [1, 0, 0, 0], metadata: {} }],
        inputs: JSON.stringify({ query: 'q', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory' }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [1, 0, 0, 0] }], usage: { prompt_tokens: 2, total_tokens: 2 } }),
          chunkedJsonAnswer(openaiChatReply('Answer cut mid stream'), 3, true),
        ],
      },
      {
        name: 'anthropic_refusal',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        seedVectors: [{ id: 'd1', text: 'Doc.', embedding: [1, 0, 0, 0], metadata: {} }],
        inputs: JSON.stringify({ query: 'q', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory' }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [1, 0, 0, 0] }], usage: { prompt_tokens: 2, total_tokens: 2 } }),
          jsonAnswer(anthropicMsgReply([], 'refusal', { input_tokens: 15, output_tokens: 0 }, { stop_details: { category: 'other' } })),
        ],
      },
      {
        name: 'openai_truncated',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        seedVectors: [{ id: 'd1', text: 'Doc.', embedding: [1, 0, 0, 0], metadata: {} }],
        inputs: JSON.stringify({ query: 'q', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory' }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [1, 0, 0, 0] }], usage: { prompt_tokens: 2, total_tokens: 2 } }),
          jsonAnswer(openaiChatReply('cut off', 'length', { prompt_tokens: 10, completion_tokens: 4 })),
        ],
      },
      {
        name: 'openai_cancelled_after_embed',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        abortAfterRequest: 1,
        inputs: JSON.stringify({ query: 'q', embeddingProvider: 'openai', embeddingModel: 'text-embedding-3-small', embeddingOpenaiCredential: UUID.openai, vectorProvider: 'inMemory' }),
        preparedAnswers: [
          jsonAnswer({ object: 'list', model: 'text-embedding-3-small', data: [{ object: 'embedding', index: 0, embedding: [1, 0, 0, 0] }], usage: { prompt_tokens: 2, total_tokens: 2 } }),
        ],
      },
    ],

    'core.speech-to-text': [
      {
        name: 'openai_whisper_ordinary',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'whisper-1', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, openaiCredential: UUID.openai, language: 'en' }),
        preparedAnswers: [jsonAnswer({ text: 'Hello from recorded audio.', language: 'en', duration: 0.25 })],
      },
      {
        name: 'deepgram_ordinary',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'deepgram', model: 'nova-2', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, deepgramCredential: UUID.deepgram, language: 'en' }),
        preparedAnswers: [jsonAnswer({ metadata: { duration: 0.25 }, results: { channels: [{ detected_language: 'en', alternatives: [{ transcript: 'Deepgram transcript.' }] }] } })],
      },
      {
        name: 'openai_chunked_stream',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'whisper-1', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, openaiCredential: UUID.openai }),
        preparedAnswers: [chunkedJsonAnswer({ text: 'Chunked transcript.', language: 'en', duration: 0.25 }, 3, false)],
      },
      {
        name: 'openai_stream_drop_midway',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'whisper-1', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, openaiCredential: UUID.openai }),
        preparedAnswers: [chunkedJsonAnswer({ text: 'Partial' }, 3, true)],
      },
      {
        name: 'openai_429',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'whisper-1', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, openaiCredential: UUID.openai }),
        preparedAnswers: [jsonAnswer({ error: { message: 'rate limit' } }, 429)],
      },
      {
        name: 'deepgram_500',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'deepgram', model: 'nova-2', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, deepgramCredential: UUID.deepgram }),
        preparedAnswers: [jsonAnswer({ err_msg: 'server error' }, 500)],
      },
      {
        name: 'openai_cancelled',
        kind: 'vendor error',
        abortBeforeRun: true,
        inputs: JSON.stringify({ provider: 'openai', model: 'whisper-1', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, openaiCredential: UUID.openai }),
      },
      {
        name: 'wrong_cred',
        kind: 'sign-in',
        inputs: JSON.stringify({ provider: 'openai', model: 'whisper-1', file: { handleType: 'file', bytes: tinyWavBuf.toString('base64'), filename: 'sample.wav', mimeType: 'audio/wav', sizeBytes: tinyWavBuf.length }, openaiCredential: UUID.wrong }),
      },
    ],

    'core.text-to-speech': [
      {
        name: 'openai_mp3_ordinary',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'tts-1', voice: 'alloy', text: 'Hello world!', format: 'mp3', openaiCredential: UUID.openai, speed: 1.0 }),
        preparedAnswers: [bytesAnswer(fakeMp3Buf, 'audio/mpeg')],
      },
      {
        name: 'elevenlabs_ordinary',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'elevenlabs', model: 'eleven_monolingual_v1', voice: 'voice-rec-1', text: 'Hello from ElevenLabs.', format: 'mp3', elevenlabsCredential: UUID.elevenlabs }),
        preparedAnswers: [bytesAnswer(fakeMp3Buf, 'audio/mpeg')],
      },
      {
        name: 'openai_chunked_audio',
        kind: 'ordinary',
        inputs: JSON.stringify({ provider: 'openai', model: 'tts-1', voice: 'alloy', text: 'Streamed audio', format: 'mp3', openaiCredential: UUID.openai }),
        preparedAnswers: [bytesAnswer(fakeMp3Buf, 'audio/mpeg', 200, 4, false)],
      },
      {
        name: 'openai_audio_drop_midway',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'tts-1', voice: 'alloy', text: 'Broken stream', format: 'mp3', openaiCredential: UUID.openai }),
        preparedAnswers: [bytesAnswer(fakeMp3Buf, 'audio/mpeg', 200, 4, true)],
      },
      {
        name: 'openai_429',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'openai', model: 'tts-1', voice: 'alloy', text: 'Limit', format: 'mp3', openaiCredential: UUID.openai }),
        preparedAnswers: [jsonAnswer({ error: { message: 'rate limit' } }, 429)],
      },
      {
        name: 'elevenlabs_500',
        kind: 'vendor error',
        inputs: JSON.stringify({ provider: 'elevenlabs', model: 'eleven_monolingual_v1', voice: 'voice-rec-1', text: 'Fail', format: 'mp3', elevenlabsCredential: UUID.elevenlabs }),
        preparedAnswers: [jsonAnswer({ detail: 'internal error' }, 500)],
      },
      {
        name: 'openai_cancelled',
        kind: 'vendor error',
        abortBeforeRun: true,
        inputs: JSON.stringify({ provider: 'openai', model: 'tts-1', voice: 'alloy', text: 'Cancel', format: 'mp3', openaiCredential: UUID.openai }),
      },
      {
        name: 'wrong_cred',
        kind: 'sign-in',
        inputs: JSON.stringify({ provider: 'openai', model: 'tts-1', voice: 'alloy', text: 'Bad auth', format: 'mp3', openaiCredential: UUID.wrong }),
      },
    ],

    'core.image-resize': [
      {
        name: 'png_to_png_4x3',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'in.png', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 4, height: 3, format: 'png', fit: 'cover' }),
      },
      {
        name: 'png_to_jpeg_q80',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'in.png', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 4, height: 4, format: 'jpeg', fit: 'cover', quality: 80 }),
      },
      {
        name: 'png_to_webp_contain',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'in.png', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 6, height: 4, format: 'webp', fit: 'contain', quality: 75 }),
      },
      {
        name: 'base64_data_input',
        kind: 'ordinary',
        inputs: JSON.stringify({ data: tinyPngBuf.toString('base64'), width: 4, height: 3, format: 'png' }),
      },
      {
        name: 'corrupt_image_bytes',
        kind: 'odd input',
        inputs: JSON.stringify({ data: Buffer.from('not-a-valid-image').toString('base64'), width: 4, height: 3, format: 'png' }),
      },
      {
        name: 'missing_file_and_data',
        kind: 'odd input',
        inputs: JSON.stringify({ width: 4, height: 3, format: 'png' }),
      },
      // ── A12b: AVIF, all 5 fits, EXIF, alpha→JPEG, animated GIF, 1-side, upscale, pixel limit, filenames ──
      {
        name: 'avif_output',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'in.png', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 8, height: 6, format: 'avif', quality: 60 }),
      },
      ...['cover', 'contain', 'fill', 'inside', 'outside'].map((fit) => ({
        name: `fit_${fit}`,
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: rect12x6Png.toString('base64'), filename: 'rect.png', mimeType: 'image/png', sizeBytes: rect12x6Png.length }, width: 6, height: 6, format: 'png', fit }),
      })),
      {
        name: 'exif_rotated_photo',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: exifRotJpeg.toString('base64'), filename: 'phone.jpg', mimeType: 'image/jpeg', sizeBytes: exifRotJpeg.length }, width: 4, format: 'jpeg', quality: 85 }),
      },
      {
        name: 'transparent_png_to_jpeg',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: transparentPng.toString('base64'), filename: 'alpha.png', mimeType: 'image/png', sizeBytes: transparentPng.length }, width: 8, height: 6, format: 'jpeg', quality: 80 }),
      },
      {
        name: 'animated_gif',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: animGifBuf.toString('base64'), filename: 'anim.gif', mimeType: 'image/gif', sizeBytes: animGifBuf.length }, width: 4, height: 3, format: 'png' }),
      },
      {
        name: 'one_side_width_only',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: rect12x6Png.toString('base64'), filename: 'rect.png', mimeType: 'image/png', sizeBytes: rect12x6Png.length }, width: 4, format: 'png' }),
      },
      {
        name: 'one_side_height_only',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: rect12x6Png.toString('base64'), filename: 'rect.png', mimeType: 'image/png', sizeBytes: rect12x6Png.length }, height: 3, format: 'png' }),
      },
      {
        name: 'enlarge_upscale',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: small4x3Png.toString('base64'), filename: 'small.png', mimeType: 'image/png', sizeBytes: small4x3Png.length }, width: 12, height: 9, format: 'png' }),
      },
      {
        name: 'over_pixel_limit',
        kind: 'odd input',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tall10x1000Png.toString('base64'), filename: 'tall.png', mimeType: 'image/png', sizeBytes: tall10x1000Png.length }, width: 10000, format: 'png' }),
      },
      {
        name: 'filename_upper_ext_to_webp',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'photo.JPG', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 4, height: 3, format: 'webp' }),
      },
      {
        name: 'filename_double_ext_to_png',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'archive.tar.gz', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 4, height: 3, format: 'png' }),
      },
      {
        name: 'filename_no_ext_to_jpeg',
        kind: 'ordinary',
        inputs: JSON.stringify({ file: { handleType: 'file', bytes: tinyPngBuf.toString('base64'), filename: 'noext', mimeType: 'image/png', sizeBytes: tinyPngBuf.length }, width: 4, height: 3, format: 'jpeg' }),
      },
    ],

    'kineticflux.http_request_tool': [
      {
        name: 'build_get_tool',
        kind: 'ordinary',
        inputs: JSON.stringify(weatherToolSpec.inputs),
      },
      {
        name: 'invalid_empty_name',
        kind: 'odd input',
        inputs: JSON.stringify({ ...weatherToolSpec.inputs, toolName: '' }),
      },
    ],

    'kineticflux.agent': [
      {
        name: 'openai_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'What is the weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply(null, 'tool_calls', { prompt_tokens: 50, completion_tokens: 20 }, [{ id: 'call_1', type: 'function', function: { name: 'get_weather', arguments: '{}' } }])),
          jsonAnswer({ city: 'Berlin', tempC: 18, sky: 'clear' }),
          jsonAnswer(openaiChatReply('It is 18C and clear in Berlin.', 'stop', { prompt_tokens: 80, completion_tokens: 12 })),
        ],
      },
      {
        name: 'anthropic_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: anthropicHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather now?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(anthropicMsgReply([{ type: 'tool_use', id: 'toolu_1', name: 'get_weather', input: {} }], 'tool_use', { input_tokens: 60, output_tokens: 18, cache_creation_input_tokens: 40 })),
          jsonAnswer({ city: 'Paris', tempC: 21, sky: 'sunny' }),
          jsonAnswer(anthropicMsgReply([{ type: 'text', text: 'Paris is 21C and sunny.' }], 'end_turn', { input_tokens: 35, output_tokens: 10, cache_read_input_tokens: 40 })),
        ],
      },
      {
        name: 'openai_tool_500_recovered',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather now?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply(null, 'tool_calls', { prompt_tokens: 45, completion_tokens: 15 }, [{ id: 'call_err', type: 'function', function: { name: 'get_weather', arguments: '{}' } }])),
          jsonAnswer({ error: 'upstream down' }, 500),
          jsonAnswer(openaiChatReply('Weather service is temporarily unavailable.', 'stop', { prompt_tokens: 75, completion_tokens: 9 })),
        ],
      },
      {
        name: 'openai_chunked_stream',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ input: 'Say hi', maxIterations: 3, addCurrentDateTool: false }),
        preparedAnswers: [chunkedJsonAnswer(openaiChatReply('Hi there!', 'stop', { prompt_tokens: 12, completion_tokens: 4 }), 3, false)],
      },
      {
        name: 'openai_stream_drop_midway',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ input: 'Say hi', maxIterations: 3, addCurrentDateTool: false }),
        preparedAnswers: [
          chunkedJsonAnswer(openaiChatReply('Hi there!'), 3, true),
        ],
      },
      {
        name: 'openai_429',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ input: 'Say hi', maxIterations: 3, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
          jsonAnswer({ error: { message: 'rate limit' } }, 429),
        ],
      },
      {
        name: 'anthropic_500',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ input: 'Say hi', maxIterations: 3, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer({ type: 'error', error: { type: 'api_error', message: 'internal error' } }, 500),
          jsonAnswer({ type: 'error', error: { type: 'api_error', message: 'internal error' } }, 500),
        ],
      },
      {
        name: 'anthropic_refusal',
        kind: 'vendor error',
        llmHandle: anthropicHandle(),
        inputs: JSON.stringify({ input: 'Refuse me', maxIterations: 3, addCurrentDateTool: false }),
        preparedAnswers: [jsonAnswer(anthropicMsgReply([], 'refusal', { input_tokens: 18, output_tokens: 0 }, { stop_details: { category: 'bio' } }))],
      },
      {
        name: 'openai_truncated',
        kind: 'ordinary',
        llmHandle: openaiHandle(),
        inputs: JSON.stringify({ input: 'Long answer', maxIterations: 3, addCurrentDateTool: false }),
        preparedAnswers: [jsonAnswer(openaiChatReply('truncated output', 'length', { prompt_tokens: 20, completion_tokens: 16 }))],
      },
      {
        name: 'openai_max_iterations_partial_usage',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Loop forever', maxIterations: 1, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply(null, 'tool_calls', { prompt_tokens: 40, completion_tokens: 15 }, [{ id: 'call_loop', type: 'function', function: { name: 'get_weather', arguments: '{}' } }])),
          jsonAnswer({ city: 'Oslo', tempC: 5 }),
        ],
      },
      {
        name: 'openai_cancelled_after_round1',
        kind: 'vendor error',
        llmHandle: openaiHandle(),
        toolHandles: [weatherToolSpec],
        abortAfterRequest: 2,
        inputs: JSON.stringify({ input: 'Weather now?', maxIterations: 4, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply(null, 'tool_calls', { prompt_tokens: 42, completion_tokens: 14 }, [{ id: 'call_c', type: 'function', function: { name: 'get_weather', arguments: '{}' } }])),
          jsonAnswer({ city: 'Tokyo', tempC: 22 }),
        ],
      },
      // ── A12b: 7 additional clients (1-tool 2 rounds + multi-tool in 1 turn) ──
      {
        name: 'azure_openai_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: azureHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply(null, 'tool_calls', { prompt_tokens: 45, completion_tokens: 18 }, [{ id: 'call_az1', type: 'function', function: { name: 'get_weather', arguments: '{}' } }])),
          jsonAnswer({ tempC: 17 }),
          jsonAnswer(openaiChatReply('It is 17C.', 'stop', { prompt_tokens: 70, completion_tokens: 8 })),
        ],
      },
      {
        name: 'azure_openai_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: azureHandle(),
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiChatReply(null, 'tool_calls', { prompt_tokens: 55, completion_tokens: 24 }, [
            { id: 'call_az_w', type: 'function', function: { name: 'get_weather', arguments: '{}' } },
            { id: 'call_az_t', type: 'function', function: { name: 'get_time', arguments: '{}' } },
          ])),
          jsonAnswer({ tempC: 17 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(openaiChatReply('17C at 12:00Z.', 'stop', { prompt_tokens: 85, completion_tokens: 10 })),
        ],
      },
      {
        name: 'openai_responses_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: openaiHandle('gpt-5.2'),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiResponsesReply([{ id: 'fc_1', type: 'function_call', call_id: 'call_r1', name: 'get_weather', arguments: '{}' }], 'completed', { input_tokens: 48, output_tokens: 16 })),
          jsonAnswer({ tempC: 19 }),
          jsonAnswer(openaiResponsesReply([{ id: 'msg_1', type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'It is 19C.', annotations: [] }] }], 'completed', { input_tokens: 72, output_tokens: 9 })),
        ],
      },
      {
        name: 'openai_responses_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: openaiHandle('gpt-5.2'),
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(openaiResponsesReply([
            { id: 'fc_w', type: 'function_call', call_id: 'call_rw', name: 'get_weather', arguments: '{}' },
            { id: 'fc_t', type: 'function_call', call_id: 'call_rt', name: 'get_time', arguments: '{}' },
          ], 'completed', { input_tokens: 58, output_tokens: 22 })),
          jsonAnswer({ tempC: 19 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(openaiResponsesReply([{ id: 'msg_2', type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: '19C at 12:00Z.', annotations: [] }] }], 'completed', { input_tokens: 88, output_tokens: 11 })),
        ],
      },
      {
        name: 'gemini_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: geminiHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(geminiReply([{ functionCall: { name: 'get_weather', args: {} } }], 'STOP', { promptTokenCount: 40, candidatesTokenCount: 10 })),
          jsonAnswer({ tempC: 20 }),
          jsonAnswer(geminiReply([{ text: 'It is 20C.' }], 'STOP', { promptTokenCount: 65, candidatesTokenCount: 7 })),
        ],
      },
      {
        name: 'gemini_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: geminiHandle(),
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(geminiReply([
            { functionCall: { name: 'get_weather', args: {} } },
            { functionCall: { name: 'get_time', args: {} } },
          ], 'STOP', { promptTokenCount: 52, candidatesTokenCount: 16 })),
          jsonAnswer({ tempC: 20 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(geminiReply([{ text: '20C at 12:00Z.' }], 'STOP', { promptTokenCount: 80, candidatesTokenCount: 9 })),
        ],
      },
      {
        name: 'vertex_ai_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer(geminiReply([{ functionCall: { name: 'get_weather', args: {} } }], 'STOP', { promptTokenCount: 40, candidatesTokenCount: 10 })),
          jsonAnswer({ tempC: 21 }),
          jsonAnswer(geminiReply([{ text: 'It is 21C.' }], 'STOP', { promptTokenCount: 65, candidatesTokenCount: 7 })),
        ],
      },
      {
        name: 'vertex_ai_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: vertexHandle(),
        volatile: VERTEX_VOLATILE,
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          oauthTokenReply(),
          jsonAnswer(geminiReply([
            { functionCall: { name: 'get_weather', args: {} } },
            { functionCall: { name: 'get_time', args: {} } },
          ], 'STOP', { promptTokenCount: 52, candidatesTokenCount: 16 })),
          jsonAnswer({ tempC: 21 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(geminiReply([{ text: '21C at 12:00Z.' }], 'STOP', { promptTokenCount: 80, candidatesTokenCount: 9 })),
        ],
      },
      {
        name: 'mistral_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: mistralHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(mistralReply({ role: 'assistant', content: '', tool_calls: [{ id: 'tc_m1', type: 'function', function: { name: 'get_weather', arguments: '{}' } }] }, 'tool_calls', { prompt_tokens: 44, completion_tokens: 14, total_tokens: 58 })),
          jsonAnswer({ tempC: 16 }),
          jsonAnswer(mistralReply({ role: 'assistant', content: 'It is 16C.' }, 'stop', { prompt_tokens: 68, completion_tokens: 8, total_tokens: 76 })),
        ],
      },
      {
        name: 'mistral_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: mistralHandle(),
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(mistralReply({
            role: 'assistant',
            content: '',
            tool_calls: [
              { id: 'tc_mw', type: 'function', function: { name: 'get_weather', arguments: '{}' } },
              { id: 'tc_mt', type: 'function', function: { name: 'get_time', arguments: '{}' } },
            ],
          }, 'tool_calls', { prompt_tokens: 56, completion_tokens: 20, total_tokens: 76 })),
          jsonAnswer({ tempC: 16 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(mistralReply({ role: 'assistant', content: '16C at 12:00Z.' }, 'stop', { prompt_tokens: 84, completion_tokens: 10, total_tokens: 94 })),
        ],
      },
      {
        name: 'ollama_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: ollamaHandle(),
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(ollamaReply({ role: 'assistant', content: '', tool_calls: [{ function: { name: 'get_weather', arguments: {} } }] }, 'tool_calls', 35, 12)),
          jsonAnswer({ tempC: 14 }),
          jsonAnswer(ollamaReply({ role: 'assistant', content: 'It is 14C.' }, 'stop', 55, 7)),
        ],
      },
      {
        name: 'ollama_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: ollamaHandle(),
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(ollamaReply({
            role: 'assistant',
            content: '',
            tool_calls: [
              { function: { name: 'get_weather', arguments: {} } },
              { function: { name: 'get_time', arguments: {} } },
            ],
          }, 'tool_calls', 44, 18)),
          jsonAnswer({ tempC: 14 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(ollamaReply({ role: 'assistant', content: '14C at 12:00Z.' }, 'stop', 70, 9)),
        ],
      },
      {
        name: 'bedrock_tool_two_rounds',
        kind: 'ordinary',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        toolHandles: [weatherToolSpec],
        inputs: JSON.stringify({ input: 'Weather?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(bedrockReply([{ toolUse: { toolUseId: 'tu_bw1', name: 'get_weather', input: {} } }], 'tool_use', { inputTokens: 46, outputTokens: 16 })),
          jsonAnswer({ tempC: 23 }),
          jsonAnswer(bedrockReply([{ text: 'It is 23C.' }], 'end_turn', { inputTokens: 70, outputTokens: 8 })),
        ],
      },
      {
        name: 'bedrock_multi_tool_one_turn',
        kind: 'ordinary',
        llmHandle: bedrockHandle(),
        volatile: BEDROCK_VOLATILE,
        toolHandles: [weatherToolSpec, timeToolSpec],
        inputs: JSON.stringify({ input: 'Weather and time?', maxIterations: 5, addCurrentDateTool: false }),
        preparedAnswers: [
          jsonAnswer(bedrockReply([
            { toolUse: { toolUseId: 'tu_bw', name: 'get_weather', input: {} } },
            { toolUse: { toolUseId: 'tu_bt', name: 'get_time', input: {} } },
          ], 'tool_use', { inputTokens: 58, outputTokens: 22 })),
          jsonAnswer({ tempC: 23 }),
          jsonAnswer({ utc: '12:00Z' }),
          jsonAnswer(bedrockReply([{ text: '23C at 12:00Z.' }], 'end_turn', { inputTokens: 88, outputTokens: 10 })),
        ],
      },
    ],
  };

  rmSync(opts.outDir, { recursive: true, force: true });
  mkdirSync(opts.outDir, { recursive: true });

  const componentIds = Object.keys(SUITES).filter((id) => !opts.only || opts.only.test(id));
  let totalCases = 0;
  let totalReqs = 0;
  let ordinaryOk = 0;
  for (const compId of componentIds) {
    const Step = byId.get(compId);
    if (!Step) throw new Error(`Component not found: ${compId}`);
    const manifest = engineMod.manifestOf(Step);
    const cases = [];
    for (const spec of SUITES[compId]) {
      const c = await executeCase(compId, spec);
      totalCases += 1;
      totalReqs += c.requests.length;
      if (c.kind === 'ordinary' && c.outcome.status === 'ok') ordinaryOk += 1;
      cases.push(c);
    }
    const doc = {
      formatVersion: 1,
      runnerCommit: RUNNER_COMMIT,
      group: 'core',
      component: compId,
      version: Step.version,
      kind: String(Step.kind ?? 'ACTION'),
      repeatSafety: String(Step.repeatSafety ?? manifest?.repeatSafety ?? 'unknown'),
      cases,
    };
    writeFileSync(path.join(opts.outDir, `${compId}.json`), sanitizePemPlaceholders(JSON.stringify(doc, null, 2) + '\n'));
  }

  await closeHooks();
  console.log(`RECORDED_CORE files=${componentIds.length} cases=${totalCases} requests=${totalReqs} ordinaryOk=${ordinaryOk} sha256=${sha256Dir(opts.outDir)}`);
  if (opts.selfTest) {
    runSelfTest(opts.outDir, Object.keys(SUITES));
  }
}

main().catch(async (err) => {
  await closeHooks().catch(() => {});
  console.error(err);
  process.exit(1);
});
