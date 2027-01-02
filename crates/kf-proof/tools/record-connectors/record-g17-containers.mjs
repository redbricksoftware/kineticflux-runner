#!/usr/bin/env node
/**
 * A9 Part 2: Real-server container recorder for G17 (`kf-server-recording-v1`).
 * Records stateBefore -> inputs -> output/error -> stateAfter (no wire bytes).
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record-g17-containers.mjs --vendor <redis-streams|sftp> [--runner-commit 805aa64]
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { assertNoMachineLeaks, installHooks } from './hooks.mjs';
import {
  getClosedLoopbackPort,
  inspectState,
  LDAP_BASE_DN,
  LDAP_BIND_DN,
  LDAP_CERT_DIR,
  LDAP_PASS,
  LDAP_PORT,
  MONGO_DB,
  MONGO_PASS,
  MONGO_PORT,
  MONGO_USER,
  REDIS_PASS,
  REDIS_PORT,
  RMQ_PASS,
  RMQ_PORT,
  RMQ_USER,
  seedState,
  SFTP_PASS,
  SFTP_PORT,
  SFTP_USER,
  startAmqpOversizedHeaderProxy,
  startDropMidwayProxy,
  startHangProxy,
  startOversizedReplyProxy,
  startServer,
  startTlsFaultProxy,
  stopServer,
} from './g17-servers.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(HERE, '../../recordings/g17');
const PUBLIC_HOST = 'g17-server.test';
const PRIVATE_HOST = 'private-behind-public.test';
const FILE_HANDLE_MAX_BYTES = 50 * 1024 * 1024;

function parseArgs(argv) {
  let vendor = null;
  let runnerCommit = '805aa64';
  let skipLifecycle = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--vendor') vendor = argv[++i];
    else if (argv[i] === '--runner-commit') runnerCommit = argv[++i];
    else if (argv[i] === '--skip-lifecycle') skipLifecycle = true;
  }
  if (!vendor) throw new Error('--vendor <redis-streams|sftp|rabbitmq|mongodb|ldap> is required');
  return { vendor, runnerCommit, skipLifecycle };
}

function encodeOutputValue(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return Buffer.from(value).toString('base64');
  if (Array.isArray(value)) return value.map(encodeOutputValue);
  if (value && typeof value === 'object') {
    if (value.handleType === 'file' && (Buffer.isBuffer(value.bytes) || value.bytes instanceof Uint8Array)) {
      return { ...value, bytes: Buffer.from(value.bytes).toString('base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      out[k] = encodeOutputValue(v);
    }
    return out;
  }
  return value;
}

function decodeFileHandles(value) {
  if (Array.isArray(value)) return value.map(decodeFileHandles);
  if (value && typeof value === 'object') {
    if (value.handleType === 'file' && typeof value.bytes === 'string') {
      return { ...value, bytes: Buffer.from(value.bytes, 'base64') };
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = decodeFileHandles(v);
    return out;
  }
  return value;
}

function normalizeDynamicText(str, replacements) {
  let out = String(str ?? '');
  for (const [needle, repl] of replacements) {
    if (needle && out.includes(needle)) out = out.replaceAll(needle, repl);
  }
  return out;
}

function formatError(err, runner, replacements) {
  const isVal = err instanceof runner.EngineValidationError;
  const retryable = typeof err?.retryable === 'boolean' ? err.retryable : false;
  const retryAfterMs = typeof err?.retryAfterMs === 'number' ? err.retryAfterMs : null;
  const zodFirstPath = isVal && Array.isArray(err.issues) && err.issues.length > 0 ? err.issues[0].path : null;
  return {
    type: err?.constructor?.name || err?.name || 'Error',
    code: typeof err?.code === 'string' ? err.code : null,
    message: normalizeDynamicText(err?.message ?? String(err), replacements),
    retryable,
    retryAfterMs,
    zodFirstPath,
  };
}

async function runCase(Step, runner, { vendor, name, kind, inputs, connection, serializedConnection, seed, abortAfterMs, dynamicReplacements = [] }) {
  await seedState(vendor, seed ?? {});
  const stateBefore = await inspectState(vendor);

  const manifest = runner.manifestOf(Step);
  const inputsText = JSON.stringify(inputs);
  const withDefaults = manifest ? runner.applyDefaultInputs(decodeFileHandles(JSON.parse(inputsText)), manifest) : decodeFileHandles(JSON.parse(inputsText));

  const controller = new AbortController();
  const abortTimer = typeof abortAfterMs === 'number'
    ? setTimeout(() => controller.abort(new DOMException('Aborted by recorder', 'AbortError')), abortAfterMs)
    : null;

  const cleanups = [];
  let outcome;
  try {
    const parsedIn = Step.inputSchema.safeParse(withDefaults);
    if (!parsedIn.success) {
      throw new runner.EngineValidationError(
        'v1',
        'input',
        parsedIn.error.issues.map((issue) => ({ path: issue.path, message: issue.message })),
      );
    }
    const safety = runner.resolveRepeatSafety(Step.repeatSafety, withDefaults);
    const scope = new runner.EffectScope('v1', safety);
    const ctx = {
      inputs: withDefaults,
      vertexId: 'v1',
      organizationId: 'org-rec',
      flowRunId: 'run-rec',
      actorUserId: 'user-rec',
      signal: controller.signal,
      connectorInstanceResolver: () => Promise.resolve(connection),
      budget: { assertCanProceed: () => Promise.resolve() },
      rateLimit: { consume: () => Promise.resolve({ allowed: true }) },
      recordConnectorApiCall: () => {},
      recordLlmUsage: () => {},
      emit: () => {},
      emitContentBlock: () => {},
      trackApiCall: () => {},
      registerCleanup: (fn) => cleanups.push(fn),
      registerRunDisposer: () => {},
      logger: { debug() {}, info() {}, warn() {}, error() {} },
      log: { debug() {}, info() {}, warn() {}, error() {} },
    };
    const built = await Promise.race([
      scope.run(async () => {
        const res = await new Step().build(ctx);
        const parsedOut = Step.outputSchema.safeParse(res);
        if (!parsedOut.success) {
          throw new runner.EngineValidationError(
            'v1',
            'output',
            parsedOut.error.issues.map((issue) => ({ path: issue.path, message: issue.message })),
          );
        }
        return res;
      }),
      new Promise((_, rej) => setTimeout(() => rej(new Error(`Recorder case timeout (25s): ${Step.vendor}.${Step.componentName}::${name}`)), 25_000).unref?.()),
    ]);
    outcome = { status: 'ok', output: JSON.stringify(encodeOutputValue(built)) };
  } catch (err) {
    outcome = { status: 'error', error: formatError(err, runner, dynamicReplacements) };
  } finally {
    if (abortTimer) clearTimeout(abortTimer);
    for (const fn of cleanups.reverse()) {
      try { await fn(); } catch { /* ignore */ }
    }
  }

  if (kind === 'good' && outcome.status !== 'ok') {
    throw new Error(`[GOOD CASE FAILED] ${Step.vendor}.${Step.componentName}::${name}: ${outcome.error.type}: ${outcome.error.message}`);
  }

  const stateAfter = await inspectState(vendor);
  return {
    name,
    kind,
    stateBefore,
    inputs: inputsText,
    connection: serializedConnection ?? connection,
    outcome,
    stateAfter,
  };
}

function writeStepFile(runnerCommit, vendor, componentId, Step, cases) {
  const doc = {
    formatVersion: 1,
    format: 'kf-server-recording-v1',
    runnerCommit,
    group: 'g17',
    vendor,
    component: componentId,
    version: Step.version,
    kind: String(Step.kind).toUpperCase(),
    repeatSafety: typeof Step.repeatSafety === 'function' ? 'dynamic' : String(Step.repeatSafety ?? 'read-only'),
    cases,
  };
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const serialized = `${JSON.stringify(doc, null, 2)}\n`;
  assertNoMachineLeaks(componentId, serialized, doc);
  fs.writeFileSync(path.join(OUT_DIR, `${componentId}.json`), serialized, 'utf8');
}

async function recordRedisStreams(runner, runnerCommit) {
  process.env.KINETICFLUX_ALLOW_INSECURE_REDIS_STREAMS = '1';
  const baseSeed = {
    streams: {
      s1: [
        { id: '1700000000001-0', fields: { k: 'v1' } },
        { id: '1700000000002-0', fields: { k: 'v2' } },
      ],
    },
  };
  const ci = '11111111-1111-4111-8111-111111111111';
  const goodConn = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: REDIS_PORT, password: REDIS_PASS, db: 0, ssl: false } };
  const badPassConn = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: REDIS_PORT, password: 'wrong_password', db: 0, ssl: false } };
  const privConn = { authType: 'REDIS_CONNECTION', creds: { host: PRIVATE_HOST, port: REDIS_PORT, password: REDIS_PASS, db: 0, ssl: false } };

  const closedPort = await getClosedLoopbackPort();
  const awayConn = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: closedPort, password: REDIS_PASS, db: 0, ssl: false } };
  const awaySer = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: '$CLOSED_PORT', password: REDIS_PASS, db: 0, ssl: false } };

  const dropProxy = await startDropMidwayProxy(REDIS_PORT, 2);
  const hangProxy = await startHangProxy(REDIS_PORT, 1);
  const bigProxy = await startOversizedReplyProxy(Buffer.from(`+${'a'.repeat(70_000)}\r\n`, 'utf8'));
  const dropConn = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: dropProxy.port, password: REDIS_PASS, db: 0, ssl: false } };
  const dropSer = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: '$FAULT_PROXY_PORT', password: REDIS_PASS, db: 0, ssl: false } };
  const hangConn = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: hangProxy.port, password: REDIS_PASS, db: 0, ssl: false } };
  const hangSer = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: '$HANG_PROXY_PORT', password: REDIS_PASS, db: 0, ssl: false } };
  const bigConn = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: bigProxy.port, password: REDIS_PASS, db: 0, ssl: false } };
  const bigSer = { authType: 'REDIS_CONNECTION', creds: { host: PUBLIC_HOST, port: '$OVERSIZED_PROXY_PORT', password: REDIS_PASS, db: 0, ssl: false } };

  const dyn = [
    [String(closedPort), '$CLOSED_PORT'],
    [String(dropProxy.port), '$FAULT_PROXY_PORT'],
    [String(hangProxy.port), '$HANG_PROXY_PORT'],
    [String(bigProxy.port), '$OVERSIZED_PROXY_PORT'],
  ];

  const run = (comp, caseDef) => runCase(runner.byId.get(comp), runner, { vendor: 'redis-streams', dynamicReplacements: dyn, ...caseDef });
  try {
    // 1. redis-stream-add
    {
      const comp = 'redis-streams.redis-stream-add';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_add_explicit_id', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', fields: { k: 'v3' }, id: '1700000000003-0' }, connection: goodConn }),
        await run(comp, { name: 'good_add_with_maxlen', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', fields: { k: 'v3' }, maxLen: 2, id: '1700000000003-0' }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', fields: { k: 'v3' }, id: '1700000000003-0' }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', fields: { k: 'v3' }, id: '1700000000003-0' }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', fields: { k: 'v3' }, id: '1700000000003-0' }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', fields: { k: 'v3' }, id: '1700000000003-0' }, connection: privConn }),
      ];
      writeStepFile(runnerCommit, 'redis-streams', comp, Step, cases);
    }

    // 2. redis-stream-range
    {
      const comp = 'redis-streams.redis-stream-range';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_full_range', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+' }, connection: goodConn }),
        await run(comp, { name: 'good_bounded_count', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+', count: 1 }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+' }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+' }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+' }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'answer_larger_than_limit', kind: 'answer larger than the limit', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+' }, connection: bigConn, serializedConnection: bigSer }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', start: '-', end: '+' }, connection: privConn }),
      ];
      writeStepFile(runnerCommit, 'redis-streams', comp, Step, cases);
    }

    // 3. redis-stream-read (the only redis-streams action that honors ctx.signal)
    {
      const comp = 'redis-streams.redis-stream-read';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_read_after_first', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, streams: 's1', ids: '1700000000001-0', count: 10, blockMs: 0 }, connection: goodConn }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, streams: 's1', ids: '$', count: 10, blockMs: 5000 }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 150 }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, streams: 's1', ids: '0-0' }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, streams: 's1', ids: '0-0' }, connection: privConn }),
      ];
      writeStepFile(runnerCommit, 'redis-streams', comp, Step, cases);
    }

    // 4. redis-stream-length
    {
      const comp = 'redis-streams.redis-stream-length';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_existing_stream', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1' }, connection: goodConn }),
        await run(comp, { name: 'good_missing_stream', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 'missing' }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1' }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1' }, connection: privConn }),
      ];
      writeStepFile(runnerCommit, 'redis-streams', comp, Step, cases);
    }

    // 5. redis-stream-info
    {
      const comp = 'redis-streams.redis-stream-info';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_stream_info', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1' }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1' }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1' }, connection: privConn }),
      ];
      writeStepFile(runnerCommit, 'redis-streams', comp, Step, cases);
    }

    // 6. redis-stream-trim
    {
      const comp = 'redis-streams.redis-stream-trim';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_trim_exact', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', maxLen: 1, approximate: false }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', maxLen: 1, approximate: false }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, stream: 's1', maxLen: 1, approximate: false }, connection: privConn }),
      ];
      writeStepFile(runnerCommit, 'redis-streams', comp, Step, cases);
    }
  } finally {
    await dropProxy.close();
    await hangProxy.close();
    await bigProxy.close();
  }
  console.log('G17_REDIS_RECORDED_OK: 6 files');
}

async function recordSftp(runner, runnerCommit, info) {
  process.env.NODE_ENV = 'production';
  const ci = '11111111-1111-4111-8111-111111111111';
  const fp = info.hostKeyFingerprint;
  const fpSer = '$SERVER_HOST_KEY_FINGERPRINT';
  const baseSeed = {
    dirs: ['sub'],
    files: [
      { path: 'hello.txt', content: 'hello sftp!' },
      { path: 'sub/nested.csv', content: 'a,b\n1,2\n' },
    ],
  };
  const bigSeed = {
    files: [{ path: 'too-big.bin', sparseSize: FILE_HANDLE_MAX_BYTES + 1 }],
  };

  const goodConn = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: SFTP_PORT, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fp } };
  const goodSer = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: SFTP_PORT, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fpSer } };
  const badPassConn = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: SFTP_PORT, username: SFTP_USER, authMode: 'password', password: 'wrong_password', hostKeyFingerprint: fp } };
  const badPassSer = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: SFTP_PORT, username: SFTP_USER, authMode: 'password', password: 'wrong_password', hostKeyFingerprint: fpSer } };
  const privConn = { authType: 'SFTP', creds: { host: PRIVATE_HOST, port: SFTP_PORT, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fp } };
  const privSer = { authType: 'SFTP', creds: { host: PRIVATE_HOST, port: SFTP_PORT, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fpSer } };

  const closedPort = await getClosedLoopbackPort();
  const awayConn = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: closedPort, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fp } };
  const awaySer = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: '$CLOSED_PORT', username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fpSer } };

  const dropProxy = await startDropMidwayProxy(SFTP_PORT, 3);
  const hangProxy = await startHangProxy(SFTP_PORT, 2);
  const dropConn = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: dropProxy.port, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fp } };
  const dropSer = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: '$FAULT_PROXY_PORT', username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fpSer } };
  const hangConn = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: hangProxy.port, username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fp } };
  const hangSer = { authType: 'SFTP', creds: { host: PUBLIC_HOST, port: '$HANG_PROXY_PORT', username: SFTP_USER, authMode: 'password', password: SFTP_PASS, hostKeyFingerprint: fpSer } };

  const sampleFile = {
    handleType: 'file',
    bytes: Buffer.from('uploaded payload', 'utf8').toString('base64'),
    filename: 'new.txt',
    mimeType: 'text/plain',
    sizeBytes: 16,
  };

  const dyn = [
    [fp, fpSer],
    [String(closedPort), '$CLOSED_PORT'],
    [String(dropProxy.port), '$FAULT_PROXY_PORT'],
    [String(hangProxy.port), '$HANG_PROXY_PORT'],
  ];

  const run = (comp, caseDef) => runCase(runner.byId.get(comp), runner, { vendor: 'sftp', dynamicReplacements: dyn, ...caseDef });
  try {
    // 1. sftp_upload
    {
      const comp = 'sftp.sftp_upload';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_upload_new', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'new.txt', overwrite: true }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'upload_no_overwrite_existing', kind: 'already exists (overwrite=false)', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'hello.txt', overwrite: false }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'new.txt', overwrite: true }, connection: badPassConn, serializedConnection: badPassSer }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'new.txt', overwrite: true }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'new.txt', overwrite: true }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'new.txt', overwrite: true }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 250 }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, file: sampleFile, directory: '/upload', fileName: 'new.txt', overwrite: true }, connection: privConn, serializedConnection: privSer }),
      ];
      writeStepFile(runnerCommit, 'sftp', comp, Step, cases);
    }

    // 2. sftp_download
    {
      const comp = 'sftp.sftp_download';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_download', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt' }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'good_download_mime_override', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt', mimeTypeOverride: 'text/csv' }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt' }, connection: badPassConn, serializedConnection: badPassSer }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt' }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt' }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'answer_larger_than_limit', kind: 'answer larger than the limit', seed: bigSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/too-big.bin' }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt' }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 250 }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt' }, connection: privConn, serializedConnection: privSer }),
      ];
      writeStepFile(runnerCommit, 'sftp', comp, Step, cases);
    }

    // 3. sftp_list
    {
      const comp = 'sftp.sftp_list';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_list_all', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload' }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'good_list_pattern', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload', pattern: '*.txt' }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload' }, connection: badPassConn, serializedConnection: badPassSer }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload' }, connection: privConn, serializedConnection: privSer }),
      ];
      writeStepFile(runnerCommit, 'sftp', comp, Step, cases);
    }

    // 4. sftp_delete
    {
      const comp = 'sftp.sftp_delete';
      const Step = runner.byId.get(comp);
      const cases = [
        await run(comp, { name: 'good_delete_file', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt', recursive: false }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'good_delete_dir_recursive', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/sub', recursive: true }, connection: goodConn, serializedConnection: goodSer }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt', recursive: false }, connection: badPassConn, serializedConnection: badPassSer }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, remotePath: '/upload/hello.txt', recursive: false }, connection: privConn, serializedConnection: privSer }),
      ];
      writeStepFile(runnerCommit, 'sftp', comp, Step, cases);
    }
  } finally {
    await dropProxy.close();
    await hangProxy.close();
  }
  console.log('G17_SFTP_RECORDED_OK: 4 files');
}

async function recordRabbitMq(runner, runnerCommit) {
  const ci = '11111111-1111-4111-8111-111111111111';
  const baseSeed = {
    exchanges: [{ name: 'ex-1', type: 'direct', durable: true }],
    queues: [{ name: 'q-1', durable: true }],
    bindings: [{ queue: 'q-1', exchange: 'ex-1', routingKey: 'rk' }],
    messages: [{ queue: 'q-1', body: JSON.stringify({ n: 1 }) }],
  };
  const emptySeed = { exchanges: [], queues: [], bindings: [], messages: [] };

  const goodConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: RMQ_PORT, username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const badPassConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: RMQ_PORT, username: RMQ_USER, password: 'wrong_password', vhost: '/', ssl: false } };
  const privConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PRIVATE_HOST, port: RMQ_PORT, username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };

  const closedPort = await getClosedLoopbackPort();
  const awayConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: closedPort, username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const awaySer = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: '$CLOSED_PORT', username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };

  const dropProxy = await startDropMidwayProxy(RMQ_PORT, 3);
  const hangProxy = await startHangProxy(RMQ_PORT, 2);
  const bigProxy = await startAmqpOversizedHeaderProxy(RMQ_PORT);
  const dropConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: dropProxy.port, username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const dropSer = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: '$FAULT_PROXY_PORT', username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const hangConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: hangProxy.port, username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const hangSer = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: '$HANG_PROXY_PORT', username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const bigConn = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: bigProxy.port, username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };
  const bigSer = { authType: 'RABBITMQ_USERPASS', creds: { host: PUBLIC_HOST, port: '$OVERSIZED_PROXY_PORT', username: RMQ_USER, password: RMQ_PASS, vhost: '/', ssl: false } };

  const dyn = [
    [String(closedPort), '$CLOSED_PORT'],
    [String(dropProxy.port), '$FAULT_PROXY_PORT'],
    [String(hangProxy.port), '$HANG_PROXY_PORT'],
    [String(bigProxy.port), '$OVERSIZED_PROXY_PORT'],
  ];
  const run = (comp, caseDef) => runCase(runner.byId.get(comp), runner, { vendor: 'rabbitmq', dynamicReplacements: dyn, ...caseDef });
  try {
    // 1. assert-exchange
    {
      const comp = 'rabbitmq.rabbitmq-assert-exchange';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'rabbitmq', comp, Step, [
        await run(comp, { name: 'good_assert_exchange', kind: 'good', seed: emptySeed, inputs: { connectorInstanceId: ci, exchange: 'ex-new', type: 'topic', durable: true, autoDelete: false }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: emptySeed, inputs: { connectorInstanceId: ci, exchange: 'ex-new', type: 'direct' }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: emptySeed, inputs: { connectorInstanceId: ci, exchange: 'ex-new', type: 'direct' }, connection: privConn }),
      ]);
    }
    // 2. assert-queue
    {
      const comp = 'rabbitmq.rabbitmq-assert-queue';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'rabbitmq', comp, Step, [
        await run(comp, { name: 'good_assert_queue', kind: 'good', seed: emptySeed, inputs: { connectorInstanceId: ci, queue: 'q-new', durable: true, autoDelete: false, exclusive: false }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: emptySeed, inputs: { connectorInstanceId: ci, queue: 'q-new' }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: emptySeed, inputs: { connectorInstanceId: ci, queue: 'q-new' }, connection: privConn }),
      ]);
    }
    // 3. bind-queue
    {
      const comp = 'rabbitmq.rabbitmq-bind-queue';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'rabbitmq', comp, Step, [
        await run(comp, { name: 'good_bind_queue', kind: 'good', seed: { exchanges: [{ name: 'ex-1', type: 'direct' }], queues: [{ name: 'q-1' }] }, inputs: { connectorInstanceId: ci, queue: 'q-1', exchange: 'ex-1', routingKey: 'events' }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', exchange: 'ex-1', routingKey: 'events' }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', exchange: 'ex-1', routingKey: 'events' }, connection: privConn }),
      ]);
    }
    // 4. publish
    {
      const comp = 'rabbitmq.rabbitmq-publish';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'rabbitmq', comp, Step, [
        await run(comp, { name: 'good_publish', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, exchange: 'ex-1', routingKey: 'rk', message: '{"hello":"rmq"}', contentType: 'application/json', persistent: true, failWhenUnroutable: true }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, exchange: 'ex-1', routingKey: 'rk', message: '{}' }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, exchange: 'ex-1', routingKey: 'rk', message: '{}' }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, exchange: 'ex-1', routingKey: 'rk', message: '{}' }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, exchange: 'ex-1', routingKey: 'rk', message: '{}' }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 200 }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, exchange: 'ex-1', routingKey: 'rk', message: '{}' }, connection: privConn }),
      ]);
    }
    // 5. get-messages
    {
      const comp = 'rabbitmq.rabbitmq-get-messages';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'rabbitmq', comp, Step, [
        await run(comp, { name: 'good_get_message', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'answer_larger_than_limit', kind: 'answer larger than the limit', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: bigConn, serializedConnection: bigSer }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 200 }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', count: 1 }, connection: privConn }),
      ]);
    }
    // 6. purge-queue
    {
      const comp = 'rabbitmq.rabbitmq-purge-queue';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'rabbitmq', comp, Step, [
        await run(comp, { name: 'good_purge_queue', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', confirmPurge: true }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', confirmPurge: true }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, queue: 'q-1', confirmPurge: true }, connection: privConn }),
      ]);
    }
  } finally {
    await dropProxy.close();
    await hangProxy.close();
    await bigProxy.close();
  }
  console.log('G17_RABBITMQ_RECORDED_OK: 6 files');
}

async function recordMongoDb(runner, runnerCommit) {
  const ci = '11111111-1111-4111-8111-111111111111';
  const baseSeed = {
    items: [
      { _id: 'doc-1', name: 'Alice', score: 10 },
      { _id: 'doc-2', name: 'Bob', score: 20 },
    ],
  };
  const uri = (host, port, pass = MONGO_PASS) =>
    `mongodb://${MONGO_USER}:${pass}@${host}:${port}/${MONGO_DB}?authSource=admin&directConnection=true`;

  const goodConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, MONGO_PORT) } };
  const badPassConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, MONGO_PORT, 'wrong_password') } };
  const privConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PRIVATE_HOST, MONGO_PORT) } };

  const closedPort = await getClosedLoopbackPort();
  const awayConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, closedPort) } };
  const awaySer = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, '$CLOSED_PORT') } };

  const dropProxy = await startDropMidwayProxy(MONGO_PORT, 2);
  const hangProxy = await startHangProxy(MONGO_PORT, 0, (chunk) => chunk.includes(Buffer.from('items\0')));
  // 16-byte MongoDB wire header claiming messageLength=307200 (> MAX_HANDSHAKE_REPLY 256 KiB), OP_MSG=2013
  const bigHeader = Buffer.alloc(16);
  bigHeader.writeInt32LE(307_200, 0);
  bigHeader.writeInt32LE(1, 4);
  bigHeader.writeInt32LE(1, 8);
  bigHeader.writeInt32LE(2013, 12);
  const bigProxy = await startOversizedReplyProxy(bigHeader);

  const dropConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, dropProxy.port) } };
  const dropSer = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, '$FAULT_PROXY_PORT') } };
  const hangConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, hangProxy.port) } };
  const hangSer = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, '$HANG_PROXY_PORT') } };
  const bigConn = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, bigProxy.port) } };
  const bigSer = { authType: 'MONGODB_CONNECTION_STRING', creds: { connectionString: uri(PUBLIC_HOST, '$OVERSIZED_PROXY_PORT') } };

  const dyn = [
    [String(closedPort), '$CLOSED_PORT'],
    [String(dropProxy.port), '$FAULT_PROXY_PORT'],
    [String(hangProxy.port), '$HANG_PROXY_PORT'],
    [String(bigProxy.port), '$OVERSIZED_PROXY_PORT'],
  ];
  const run = (comp, caseDef) => runCase(runner.byId.get(comp), runner, { vendor: 'mongodb', dynamicReplacements: dyn, ...caseDef });
  try {
    // 1. insert-document
    {
      const comp = 'mongodb.insert-document';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'mongodb', comp, Step, [
        await run(comp, { name: 'good_insert', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', document: { _id: 'doc-3', name: 'Cara', score: 30 } }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', document: { _id: 'doc-3', name: 'Cara' } }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', document: { _id: 'doc-3', name: 'Cara' } }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', document: { _id: 'doc-3', name: 'Cara' } }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', document: { _id: 'doc-3', name: 'Cara' } }, connection: privConn }),
      ]);
    }
    // 2. find-documents (honors ctx.signal)
    {
      const comp = 'mongodb.find-documents';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'mongodb', comp, Step, [
        await run(comp, { name: 'good_find_all', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {}, limit: 20, skip: 0 }, connection: goodConn }),
        await run(comp, { name: 'good_find_filtered', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { name: 'Alice' }, limit: 10, skip: 0 }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {} }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {} }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {} }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'answer_larger_than_limit', kind: 'answer larger than the limit', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {} }, connection: bigConn, serializedConnection: bigSer }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {} }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 200 }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: {} }, connection: privConn }),
      ]);
    }
    // 3. update-documents
    {
      const comp = 'mongodb.update-documents';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'mongodb', comp, Step, [
        await run(comp, { name: 'good_update_one', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { _id: 'doc-1' }, update: { $set: { score: 99 } }, updateMany: false }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { _id: 'doc-1' }, update: { $set: { score: 99 } } }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { _id: 'doc-1' }, update: { $set: { score: 99 } } }, connection: privConn }),
      ]);
    }
    // 4. delete-documents
    {
      const comp = 'mongodb.delete-documents';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'mongodb', comp, Step, [
        await run(comp, { name: 'good_delete_one', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { _id: 'doc-2' }, deleteMany: false }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { _id: 'doc-2' } }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, collection: 'items', filter: { _id: 'doc-2' } }, connection: privConn }),
      ]);
    }
  } finally {
    await dropProxy.close();
    await hangProxy.close();
    await bigProxy.close();
  }
  console.log('G17_MONGO_RECORDED_OK: 4 files');
}

async function recordLdap(runner, runnerCommit) {
  const ci = '11111111-1111-4111-8111-111111111111';
  const baseSeed = {
    users: [
      { cn: 'alice', sn: 'Smith', mail: 'alice@example.org' },
      { cn: 'bob', sn: 'Jones', mail: 'bob@example.org' },
    ],
  };
  const caPem = fs.readFileSync(path.join(LDAP_CERT_DIR, 'ca.pem'), 'utf8');
  const keyPem = fs.readFileSync(path.join(LDAP_CERT_DIR, 'ldap.key'), 'utf8');
  const certPem = fs.readFileSync(path.join(LDAP_CERT_DIR, 'ldap.crt'), 'utf8');

  const goodConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:${LDAP_PORT}`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const badPassConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:${LDAP_PORT}`, bindDN: LDAP_BIND_DN, bindPassword: 'wrong_password' } };
  const privConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PRIVATE_HOST}:${LDAP_PORT}`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };

  const closedPort = await getClosedLoopbackPort();
  const awayConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:${closedPort}`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const awaySer = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:$CLOSED_PORT`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };

  const dropProxy = await startTlsFaultProxy({ mode: 'drop', upstreamPort: LDAP_PORT, keyPem, certPem, caPem });
  const hangProxy = await startTlsFaultProxy({ mode: 'hang', upstreamPort: LDAP_PORT, keyPem, certPem, caPem });
  // ASN.1 SEQUENCE claiming 136,314,880 bytes (> MAX_REPLY_BYTES = 128 MiB)
  const bigProxy = await startTlsFaultProxy({ mode: 'oversized', keyPem, certPem, caPem, payloadBuf: Buffer.from([0x30, 0x84, 0x08, 0x20, 0x00, 0x00]) });

  const dropConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:${dropProxy.port}`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const dropSer = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:$FAULT_PROXY_PORT`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const hangConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:${hangProxy.port}`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const hangSer = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:$HANG_PROXY_PORT`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const bigConn = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:${bigProxy.port}`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };
  const bigSer = { authType: 'LDAP_BIND', creds: { url: `ldaps://${PUBLIC_HOST}:$OVERSIZED_PROXY_PORT`, bindDN: LDAP_BIND_DN, bindPassword: LDAP_PASS } };

  const dyn = [
    [String(closedPort), '$CLOSED_PORT'],
    [String(dropProxy.port), '$FAULT_PROXY_PORT'],
    [String(hangProxy.port), '$HANG_PROXY_PORT'],
    [String(bigProxy.port), '$OVERSIZED_PROXY_PORT'],
  ];
  const run = (comp, caseDef) => runCase(runner.byId.get(comp), runner, { vendor: 'ldap', dynamicReplacements: dyn, ...caseDef });
  try {
    // 1. ldap-search
    {
      const comp = 'ldap.ldap-search';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'ldap', comp, Step, [
        await run(comp, { name: 'good_search_alice', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}`, filter: '(cn=alice)', scope: 'one', attributes: 'cn,sn,mail', sizeLimit: 10 }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}` }, connection: badPassConn }),
        await run(comp, { name: 'server_away', kind: 'server away', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}` }, connection: awayConn, serializedConnection: awaySer }),
        await run(comp, { name: 'connection_lost_midway', kind: 'connection lost in the middle', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}` }, connection: dropConn, serializedConnection: dropSer }),
        await run(comp, { name: 'answer_larger_than_limit', kind: 'answer larger than the limit', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}` }, connection: bigConn, serializedConnection: bigSer }),
        await run(comp, { name: 'cancelled', kind: 'cancelled', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}` }, connection: hangConn, serializedConnection: hangSer, abortAfterMs: 200 }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, baseDN: `ou=users,${LDAP_BASE_DN}` }, connection: privConn }),
      ]);
    }
    // 2. ldap-add-entry
    {
      const comp = 'ldap.ldap-add-entry';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'ldap', comp, Step, [
        await run(comp, { name: 'good_add_carol', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=carol,ou=users,${LDAP_BASE_DN}`, attributes: { objectClass: ['inetOrgPerson'], cn: 'carol', sn: 'White', mail: 'carol@example.org' } }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=carol,ou=users,${LDAP_BASE_DN}`, attributes: { objectClass: ['inetOrgPerson'], cn: 'carol', sn: 'White' } }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=carol,ou=users,${LDAP_BASE_DN}`, attributes: { objectClass: ['inetOrgPerson'], cn: 'carol', sn: 'White' } }, connection: privConn }),
      ]);
    }
    // 3. ldap-modify-entry
    {
      const comp = 'ldap.ldap-modify-entry';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'ldap', comp, Step, [
        await run(comp, { name: 'good_modify_alice', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=alice,ou=users,${LDAP_BASE_DN}`, changes: [{ operation: 'replace', attribute: 'mail', values: ['alice.new@example.org'] }] }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=alice,ou=users,${LDAP_BASE_DN}`, changes: [{ operation: 'replace', attribute: 'mail', values: ['alice.new@example.org'] }] }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=alice,ou=users,${LDAP_BASE_DN}`, changes: [{ operation: 'replace', attribute: 'mail', values: ['alice.new@example.org'] }] }, connection: privConn }),
      ]);
    }
    // 4. ldap-delete-entry
    {
      const comp = 'ldap.ldap-delete-entry';
      const Step = runner.byId.get(comp);
      writeStepFile(runnerCommit, 'ldap', comp, Step, [
        await run(comp, { name: 'good_delete_bob', kind: 'good', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=bob,ou=users,${LDAP_BASE_DN}` }, connection: goodConn }),
        await run(comp, { name: 'wrong_password', kind: 'wrong password', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=bob,ou=users,${LDAP_BASE_DN}` }, connection: badPassConn }),
        await run(comp, { name: 'private_behind_public_name', kind: 'private address behind public name', seed: baseSeed, inputs: { connectorInstanceId: ci, dn: `cn=bob,ou=users,${LDAP_BASE_DN}` }, connection: privConn }),
      ]);
    }
  } finally {
    await dropProxy.close();
    await hangProxy.close();
    await bigProxy.close();
  }
  console.log('G17_LDAP_RECORDED_OK: 4 files');
}

async function main() {
  const { vendor, runnerCommit, skipLifecycle } = parseArgs(process.argv.slice(2));
  const distRoot = process.env.KF_NODE_RUNNER_DIST;
  if (!distRoot) throw new Error('KF_NODE_RUNNER_DIST environment variable is required');

  if (vendor === 'ldap' && !skipLifecycle) {
    await startServer('ldap');
    try {
      const res = spawnSync(
        process.execPath,
        [fileURLToPath(import.meta.url), ...process.argv.slice(2), '--skip-lifecycle'],
        {
          env: { ...process.env, NODE_EXTRA_CA_CERTS: path.join(LDAP_CERT_DIR, 'ca.pem') },
          stdio: 'inherit',
        },
      );
      if (res.error) throw res.error;
      if ((res.status ?? 1) !== 0) process.exit(res.status ?? 1);
      return;
    } finally {
      await stopServer('ldap');
    }
  }

  await installHooks(distRoot, {
    serverContainerMode: { publicHost: PUBLIC_HOST, privateHost: PRIVATE_HOST },
  });
  const runnerMod = await import(pathToFileURL(path.join(HERE, 'engine-runner.mjs')).href);
  const runner = await runnerMod.loadRunner(distRoot);

  const info = skipLifecycle ? null : await startServer(vendor);
  try {
    if (vendor === 'redis-streams') await recordRedisStreams(runner, runnerCommit);
    else if (vendor === 'sftp') await recordSftp(runner, runnerCommit, info);
    else if (vendor === 'rabbitmq') await recordRabbitMq(runner, runnerCommit);
    else if (vendor === 'mongodb') await recordMongoDb(runner, runnerCommit);
    else if (vendor === 'ldap') await recordLdap(runner, runnerCommit);
    else throw new Error(`Unsupported vendor: ${vendor}`);
  } finally {
    if (!skipLifecycle) await stopServer(vendor);
  }
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
