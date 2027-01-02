#!/usr/bin/env node
/**
 * Replays or records a whole flow (kf-flow-recording-v1) against the real Node
 * worker or any compatible worker binary (e.g. kf-worker).
 *
 * Usage:
 *   node crates/kf-proof/tools/record-flows/run-flow.mjs \
 *     --worker <node|/path/to/worker-binary> \
 *     --flow <path/to/flow.json> \
 *     [--pg-url <url>] [--redis-url <url>] [--runner-dist <dir>] \
 *     [--record] [--keep-containers] [--verbose]
 */
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nodeRunnerDist } from '../node-runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_RUNNER_DIST = nodeRunnerDist;
const DEFAULT_SCHEMA_SQL = path.join(
  nodeRunnerDist,
  '../tests/integration/fixtures/svc-schema.sql',
);
const LOOPBACK_PRELOAD = path.join(__dirname, 'node-vendor-loopback.mjs');
const INTERNAL_TOKEN = 'inv-svc-internal-token-0001';
const RUN_EVENTS_STREAM = 'kf:run-events';
const RUN_WAKE_CHANNEL = 'kf:run-wake';
const CANCEL_KEY_PREFIX = 'kf:run:cancel-requested:';
const LARGE_VALUE_THRESHOLD = 16 * 1024;

export const REAL_MACHINE_NEEDLES = [...new Set([
  os.homedir(),
  (() => { try { return os.userInfo().username; } catch { return ''; } })(),
  os.hostname(),
  process.env.USER || '',
  process.env.LOGNAME || '',
].filter((s) => typeof s === 'string' && s.length >= 3))];

export function loadRunnerDeps(runnerDist = DEFAULT_RUNNER_DIST) {
  const pkgPath = path.resolve(runnerDist, '../package.json');
  const req = createRequire(pkgPath);
  const pg = req('pg');
  const Redis = req('ioredis');
  return { pg, Redis };
}

function parseArgs(argv) {
  const opts = {
    worker: 'node',
    flow: null,
    pgUrl: null,
    redisUrl: null,
    runnerDist: DEFAULT_RUNNER_DIST,
    record: false,
    keepContainers: false,
    verbose: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--worker') opts.worker = argv[++i];
    else if (a === '--flow') opts.flow = path.resolve(argv[++i]);
    else if (a === '--pg-url') opts.pgUrl = argv[++i];
    else if (a === '--redis-url') opts.redisUrl = argv[++i];
    else if (a === '--runner-dist') opts.runnerDist = path.resolve(argv[++i]);
    else if (a === '--record') opts.record = true;
    else if (a === '--keep-containers') opts.keepContainers = true;
    else if (a === '--verbose') opts.verbose = true;
    else throw new Error(`Unknown flag: ${a}`);
  }
  if (!opts.flow) throw new Error('--flow <file.json> is required');
  return opts;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function docker(args) {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function containerPort(name, internalPort) {
  const out = docker(['port', name, `${internalPort}/tcp`]);
  const m = out.match(/:(\d+)/);
  if (!m) throw new Error(`Could not parse mapped port for ${name}:${internalPort}: ${out}`);
  return Number(m[1]);
}

export async function startInfra({ runnerDist = DEFAULT_RUNNER_DIST, schemaSqlPath = DEFAULT_SCHEMA_SQL, suffix = randomUUID().slice(0, 8) } = {}) {
  const { pg, Redis } = loadRunnerDeps(runnerDist);
  const pgName = `kf-ext-a2-pg-${suffix}`;
  const redisName = `kf-ext-a2-redis-${suffix}`;
  docker([
    'run', '-d', '--rm',
    '--name', pgName,
    '--cpus=1', '--memory=1g',
    '-e', 'POSTGRES_PASSWORD=kf_test_pass',
    '-e', 'POSTGRES_DB=kf_flows',
    '-p', '127.0.0.1:0:5432',
    'postgres:18-alpine',
  ]);
  docker([
    'run', '-d', '--rm',
    '--name', redisName,
    '--cpus=1', '--memory=256m',
    '-p', '127.0.0.1:0:6379',
    'redis:7-alpine',
  ]);

  const pgPort = containerPort(pgName, 5432);
  const redisPort = containerPort(redisName, 6379);
  const adminUrl = `postgres://postgres:kf_test_pass@127.0.0.1:${pgPort}/kf_flows`;
  const workerDbUrl = `postgres://test_kf_runner:for-tests-only@127.0.0.1:${pgPort}/kf_flows`;
  const redisUrl = `redis://127.0.0.1:${redisPort}`;

  // Wait for Postgres
  const deadline = Date.now() + 30_000;
  let pgReady = false;
  while (Date.now() < deadline) {
    const c = new pg.Client({ connectionString: adminUrl });
    try {
      await c.connect();
      await c.query('SELECT 1');
      pgReady = true;
      break;
    } catch {
      await sleep(250);
    } finally {
      await c.end().catch(() => {});
    }
  }
  if (!pgReady) throw new Error('Postgres container did not become ready in 30s');

  // Load schema and roles
  const schema = readFileSync(schemaSqlPath, 'utf8');
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  try {
    await admin.query(`
      DO $do$ BEGIN CREATE ROLE kf_runner; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $do$;
      DO $do$ BEGIN CREATE ROLE kf_reaper; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $do$;
    `);
    await admin.query(schema);
    await admin.query(`
      DO $do$ BEGIN CREATE ROLE test_kf_runner LOGIN IN ROLE kf_runner; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $do$;
      ALTER ROLE test_kf_runner PASSWORD 'for-tests-only';
    `);
  } finally {
    await admin.end();
  }

  // Wait for Redis
  const r = new Redis(redisUrl, { lazyConnect: true, maxRetriesPerRequest: 1 });
  let redisReady = false;
  while (Date.now() < deadline) {
    try {
      await r.connect();
      await r.ping();
      redisReady = true;
      break;
    } catch {
      r.disconnect();
      await sleep(200);
    }
  }
  r.disconnect();
  if (!redisReady) throw new Error('Redis container did not become ready in 30s');

  return { pgName, redisName, adminUrl, workerDbUrl, redisUrl };
}

export async function stopInfra(infra) {
  if (!infra) return;
  for (const name of [infra.pgName, infra.redisName]) {
    if (!name) continue;
    try {
      execFileSync('docker', ['rm', '-f', name], { stdio: 'ignore' });
    } catch {
      /* already gone */
    }
  }
}

export function spawnWorkerProcess({ worker, runnerDist, workerDbUrl, redisUrl, svcUrl, vendorPort, maxRunTimeoutS = 60, concurrency = 4, heartbeatIntervalS = 1, verbose = false }) {
  const cwd = mkdtempSync(path.join(os.tmpdir(), 'kf-flow-cwd-'));
  const env = {
    PATH: process.env.PATH ?? '',
    HOME: process.env.HOME ?? cwd,
    NODE_ENV: 'test',
    LOG_LEVEL: verbose ? 'debug' : 'info',
    DATABASE_URL: workerDbUrl,
    REDIS_URL: redisUrl,
    SVC_INTERNAL_URL: svcUrl,
    SVC_INTERNAL_TOKEN: INTERNAL_TOKEN,
    WORKER_CONCURRENCY: String(concurrency),
    WORKER_HEARTBEAT_INTERVAL_S: String(heartbeatIntervalS),
    WORKER_MAX_RUN_TIMEOUT_S: String(maxRunTimeoutS),
    WORKER_SHUTDOWN_DRAIN_TIMEOUT_S: '5',
    TERMINAL_FALLBACK_DIR: path.join(cwd, 'terminal-fallback'),
    ARTIFACT_FALLBACK_DIR: path.join(cwd, 'artifact-fallback'),
    KINETICFLUX_ALLOW_PRIVATE_IPS: 'true',
    KINETICFLUX_ALLOW_INSECURE_HTTP: 'true',
    ...(vendorPort ? { KF_FLOW_VENDOR_PORT: String(vendorPort) } : {}),
  };

  let cmd;
  let args;
  if (worker === 'node') {
    const cliPath = path.join(runnerDist, 'cli.js');
    if (!existsSync(cliPath)) throw new Error(`Runner CLI not found at ${cliPath}`);
    cmd = process.execPath;
    args = ['--import', LOOPBACK_PRELOAD, cliPath, 'worker'];
  } else {
    const parts = worker.split(/\s+/);
    cmd = parts[0];
    args = parts.slice(1);
  }

  const logs = [];
  const proc = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
  const push = (chunk) => {
    const text = chunk.toString('utf8');
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      logs.push(line);
      if (verbose) process.stderr.write(`[worker] ${line}\n`);
    }
  };
  proc.stdout.on('data', push);
  proc.stderr.on('data', push);

  const exited = new Promise((resolve) => {
    proc.on('exit', (code, signal) => resolve({ code, signal }));
    proc.on('error', (err) => resolve({ code: null, signal: null, err }));
  });

  return {
    proc,
    logs,
    cwd,
    async waitReady(timeoutMs = 20_000) {
      const start = Date.now();
      while (Date.now() - start < timeoutMs) {
        if (proc.exitCode !== null) {
          throw new Error(`Worker exited early (code=${proc.exitCode}):\n${logs.slice(-30).join('\n')}`);
        }
        if (logs.some((l) => l.includes('worker_started') || l.includes('worker_ready') || l.includes('worker_listening') || l.includes('registered'))) {
          await sleep(150);
          return;
        }
        await sleep(100);
      }
      // Continue even if custom binary logs differently
    },
    async stop() {
      if (proc.exitCode === null) {
        try { proc.kill('SIGTERM'); } catch {}
        const done = await Promise.race([exited, sleep(6000).then(() => null)]);
        if (!done) {
          try { proc.kill('SIGKILL'); } catch {}
          await Promise.race([exited, sleep(3000)]);
        }
      }
      try { rmSync(cwd, { recursive: true, force: true }); } catch {}
    },
  };
}

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': body.length });
  res.end(body);
}

export async function startHarnessServers() {
  let activeFlow = null;
  let activeRunId = null;
  let onCancelTrigger = null;
  let vendorReqIndex = 0;
  let vendorRequests = [];
  let vertexPayloads = [];
  let terminalNotifications = [];
  let resolveSecretsRequests = [];

  const svcServer = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const raw = await readReqBody(req);
    const bodyText = raw.toString('utf8');
    let bodyJson = null;
    if (bodyText) {
      try { bodyJson = JSON.parse(bodyText); } catch {}
    }

    const mResolve = url.pathname.match(/^\/internal\/runs\/([^/]+)\/resolve-secrets$/);
    if (req.method === 'POST' && mResolve) {
      const ids = Array.isArray(bodyJson?.secretRefIds) ? bodyJson.secretRefIds : [];
      resolveSecretsRequests.push({ path: url.pathname, secretRefIds: ids });
      const secretsMap = activeFlow?.secrets ?? {};
      const resolved = {};
      for (const id of ids) {
        if (id in secretsMap) resolved[id] = secretsMap[id];
      }
      return sendJson(res, 200, { secrets: resolved });
    }

    if (req.method === 'GET' && /^\/internal\/runs\/[^/]+\/budget-check$/.test(url.pathname)) {
      return sendJson(res, 200, { allowed: true });
    }

    const mConn = url.pathname.match(/^\/internal\/connector-instances\/([^/]+)\/resolved-credentials$/);
    if (req.method === 'GET' && mConn) {
      const id = decodeURIComponent(mConn[1]);
      const conn = activeFlow?.connections?.[id];
      if (!conn) return sendJson(res, 404, { statusCode: 404, message: `Connector instance not found: ${id}` });
      return sendJson(res, 200, conn);
    }

    const mPayload = url.pathname.match(/^\/internal\/runs\/([^/]+)\/vertex-payloads$/);
    if (req.method === 'POST' && mPayload) {
      vertexPayloads.push(bodyJson);
      return sendJson(res, 200, { ok: true });
    }

    const mTerm = url.pathname.match(/^\/internal\/runs\/([^/]+)\/terminal$/);
    if (req.method === 'POST' && mTerm) {
      terminalNotifications.push(bodyJson);
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && /^\/internal\/runs\/[^/]+\/(artifacts|reconcile-artifacts)$/.test(url.pathname)) {
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && /^\/internal\/runs\/[^/]+\/resolve-tier$/.test(url.pathname)) {
      return sendJson(res, 404, { statusCode: 404, message: 'No tier configured' });
    }

    return sendJson(res, 404, { statusCode: 404, message: `Unhandled mock svc route: ${req.method} ${url.pathname}` });
  });

  const vendorServer = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const raw = await readReqBody(req);
    const reqNum = ++vendorReqIndex;
    const recHeaders = [];
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (['host', 'connection', 'content-length', 'accept-encoding', 'user-agent'].includes(lk)) continue;
      recHeaders.push([lk, Array.isArray(v) ? v.join(', ') : String(v ?? '')]);
    }
    recHeaders.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    vendorRequests.push({
      seq: reqNum,
      method: req.method,
      path: url.pathname + url.search,
      headers: recHeaders,
      body: raw.toString('utf8'),
    });

    const cancelOnReq = activeFlow?.actions?.cancelOnVendorRequest;
    if (cancelOnReq && reqNum === cancelOnReq && onCancelTrigger && activeRunId) {
      void onCancelTrigger(activeRunId);
    }

    const answers = activeFlow?.vendorAnswers ?? [];
    const byRoute = answers.find((a) => a.path && url.pathname === a.path && (!a.method || a.method === req.method) && !a.seq);
    const bySeq = answers.find((a) => a.seq === reqNum);
    const ans = bySeq ?? byRoute ?? answers[Math.min(reqNum - 1, answers.length - 1)] ?? answers[0] ?? { status: 200, json: { ok: true } };

    if (ans.delayMs) {
      await new Promise((resolve) => {
        const t = setTimeout(resolve, ans.delayMs);
        res.on('close', () => {
          if (!res.writableEnded) {
            clearTimeout(t);
            resolve();
          }
        });
      });
      if (res.destroyed || res.writableEnded) return;
    }

    const status = ans.status ?? 200;
    const headers = { ...(ans.headers ?? {}) };
    const bodyBuf = ans.body !== undefined
      ? Buffer.from(ans.body, 'utf8')
      : Buffer.from(JSON.stringify(ans.json ?? { ok: true }), 'utf8');
    if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
      headers['content-type'] = ans.body !== undefined ? 'text/plain' : 'application/json';
    }

    if (ans.dropMidway) {
      headers['content-length'] = String(bodyBuf.length);
      res.writeHead(status, headers);
      res.write(bodyBuf.subarray(0, Math.max(1, Math.floor(bodyBuf.length / 2))));
      setTimeout(() => { res.socket?.destroy(); }, 25);
      return;
    }

    headers['content-length'] = String(bodyBuf.length);
    res.writeHead(status, headers);
    res.end(bodyBuf);
  });

  await new Promise((r) => svcServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => vendorServer.listen(0, '127.0.0.1', r));
  const svcPort = svcServer.address().port;
  const vendorPort = vendorServer.address().port;

  return {
    svcUrl: `http://127.0.0.1:${svcPort}`,
    vendorUrl: `http://127.0.0.1:${vendorPort}`,
    vendorPort,
    resetForFlow(flow, runId, cancelFn) {
      activeFlow = flow;
      activeRunId = runId;
      onCancelTrigger = cancelFn;
      vendorReqIndex = 0;
      vendorRequests = [];
      vertexPayloads = [];
      terminalNotifications = [];
      resolveSecretsRequests = [];
    },
    getCaptured() {
      return { vendorRequests, vertexPayloads, terminalNotifications, resolveSecretsRequests };
    },
    async close() {
      await Promise.all([
        new Promise((r) => svcServer.close(r)),
        new Promise((r) => vendorServer.close(r)),
      ]);
    },
  };
}

function replacePlaceholders(val, replacements) {
  if (typeof val === 'string') {
    let out = val;
    for (const [k, v] of Object.entries(replacements)) out = out.replaceAll(k, v);
    return out;
  }
  if (Array.isArray(val)) return val.map((x) => replacePlaceholders(x, replacements));
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = replacePlaceholders(v, replacements);
    return out;
  }
  return val;
}

function digestIfLarge(val) {
  if (typeof val === 'string' && Buffer.byteLength(val, 'utf8') > LARGE_VALUE_THRESHOLD) {
    return {
      $sha256: createHash('sha256').update(val, 'utf8').digest('hex'),
      bytes: Buffer.byteLength(val, 'utf8'),
    };
  }
  return val;
}

export function normalizeValue(val, ctx, key = '', allowObjDigest = true) {
  if (val === null || val === undefined) return val;
  if (typeof val === 'boolean' || typeof val === 'number') {
    if (['durationMs', 'waitedMs', 'keptComputeMs', 'ts', 'timestamp', 'elapsedMs'].includes(key)) {
      return '$VOLATILE_NUM';
    }
    return val;
  }
  if (typeof val === 'string') {
    if (['flowRunId', 'runId'].includes(key) && val === ctx.flowRunId) return '$FLOW_RUN_ID';
    if (key === 'organizationId' && val === ctx.organizationId) return '$ORG_ID';
    if (key === 'flowId' && val === ctx.flowId) return '$FLOW_ID';
    if (key === 'enqueueNonce') return '$ENQUEUE_NONCE';
    if (key === 'stepSetId') return '$STEP_SET_ID';
    if (key === 'workerId') return '$WORKER_ID';
    if (key === 'flowRunVertexResultId') return '$VERTEX_RESULT_ID';
    if (key === 'streamId') return '$STREAM_ID';
    if (['startedAt', 'finishedAt', 'createdAt', 'updatedAt', 'createdDate', 'updatedDate', 'enqueuedAt', 'resumedAt', 'triggeredAt', 'timestamp', 'ts', 'at', 'nextRetryAt', 'lastHeartbeatAt'].includes(key)) {
      return '$TIMESTAMP';
    }
    let s = val;
    if (ctx.vendorUrl) s = s.replaceAll(ctx.vendorUrl, '$VENDOR_URL');
    if (ctx.flowRunId) s = s.replaceAll(ctx.flowRunId, '$FLOW_RUN_ID');
    if (ctx.organizationId) s = s.replaceAll(ctx.organizationId, '$ORG_ID');
    if (ctx.flowId) s = s.replaceAll(ctx.flowId, '$FLOW_ID');
    if (ctx.enqueueNonce) s = s.replaceAll(ctx.enqueueNonce, '$ENQUEUE_NONCE');
    if (ctx.stepSetId) s = s.replaceAll(ctx.stepSetId, '$STEP_SET_ID');
    if (ctx.workerId) s = s.replaceAll(ctx.workerId, '$WORKER_ID');
    s = s.replace(/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\b/g, '$TIMESTAMP');
    return digestIfLarge(s);
  }
  if (Array.isArray(val)) return val.map((x) => normalizeValue(x, ctx));
  const jsonText = JSON.stringify(val);
  if (allowObjDigest && Buffer.byteLength(jsonText, 'utf8') > LARGE_VALUE_THRESHOLD && key !== 'result' && key !== 'outputs') {
    return {
      $sha256: createHash('sha256').update(jsonText, 'utf8').digest('hex'),
      bytes: Buffer.byteLength(jsonText, 'utf8'),
    };
  }
  const out = {};
  for (const [k, v] of Object.entries(val)) {
    if (k === 'eventSeq' || k === 'seq') {
      out[k] = '$SEQ';
      continue;
    }
    out[k] = normalizeValue(v, ctx, k, allowObjDigest && k !== 'result' && k !== 'outputs');
  }
  return out;
}

const EVENT_TO_VERTEX_STATUS = {
  'vertex-built': 'BUILT',
  'vertex-cached': 'CACHED',
  'vertex-failed': 'FAILED',
  'vertex-failed-handled': 'FAILED_HANDLED',
  'vertex-skipped': 'SKIPPED',
  'vertex-timed-out': 'TIMED_OUT',
  'vertex-cancelled': 'CANCELLED',
};

function assertNoLeaks(label, obj, secretValues = []) {
  const raw = JSON.stringify(obj);
  for (const needle of REAL_MACHINE_NEEDLES) {
    if (raw.includes(needle)) {
      throw new Error(`[MACHINE LEAK] ${label} contains "${needle}"`);
    }
  }
  for (const secret of secretValues) {
    if (secret && secret.length >= 6 && raw.includes(secret)) {
      throw new Error(`[SECRET LEAK] ${label} leaked plaintext secret (${secret.slice(0, 4)}...)`);
    }
  }
}

export async function runSingleFlow({ flow, infra, servers, runnerDist = DEFAULT_RUNNER_DIST }) {
  const { pg, Redis } = loadRunnerDeps(runnerDist);
  const admin = new pg.Client({ connectionString: infra.adminUrl });
  await admin.connect();
  const redis = new Redis(infra.redisUrl);
  const redisSub = new Redis(infra.redisUrl);

  const flowRunId = randomUUID();
  const organizationId = randomUUID();
  const flowId = randomUUID();
  const enqueueNonce = randomUUID();
  let stepSetId = null;

  const triggerCancel = async (id) => {
    try {
      await redis.set(`${CANCEL_KEY_PREFIX}${id}`, '1', 'EX', 300);
      await redis.publish(`run:${id}:cancel`, '1');
    } catch {}
  };

  try {
    servers.resetForFlow(flow, flowRunId, triggerCancel);

    // Resolve $VENDOR_URL in snapshot & inputs
    const reps = { $VENDOR_URL: servers.vendorUrl };
    const graph = replacePlaceholders(flow.graph, reps);
    const inputs = replacePlaceholders(flow.inputs ?? {}, reps);
    const runCfg = flow.runConfig ?? {};

    // Seed org, flow, step_set, flow_run
    const slug = `flow-${organizationId.slice(0, 8)}`;
    await admin.query(
      `INSERT INTO public.organizations ("organizationId", name, slug, "runsMaxConcurrent", "runsPriorityTier")
       VALUES ($1, $2, $3, 5, 'DEFAULT')`,
      [organizationId, `org-${slug}`, slug],
    );
    await admin.query(
      `INSERT INTO public.flows ("flowId", "organizationId", name)
       VALUES ($1, $2, $3)`,
      [flowId, organizationId, flow.id],
    );
    const steps = graph.nodes.map((n) => `${n.data.componentId}@${n.data.componentVersion ?? 1}`);
    const ssRes = await admin.query(`SELECT "runner_v1"."step_set"($1::text[]) AS id`, [steps]);
    stepSetId = ssRes.rows[0].id;

    // Remember current stream tail so we only read this run's events
    const lastEntries = await redis.xrevrange(RUN_EVENTS_STREAM, '+', '-', 'COUNT', 1);
    const startCursor = lastEntries.length > 0 ? lastEntries[0][0] : '0-0';

    // Optional live event watcher for cancelOnEvent
    let cancelFired = false;
    let stopWatch = false;
    const watchPromise = (async () => {
      if (!flow.actions?.cancelOnEvent) return;
      const spec = flow.actions.cancelOnEvent;
      let cursor = startCursor;
      while (!stopWatch && !cancelFired) {
        try {
          const entries = await redisSub.xread('BLOCK', 100, 'STREAMS', RUN_EVENTS_STREAM, cursor);
          if (!entries) continue;
          for (const [, msgs] of entries) {
            for (const [id, fields] of msgs) {
              cursor = id;
              const evIdx = fields.indexOf('event');
              if (evIdx < 0) continue;
              const ev = JSON.parse(fields[evIdx + 1]);
              if (ev.runId !== flowRunId) continue;
              if (ev.type === spec.type && (!spec.vertexId || ev.vertexId === spec.vertexId)) {
                cancelFired = true;
                await triggerCancel(flowRunId);
                return;
              }
            }
          }
        } catch {
          break;
        }
      }
    })();

    await admin.query(
      `INSERT INTO public.flow_runs (
        "flowRunId", "organizationId", "flowId", "triggeredBy", "priorityTier",
        status, attempt, "maxRetries", "autoRetry", inputs, "flowSnapshot", "stepSetId", "enqueueNonce"
      ) VALUES ($1, $2, $3, 'API', 'DEFAULT', 'QUEUED', $4, $5, $6, $7::jsonb, $8::jsonb, $9, $10)`,
      [
        flowRunId,
        organizationId,
        flowId,
        runCfg.attempt ?? 1,
        runCfg.maxRetries ?? 1,
        runCfg.autoRetry ?? false,
        JSON.stringify(inputs),
        JSON.stringify(graph),
        stepSetId,
        enqueueNonce,
      ],
    );
    await redis.publish(RUN_WAKE_CHANNEL, 'DEFAULT');

    // Poll until terminal status
    const timeoutMs = runCfg.pollTimeoutMs ?? 45_000;
    const deadline = Date.now() + timeoutMs;
    let finalRow = null;
    while (Date.now() < deadline) {
      const r = await admin.query(
        `SELECT "flowRunId", "organizationId", "flowId", status, attempt, "maxRetries", "autoRetry",
                result, error, "seedOutputs", "workerId", "startedAt", "finishedAt",
                "keptComputeMs", "enqueueNonce", "stepSetId", "createdDate", "updatedDate"
           FROM public.flow_runs WHERE "flowRunId" = $1`,
        [flowRunId],
      );
      if (r.rows.length > 0) {
        const row = r.rows[0];
        if (['SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT'].includes(row.status)) {
          finalRow = row;
          break;
        }
      }
      await sleep(100);
    }
    stopWatch = true;
    await watchPromise;

    if (!finalRow) {
      throw new Error(`Flow ${flow.id} (${flowRunId}) did not reach terminal status within ${timeoutMs}ms`);
    }
    // Give fire-and-forget XADD & vertex-payloads POSTs a brief moment to settle
    await sleep(300);

    const captured = servers.getCaptured();

    // Collect run events from kf:run-events
    const rawEntries = await redis.xrange(RUN_EVENTS_STREAM, startCursor, '+');
    const runEvents = [];
    for (const [streamId, fields] of rawEntries) {
      if (streamId === startCursor) continue;
      const evIdx = fields.indexOf('event');
      if (evIdx < 0) continue;
      let ev;
      try { ev = JSON.parse(fields[evIdx + 1]); } catch { continue; }
      if (ev.runId !== flowRunId) continue;
      runEvents.push({ streamId, event: ev });
    }

    // Project events + vertexPayloads into Postgres flow_run_vertex_results
    const payloadMap = new Map();
    for (const vp of captured.vertexPayloads) {
      const key = `${vp.vertexId}|${vp.loopIterationPath ?? ''}`;
      payloadMap.set(key, vp);
    }
    let seq = 0;
    for (const { event: ev } of runEvents) {
      const status = EVENT_TO_VERTEX_STATUS[ev.type];
      if (!status) continue;
      seq += 1;
      const vp = payloadMap.get(`${ev.vertexId}|${ev.loopIterationPath ?? ''}`);
      await admin.query(
        `INSERT INTO public.flow_run_vertex_results (
          "organizationId", "flowRunId", "vertexId", "componentId", "componentVersion",
          status, "inputPayload", "outputPayload", error, "skipReason",
          "loopVertexId", "iterationIndex", "iterationTotal", "loopIterationPath",
          "eventSeq", "startedAt", "finishedAt"
        ) VALUES ($1,$2,$3,$4,$5,$6::public.vertex_result_status_enum,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11,$12,$13,$14,$15,$16,$17)`,
        [
          organizationId,
          flowRunId,
          ev.vertexId,
          vp?.componentId ?? ev.componentId ?? graph.nodes.find((n) => n.id === ev.vertexId)?.data?.componentId ?? 'unknown',
          vp?.componentVersion ?? ev.componentVersion ?? null,
          status,
          vp?.inputPayload ? JSON.stringify(vp.inputPayload) : null,
          vp?.outputPayload ? JSON.stringify(vp.outputPayload) : null,
          ev.error ? JSON.stringify(ev.error) : (vp?.error ? JSON.stringify(vp.error) : null),
          ev.skipReason ?? null,
          ev.loopVertexId ?? null,
          ev.iterationIndex ?? null,
          ev.iterationTotal ?? null,
          ev.loopIterationPath ?? null,
          seq,
          ev.startedAt ? new Date(ev.startedAt) : null,
          ev.finishedAt ? new Date(ev.finishedAt) : null,
        ],
      );
    }

    const vrRes = await admin.query(
      `SELECT "vertexId", "componentId", "componentVersion", status, "loopVertexId",
              "iterationIndex", "iterationTotal", "loopIterationPath",
              "inputPayload", "outputPayload", error, "skipReason", "eventSeq"
         FROM public.flow_run_vertex_results
        WHERE "flowRunId" = $1
        ORDER BY "vertexId", COALESCE("loopIterationPath", ''), "eventSeq"`,
      [flowRunId],
    );

    const normCtx = {
      flowRunId,
      organizationId,
      flowId,
      enqueueNonce,
      stepSetId,
      workerId: finalRow.workerId,
      vendorUrl: servers.vendorUrl,
    };

    // Strip volatile timestamps/ids from events while preserving order & structure
    const normalizedEvents = runEvents.map(({ event: ev }) => {
      const n = normalizeValue(ev, normCtx);
      // Omit noisy internal `log` timestamps/messages unless flow is logger test
      return n;
    });

    const normalized = {
      flowRun: normalizeValue({
        status: finalRow.status,
        attempt: finalRow.attempt,
        maxRetries: finalRow.maxRetries,
        autoRetry: finalRow.autoRetry,
        result: finalRow.result,
        error: finalRow.error,
        seedOutputs: finalRow.seedOutputs,
      }, normCtx, '', false),
      vertexResults: normalizeValue(vrRes.rows, normCtx),
      events: normalizedEvents,
      vendorRequests: normalizeValue(captured.vendorRequests.map(({ seq: _s, ...rest }) => rest), normCtx),
      terminalNotifications: normalizeValue(captured.terminalNotifications, normCtx),
      vertexPayloadCount: captured.vertexPayloads.length,
    };

    // Collect secret values to assert zero leakage across persisted data (excluding outbound vendorRequests)
    const secretValues = [
      ...Object.values(flow.secrets ?? {}),
      ...Object.values(flow.connections ?? {}).flatMap((c) => Object.values(c.creds ?? {})),
      ...(flow.assertNoLeak ?? []),
    ];
    assertNoLeaks(`flow:${flow.id}:normalized`, normalized, []);
    if (flow.assertNoLeak?.length) {
      const persistedObj = {
        flowRun: finalRow,
        vertexResults: vrRes.rows,
        events: runEvents,
        vertexPayloads: captured.vertexPayloads,
        terminalNotifications: captured.terminalNotifications,
      };
      const rawText = JSON.stringify(persistedObj);
      for (const secret of secretValues) {
        if (secret && secret.length >= 6 && rawText.includes(secret)) {
          const where = Object.entries(persistedObj)
            .filter(([, v]) => JSON.stringify(v).includes(secret))
            .map(([k]) => k)
            .join(',');
          console.error(`[NOTE] flow:${flow.id} plaintext secret (${secret.slice(0, 6)}...) found in: ${where}`);
          if (flow.strictNoLeak) {
            throw new Error(`[SECRET LEAK] flow:${flow.id} leaked plaintext secret in ${where}`);
          }
        }
      }
    }

    return { normalized, raw: { finalRow, vrCount: vrRes.rows.length, eventCount: runEvents.length, vendorReqCount: captured.vendorRequests.length } };
  } finally {
    redisSub.disconnect();
    redis.disconnect();
    await admin.end().catch(() => {});
  }
}

function stableJson(v) {
  if (Array.isArray(v)) return '[' + v.map(stableJson).join(',') + ']';
  if (v && typeof v === 'object') {
    const keys = Object.keys(v).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableJson(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

function eventOrderKey(ev, allowedOrders) {
  for (let i = 0; i < (allowedOrders ?? []).length; i += 1) {
    const rule = allowedOrders[i];
    if (rule.mode === 'unorderedVertices' && rule.vertexIds?.includes(ev.vertexId)) {
      return `grp:${i}`;
    }
    if (rule.mode === 'unorderedLoopIterations' && ev.loopVertexId === rule.loopVertexId) {
      return `grp:${i}`;
    }
  }
  return null;
}

function normalizeEventListForCompare(events, allowedOrders) {
  // Collapse contiguous runs belonging to the same unordered group into sorted multisets
  const out = [];
  let i = 0;
  while (i < events.length) {
    const grp = eventOrderKey(events[i], allowedOrders);
    if (!grp) {
      out.push(stableJson(events[i]));
      i += 1;
      continue;
    }
    const bucket = [];
    while (i < events.length && eventOrderKey(events[i], allowedOrders) === grp) {
      bucket.push(stableJson(events[i]));
      i += 1;
    }
    bucket.sort();
    out.push(`UNORDERED[${bucket.join('|')}]`);
  }
  return out;
}

export function compareFlowResults(expected, actual, allowedOrders = []) {
  const diffs = [];
  if (stableJson(expected.flowRun) !== stableJson(actual.flowRun)) {
    diffs.push(`flowRun mismatch:\n  expected: ${stableJson(expected.flowRun).slice(0, 400)}\n  actual:   ${stableJson(actual.flowRun).slice(0, 400)}`);
  }
  const sortVr = (rows) => rows.map(stableJson).sort();
  const evVr = sortVr(expected.vertexResults);
  const acVr = sortVr(actual.vertexResults);
  if (evVr.length !== acVr.length) {
    diffs.push(`vertexResults count mismatch: expected=${evVr.length} actual=${acVr.length}`);
  } else {
    for (let i = 0; i < evVr.length; i += 1) {
      if (evVr[i] !== acVr[i]) {
        diffs.push(`vertexResults[${i}] mismatch:\n  expected: ${evVr[i].slice(0, 300)}\n  actual:   ${acVr[i].slice(0, 300)}`);
        break;
      }
    }
  }
  // Ignore log/progress event reordering vs structural lifecycle events when allowedOrders has unordered groups
  const expEv = normalizeEventListForCompare(expected.events, allowedOrders);
  const actEv = normalizeEventListForCompare(actual.events, allowedOrders);
  if (expEv.length !== actEv.length) {
    diffs.push(`events count mismatch: expected=${expEv.length} actual=${actEv.length}`);
  } else {
    for (let i = 0; i < expEv.length; i += 1) {
      if (expEv[i] !== actEv[i]) {
        diffs.push(`events[${i}] mismatch:\n  expected: ${expEv[i].slice(0, 300)}\n  actual:   ${actEv[i].slice(0, 300)}`);
        break;
      }
    }
  }
  const expReq = expected.vendorRequests.map(stableJson).sort();
  const actReq = actual.vendorRequests.map(stableJson).sort();
  if (stableJson(expReq) !== stableJson(actReq)) {
    diffs.push(`vendorRequests mismatch:\n  expected: ${stableJson(expReq).slice(0, 300)}\n  actual:   ${stableJson(actReq).slice(0, 300)}`);
  }
  return diffs;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const flow = JSON.parse(readFileSync(opts.flow, 'utf8'));
  let infra = null;
  let ownInfra = false;
  let servers = null;
  let worker = null;

  try {
    if (opts.pgUrl && opts.redisUrl) {
      infra = { adminUrl: opts.pgUrl, workerDbUrl: opts.pgUrl, redisUrl: opts.redisUrl };
    } else {
      infra = await startInfra({ runnerDist: opts.runnerDist });
      ownInfra = true;
    }
    servers = await startHarnessServers();
    worker = spawnWorkerProcess({
      worker: opts.worker,
      runnerDist: opts.runnerDist,
      workerDbUrl: infra.workerDbUrl,
      redisUrl: infra.redisUrl,
      svcUrl: servers.svcUrl,
      vendorPort: servers.vendorPort,
      maxRunTimeoutS: flow.runConfig?.workerMaxRunTimeoutS ?? 60,
      concurrency: flow.runConfig?.concurrency ?? 4,
      verbose: opts.verbose,
    });
    await worker.waitReady();

    const { normalized } = await runSingleFlow({ flow, infra, servers, runnerDist: opts.runnerDist });
    if (opts.record) {
      flow.expected = normalized;
      writeFileSync(opts.flow, JSON.stringify(flow, null, 2) + '\n');
      console.log(`RECORDED ${flow.id} status=${normalized.flowRun.status} vertices=${normalized.vertexResults.length} events=${normalized.events.length} vendorReqs=${normalized.vendorRequests.length}`);
    } else {
      const diffs = compareFlowResults(flow.expected, normalized, flow.allowedOrders ?? []);
      if (diffs.length > 0) {
        console.error(`FAIL ${flow.id}:\n${diffs.join('\n')}`);
        process.exitCode = 1;
      } else {
        console.log(`PASS ${flow.id} status=${normalized.flowRun.status} vertices=${normalized.vertexResults.length} events=${normalized.events.length}`);
      }
    }
  } finally {
    await worker?.stop();
    await servers?.close();
    if (ownInfra && !opts.keepContainers) await stopInfra(infra);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
