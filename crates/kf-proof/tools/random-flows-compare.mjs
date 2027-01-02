#!/usr/bin/env node
/**
 * Deterministic seeded random whole-flow parity harness (Jobs 29 & 29b).
 *
 * Reads a JSON batch from stdin:
 *   { "flows": [ { "id": "...", "snapshot": {...}, "inputs": {...}, "mockPlan": {...} } ] }
 *
 * Runs each flow against real Node `Executor.runGraph` (with loopback allowed
 * only inside `sandbox-exec -f crates/kf-proof/tools/local-only.sb`) over ONE
 * shared local HTTP mock server, returning JSON results per flow:
 *   { "results": [ { id, status, stepOrder, stepStates, requests, outputs, unsafeSteps, retryable, error } ] }
 */
import http from 'node:http';
import path from 'node:path';
import { registerHooks } from 'node:module';
import { pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const distRoot = nodeRunnerDist;
const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);

registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith('/components/shared/http/fetchPinned.js')) {
      return {
        format: 'module',
        shortCircuit: true,
        source: `
          import { fetch as undiciFetch, FormData as UndiciFormData } from 'undici';
          export const pinnedFetch = undiciFetch;
          export const PinnedFormData = UndiciFormData;
          export async function resolveAndValidatePinnedTarget(rawUrl) {
            const u = new URL(rawUrl);
            return { url: u, addresses: [{ address: u.hostname, family: 4 }] };
          }
          export function buildPinnedAgent() { return undefined; }
          export async function pinnedDispatcherFor() { return undefined; }
        `,
      };
    }
    if (url.endsWith('/shared-dto/dist/network/assertPublicUrl.js') || url.endsWith('/network/assertPublicUrl.js')) {
      return {
        format: 'module',
        shortCircuit: true,
        source: `
          export function stripTrailingDots(h) { return String(h).replace(/\\.+$/, ''); }
          export function assertPublicUrlSync(rawUrl) { return new URL(rawUrl); }
          export async function assertPublicUrlAsync(rawUrl) { return new URL(rawUrl); }
          export async function assertPublicUrlResolved(rawUrl) {
            const u = new URL(rawUrl);
            return { url: u, addresses: [{ address: u.hostname, family: 4 }] };
          }
          export function isPrivateIp() { return false; }
        `,
      };
    }
    return nextLoad(url, context);
  },
});

const rawInput = await new Promise((resolve, reject) => {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (c) => (buf += c));
  process.stdin.on('end', () => resolve(buf));
  process.stdin.on('error', reject);
});

const batch = JSON.parse(rawInput);

const { Executor } = await load('engine/executor.js');
const { Graph } = await load('engine/graph.js');
const { ComponentRegistry } = await load('engine/component-registry.js');
const { mapFlowDataToEngineGraph } = await load('engine/mapFlowDataToEngineGraph.js');
const { MANIFESTS_RAW } = await load('manifests/manifests.generated.js');
const { ManualTrigger } = await load('triggers/manual/manual.trigger.js');
const { WebhookTrigger } = await load('triggers/webhook/webhook.trigger.js');
const { FlowInputTrigger } = await load('triggers/flow-input/flow-input.trigger.js');
const { DataMapperComponent } = await load('components/data-mapper/data-mapper.component.js');
const { IfThenSplitComponent } = await load('components/if-then-split/if-then-split.component.js');
const { FilterComponent } = await load('components/filter/filter.component.js');
const { MergeComponent } = await load('components/merge/merge.component.js');
const { JsonTransformComponent } = await load('components/json-transform/json-transform.component.js');
const { LoggerComponent } = await load('components/logger/logger.component.js');
const { ErrorHandlerComponent } = await load('components/error-handler/error-handler.component.js');
const { HaltComponent } = await load('components/halt/halt.component.js');
const { LoopComponent } = await load('components/loop/loop.component.js');
const { LoopEndComponent } = await load('components/loop/loop-end.component.js');
const { FlowReturn } = await load('components/flow-return/flow-return.component.js');
const { HttpRequestComponent } = await load('components/http-request/http-request.component.js');
const { EffectScope } = await load('engine/repeat-safety.js');
const { LoopExecutor } = await load('engine/loop-executor.js');

const registry = new ComponentRegistry();
for (const [id, cls] of [
  ['generic.manual_trigger', ManualTrigger],
  ['generic.webhook_trigger', WebhookTrigger],
  ['generic.flow_input_trigger', FlowInputTrigger],
  ['core.data-mapper', DataMapperComponent],
  ['core.if-then-split', IfThenSplitComponent],
  ['core.filter', FilterComponent],
  ['core.merge', MergeComponent],
  ['core.json-transform', JsonTransformComponent],
  ['core.logger', LoggerComponent],
  ['core.error-handler', ErrorHandlerComponent],
  ['core.halt', HaltComponent],
  ['core.loop', LoopComponent],
  ['core.loop-end', LoopEndComponent],
  ['core.flow_return', FlowReturn],
  ['kineticflux.http_request', HttpRequestComponent],
]) {
  registry.register(id, cls);
}

const manifestById = new Map();
for (const m of Object.values(JSON.parse(MANIFESTS_RAW))) {
  if (m && typeof m.componentId === 'string') manifestById.set(m.componentId, m);
}

// Single shared HTTP mock server for the whole batch.
let activeMockPlan = {};
let activeRequests = [];
const server = http.createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
  const pathKey = urlObj.pathname;
  activeRequests.push({ method: req.method, path: pathKey, body: body || '' });
  const spec = (activeMockPlan && activeMockPlan[pathKey]) || { status: 200, json: { ok: true, path: pathKey } };
  res.statusCode = spec.status ?? 200;
  res.setHeader('content-type', 'application/json');
  if (spec.headers) {
    for (const [k, v] of Object.entries(spec.headers)) res.setHeader(k, v);
  }
  res.end(JSON.stringify(spec.json ?? { ok: res.statusCode < 400, path: pathKey }));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const baseUrl = `http://127.0.0.1:${port}`;

const rewriteOrigin = (v) => {
  if (typeof v === 'string') return v.replaceAll('https://mock.local', baseUrl);
  if (Array.isArray(v)) return v.map(rewriteOrigin);
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = rewriteOrigin(val);
    return out;
  }
  return v;
};

const results = [];

try {
  for (const flow of batch.flows) {
    activeMockPlan = flow.mockPlan || {};
    activeRequests = [];

    try {
      const rawSnap = rewriteOrigin(flow.snapshot);
      const snap = {
        ...rawSnap,
        nodes: (rawSnap.nodes ?? []).map((n) => ({
          ...n,
          type: n.type ?? 'component',
          data: {
            ...(n.data ?? {}),
            componentId: n.componentId ?? n.data?.componentId,
            componentVersion: n.componentVersion ?? n.data?.componentVersion,
          },
        })),
      };
      const engineGraph = mapFlowDataToEngineGraph(snap);
      const graph = await Graph.load(engineGraph, registry);
      const effects = new EffectScope();
      const events = [];
      const emitter = {
        emit(ev) {
          if (
            ev.type === 'vertex-started' ||
            ev.type === 'vertex-built' ||
            ev.type === 'vertex-failed' ||
            ev.type === 'vertex-failed-handled' ||
            ev.type === 'vertex-skipped'
          ) {
            events.push({
              type: ev.type,
              vertexId: ev.vertexId,
              loopIterationPath: ev.loopIterationPath ?? null,
              ...(ev.type === 'vertex-skipped' ? { reason: ev.reason } : {}),
            });
          }
        },
      };
      const loopExecutor = new LoopExecutor({ graph, parentEmitter: emitter, manifestById });
      const actor = {
        flowRunId: flow.id,
        organizationId: 'org-rand',
        signal: new AbortController().signal,
        effects,
        loopExecutor,
        emit: emitter,
      };
      const res = await effects.run(() =>
        Executor.runGraph(graph, rewriteOrigin(flow.inputs ?? {}), actor, manifestById),
      );
      const stepOrder = events
        .filter((e) => e.type === 'vertex-started')
        .map((e) => (e.loopIterationPath != null ? `${e.vertexId}@${e.loopIterationPath}` : e.vertexId));
      const stepStates = {};
      for (const e of events) {
        if (e.type === 'vertex-started') continue;
        const key = e.loopIterationPath != null ? `${e.vertexId}@${e.loopIterationPath}` : e.vertexId;
        stepStates[key] = e.reason ? `${e.type}: ${e.reason}` : e.type;
      }
      const failures = (res.failures ?? []).map((f) => ({
        vertexId: f.vertexId,
        handled: f.handled === true,
        retryable: f.retryable === true,
      }));
      const unhandled = failures.filter((f) => !f.handled);
      results.push({
        id: flow.id,
        status: res.status,
        stepOrder,
        stepStates,
        requests: activeRequests,
        unsafeSteps: [...effects.unsafeSteps()].sort(),
        retryable: unhandled.length > 0 ? unhandled.some((f) => f.retryable) : false,
        error: res.error ?? null,
        outputs: JSON.parse(JSON.stringify(res.outputs ?? {})),
      });
    } catch (err) {
      results.push({
        id: flow.id,
        status: 'HARNESS_ERROR',
        error: err instanceof Error ? err.stack || err.message : String(err),
        stepOrder: [],
        stepStates: {},
        requests: activeRequests,
        unsafeSteps: [],
        retryable: false,
        outputs: {},
      });
    }
  }
} finally {
  await new Promise((r) => server.close(r));
}

process.stdout.write(JSON.stringify({ results }));
