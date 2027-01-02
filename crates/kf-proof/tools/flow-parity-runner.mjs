import { registerHooks } from 'node:module';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { nodeRunnerDist } from './node-runner.mjs';

const distRoot = nodeRunnerDist;
// Only for runs that svc prepares: a built clone of kineticflux-svc beside this repository.
const svcDistRoot =
  process.env.KF_SVC_DIST || path.join(import.meta.dirname, '../../../../kineticflux-svc/dist');
const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);

// Allow Node's real HttpRequestComponent and S3ArtifactStore to connect to local 127.0.0.1
// mock servers during D3 parity tests without modifying runner code.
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

const spec = JSON.parse(rawInput);

if (spec.mode === 'prepare') {
  const { prepareRun } = await import(
    pathToFileURL(path.join(svcDistRoot, 'runs/services/preparedRun.js')).href
  );
  const prepared = prepareRun(spec.flowSnapshot, spec.targetVertexId ?? null);
  process.stdout.write(JSON.stringify(prepared));
  process.exit(0);
}

const { Executor } = await load('engine/executor.js');
const { Graph } = await load('engine/graph.js');
const { ComponentRegistry } = await load('engine/component-registry.js');
const { mapFlowDataToEngineGraph } = await load('engine/mapFlowDataToEngineGraph.js');
const { MANIFESTS_RAW } = await load('manifests/manifests.generated.js');
const { S3ArtifactStore } = await load('artifact-store/s3.js');
const { WebhookTrigger } = await load('triggers/webhook/webhook.trigger.js');
const { ManualTrigger } = await load('triggers/manual/manual.trigger.js');
const { DataMapperComponent } = await load('components/data-mapper/data-mapper.component.js');
const { HttpRequestComponent } = await load('components/http-request/http-request.component.js');
const { CreateFileComponent } = await load('components/create-file/create-file.component.js');
const { RecordArtifactComponent } = await load('components/record-artifact/record-artifact.component.js');
const { TemplateRenderComponent } = await load('components/template-render/template-render.component.js');
const { buildFinalRunResult } = await load('shared/finalRunResult.js');
const { EffectScope } = await load('engine/repeat-safety.js');
const { computeVertexConfigHash } = await import(
  pathToFileURL(path.join(distRoot, '..', 'node_modules/@kineticflux/shared-dto/dist/runs/computeVertexConfigHash.js')).href
);

const registry = new ComponentRegistry();
for (const [id, cls] of [
  ['generic.webhook_trigger', WebhookTrigger],
  ['generic.manual_trigger', ManualTrigger],
  ['core.data-mapper', DataMapperComponent],
  ['kineticflux.http_request', HttpRequestComponent],
  ['kineticflux.create_file', CreateFileComponent],
  ['kineticflux.record_artifact', RecordArtifactComponent],
  ['core.template-render', TemplateRenderComponent],
]) {
  registry.register(id, cls);
}

const manifestById = new Map();
for (const m of Object.values(JSON.parse(MANIFESTS_RAW))) {
  if (m && typeof m.componentId === 'string') {
    manifestById.set(m.componentId, m);
  }
}

const creds = spec.creds ?? {};
const connectorInstanceResolver = async (id) => {
  if (!Object.prototype.hasOwnProperty.call(creds, id)) {
    throw new Error(`ConnectorInstance '${id}' not found`);
  }
  return creds[id];
};

const s3Store = new S3ArtifactStore(async (connId) => {
  const c = await connectorInstanceResolver(connId);
  return c.creds ?? c;
});

const effects = new EffectScope();
const events = [];
const vertexPayloads = [];
const actor = {
  flowRunId: spec.flowRunId,
  organizationId: spec.organizationId,
  actorUserId: spec.actorUserId ?? undefined,
  signal: new AbortController().signal,
  effects,
  emit: {
    emit(ev) {
      events.push({
        type: ev.type,
        vertexId: ev.vertexId ?? null,
        status: ev.status ?? null,
        reason: ev.reason ?? null,
      });
    },
  },
  artifactStore: s3Store,
  connectorInstanceResolver,
  secretValuesByRefId: spec.secretValuesByRefId ? new Map(Object.entries(spec.secretValuesByRefId)) : undefined,
  postVertexPayload: async (_vertexId, dto) => {
    vertexPayloads.push(dto);
  },
};

const engineGraph = mapFlowDataToEngineGraph(spec.flowSnapshot);
const graph = await Graph.load(engineGraph, registry);
const execOpts = spec.seedOutputs ? { seedOutputs: spec.seedOutputs } : undefined;
const result = await Executor.runGraph(graph, spec.inputs ?? {}, actor, manifestById, execOpts);
const finalResult = buildFinalRunResult({
  serializableOutputs: result.serializableOutputs ?? {},
  haltVertexId: result.haltVertexId,
  succeeded: result.status === 'SUCCEEDED',
  failures: result.failures ?? [],
  reducedOutputs: result.reducedOutputs,
  maskedSeeds: result.maskedSeeds,
  unsafeSteps: effects.unsafeSteps(),
});

// Compute vertexConfigHashes with the exact shared-dto function used by Node worker.
const nodes = spec.flowSnapshot.nodes ?? [];
const edges = spec.flowSnapshot.edges ?? [];
const vertexConfigHashes = {};
for (const node of nodes) {
  const incoming = edges
    .filter((e) => e.target === node.id)
    .map((e) => ({
      fromVertexId: e.source,
      fromOutputName: e.sourceHandle,
      toInputName: e.targetHandle,
    }));
  const data = node.data ?? {};
  const componentId = node.componentId ?? data.componentId;
  const manifestVersion = String(
    manifestById.get(componentId)?.version ?? node.componentVersion ?? data.componentVersion ?? 1,
  );
  const vertexInput = {
    componentId,
    manifestVersion,
    data,
  };
  vertexConfigHashes[node.id] = computeVertexConfigHash(vertexInput, incoming);
}

const encodeOut = (v) => {
  if (v && typeof v === 'object' && v.handleType === 'file' && (Buffer.isBuffer(v.bytes) || v.bytes instanceof Uint8Array)) {
    return { ...v, bytes: Buffer.from(v.bytes).toString('base64') };
  }
  if (Array.isArray(v)) return v.map(encodeOut);
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = encodeOut(val);
    return out;
  }
  return v;
};

process.stdout.write(
  JSON.stringify({
    status: result.status,
    outputs: encodeOut(result.outputs ?? {}),
    // What the worker stores in the run: without files and signed links.
    storedOutputs: encodeOut(result.serializableOutputs ?? {}),
    finalResult: encodeOut(finalResult),
    vertexConfigHashes,
    events,
    vertexPayloads: encodeOut(vertexPayloads),
    artifactRecords: result.artifactRecords ?? [],
    failures: result.failures ?? [],
    error: result.error ?? null,
  }),
);
