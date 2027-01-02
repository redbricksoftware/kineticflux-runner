#!/usr/bin/env node
// What a model is told about each connector action that an agent may use as a tool, made by the functions of the Node
// runner itself, into crates/kf-engine/assets/connector_tools.json.
// Usage: KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/export-connector-tools.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = process.env.KF_NODE_RUNNER_DIST;
const load = (file) => import(pathToFileURL(file).href);
const { loadRunner } = await load(path.join(here, 'record-connectors/engine-runner.mjs'));
const { deriveToolFromComponent } = await load(path.join(dist, 'components/connector-toolset/derive-tools.js'));
const { computeToolEligibility } = await load(path.join(dist, 'engine/tool-eligibility.js'));
const runner = await loadRunner(dist);

const tools = {};
for (const id of [...runner.byId.keys()].sort()) {
  const component = runner.byId.get(id);
  if (component.componentCategory !== 'CONNECTOR' || !computeToolEligibility(component)) continue;
  const tool = deriveToolFromComponent({ component, connectorInstanceId: '', override: undefined, parentCtx: {} });
  const secretOutputs = (component.outputDefinitions ?? []).filter((o) => o.secret === true && (o.type === 'HANDLE' || o.type === 'DATA')).map((o) => o.name);
  tools[id] = { description: tool.description, inputSchema: tool.inputSchema, ...(secretOutputs.length > 0 ? { secretOutputs } : {}) };
}
const out = path.join(here, '../../kf-engine/assets/connector_tools.json');
fs.writeFileSync(out, JSON.stringify(tools));
console.log(`${Object.keys(tools).length} tools, ${fs.statSync(out).size} bytes, with secret outputs: ${Object.entries(tools).filter(([, t]) => t.secretOutputs).map(([id, t]) => `${id} ${t.secretOutputs}`)}`);
