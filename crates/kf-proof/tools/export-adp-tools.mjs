#!/usr/bin/env node
// Exports the 29 ADP tile descriptor groups from compiled runner/dist into
// crates/kf-engine/data/adp_tools_catalog.json (zero network access).

import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const modUrl = pathToFileURL(path.join(nodeRunnerDist, 'connectors/adp/adp-tools.component.js')).href;
const { TILE_BUILDERS } = await import(modUrl);

const dummyProxy = async () => {
  throw new Error('dummy');
};

const out = {};
for (const [label, builder] of Object.entries(TILE_BUILDERS)) {
  if (typeof builder !== 'function') continue;
  const descriptors = builder(dummyProxy, { raiseOnStatus: false });
  out[label] = descriptors.map((d) => ({
    name: d.name,
    description: d.description,
    inputSchema: d.inputSchema,
  }));
}

const dst = path.join(import.meta.dirname, '../../kf-engine/data/adp_tools_catalog.json');
writeFileSync(dst, JSON.stringify(out, null, 2) + '\n');
console.log(`Exported ${Object.keys(out).length} ADP tile groups, ${Object.values(out).reduce((s, a) => s + a.length, 0)} tools -> ${dst}`);
