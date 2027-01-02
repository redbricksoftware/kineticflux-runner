#!/usr/bin/env node
/**
 * Export Zod v4 `outputSchema` definitions for all connector components in runner/dist
 * into `crates/kf-engine/assets/connector_output_schemas.json`.
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/export-output-schemas.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dist = nodeRunnerDist;
const outFile = path.resolve(__dirname, '../../kf-engine/assets/connector_output_schemas.json');

const { loadRunner } = await import(pathToFileURL(path.join(__dirname, 'record-connectors/engine-runner.mjs')).href);
const runner = await loadRunner(dist);

function ser(z) {
  if (!z) return { k: 'any' };
  const def = z._zod?.def ?? z._def;
  const t = def?.type ?? def?.typeName;
  switch (t) {
    case 'any':
    case 'unknown':
    case 'custom':
      return { k: 'any' };
    case 'string':
      return { k: 'string' };
    case 'number': {
      const node = { k: 'number' };
      for (const c of def.checks ?? []) {
        const cd = c._zod?.def ?? c._def ?? c;
        if (cd.check === 'number_format') {
          if (cd.format === 'safeint') node.safeint = true;
          else if (cd.format === 'int') node.int = true;
          else throw new Error(`Unsupported number_format check in outputSchema: ${String(cd.format)}`);
        } else if (cd.check === 'greater_than') {
          node.min = cd.value;
          if (cd.inclusive === false) node.minExclusive = true;
        } else if (cd.check === 'less_than') {
          node.max = cd.value;
          if (cd.inclusive === false) node.maxExclusive = true;
        } else {
          throw new Error(`Unsupported number check in outputSchema: ${String(cd.check)}`);
        }
      }
      return node;
    }
    case 'boolean':
      return { k: 'boolean' };
    case 'literal': {
      const vals = def.values ?? (def.value !== undefined ? [def.value] : []);
      return { k: 'literal', values: vals };
    }
    case 'enum': {
      const vals = def.values ?? (def.entries ? Object.values(def.entries) : []);
      return { k: 'enum', values: vals };
    }
    case 'optional':
      return { k: 'optional', inner: ser(def.innerType) };
    case 'nullable':
      return { k: 'nullable', inner: ser(def.innerType) };
    case 'default':
      return { k: 'optional', inner: ser(def.innerType) };
    case 'array':
      return { k: 'array', elem: ser(def.element ?? def.type) };
    case 'record':
      return { k: 'record', val: ser(def.valueType) };
    case 'union':
      return { k: 'union', options: (def.options ?? []).map(ser) };
    case 'object': {
      const fields = {};
      for (const [k, v] of Object.entries(def.shape ?? {})) {
        fields[k] = ser(v);
      }
      return { k: 'object', fields };
    }
    default:
      throw new Error(`Unsupported Zod outputSchema node type: ${String(t)}`);
  }
}

const out = {};
let count = 0;
for (const cid of [...runner.byId.keys()].sort()) {
  const cls = runner.byId.get(cid);
  if (cls.componentCategory !== 'CONNECTOR' || !cls.outputSchema) continue;
  out[cid] = {
    vendor: cls.vendor,
    displayName: cls.vendorDisplayName || cls.vendor,
    schema: ser(cls.outputSchema),
  };
  count++;
}

fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, JSON.stringify(out));
console.log(`Exported ${count} connector outputSchemas to ${outFile} (${fs.statSync(outFile).size} bytes)`);
