#!/usr/bin/env node
/**
 * Export what the engine must know of the inputs of every step in runner/dist into
 * `crates/kf-engine/assets/step_input_defaults.json`: type, label, default, when it is active, and
 * what an empty value means (`emptyInputs.ts`, asked here, so that no table is copied by hand).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dist = nodeRunnerDist;
const outFile = path.resolve(__dirname, '../../kf-engine/assets/step_input_defaults.json');

const { loadRunner } = await import(pathToFileURL(path.join(__dirname, 'record-connectors/engine-runner.mjs')).href);
const runner = await loadRunner(dist);

const { emptyRuleOf, changesAtByMethod } = await import(pathToFileURL(path.join(dist, 'engine/emptyInputs.js')).href);

const out = {};
let compCount = 0;
let defCount = 0;
for (const cid of [...runner.byId.keys()].sort()) {
  const cls = runner.byId.get(cid);
  const defs = cls.inputDefinitions ?? [];
  const entries = [];
  for (const d of defs) {
    if (!d || typeof d.name !== 'string') continue;
    const entry = { name: d.name };
    if (d.required === true) entry.required = true;
    entry.type = d.type;
    if (d.displayName !== d.name) entry.label = d.displayName;
    if (d.templateExpressions === false) entry.literal = true;
    const rule = emptyRuleOf(cid, d.name, cls.repeatSafety === 'read-only');
    if (rule !== 'strict') entry.empty = rule;
    if (d.value !== undefined) entry.value = d.value;
    if (d.activeWhen && typeof d.activeWhen === 'object') {
      entry.activeWhen = d.activeWhen;
    }
    entries.push(entry);
    if (d.value !== undefined) defCount++;
  }
  if (cls.changesAt && cls.changesAt !== changesAtByMethod) throw new Error(`${cid}: a changesAt of its own needs a port`);
  out[cid] = {
    name: cls.displayName,
    inputs: entries,
    ...(cls.repeatSafety === 'read-only' ? { readOnly: true } : {}),
    ...(cls.changesAt ? { changesAtByMethod: true } : {}),
    ...(cls.changesByFilter ? { changesByFilter: cls.changesByFilter } : {}),
    ...(cls.deletedPaths ? { deletedPaths: cls.deletedPaths } : {}),
    ...(cls.neverEmptied ? { neverEmptied: cls.neverEmptied } : {}),
  };
  compCount++;
}

fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, JSON.stringify(out));
console.log(`Exported ${defCount} input defaults across ${compCount} components to ${outFile} (${fs.statSync(outFile).size} bytes)`);
