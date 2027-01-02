#!/usr/bin/env node
/**
 * Bundles all 920 A11 Zod input schemas into a single sorted, minified JSON file
 * at `crates/kf-engine/data/input_schemas_v1.json`.
 *
 * Reads them from `crates/kf-proof/recordings/input-schemas/schemas/`.
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DISK_DIR = path.join(REPO_ROOT, 'crates/kf-proof/recordings/input-schemas/schemas');
const OUT_FILE = path.join(REPO_ROOT, 'crates/kf-engine/data/input_schemas_v1.json');

const bundle = {};
for (const file of readdirSync(DISK_DIR).filter((f) => f.endsWith('.json'))) {
  const doc = JSON.parse(readFileSync(path.join(DISK_DIR, file), 'utf8'));
  bundle[doc.componentId] = doc;
}
const sorted = Object.fromEntries(Object.keys(bundle).sort().map((id) => [id, bundle[id]]));
const out = JSON.stringify(sorted) + '\n';
writeFileSync(OUT_FILE, out, 'utf8');
console.log(`BUNDLED ${Object.keys(sorted).length} schemas -> ${OUT_FILE} (${Buffer.byteLength(out, 'utf8')} bytes)`);
