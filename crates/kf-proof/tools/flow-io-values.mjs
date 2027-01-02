// Node's side of `job29b_declared_field_values_match_node`: what the real `flowIoFieldToZod`
// makes of each value. Reads `[[field, value?], …]`, writes one answer per line of it.
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
const dist = process.env.KF_NODE_RUNNER_DIST;
const { flowIoFieldToZod } = await import(pathToFileURL(join(dist, '../node_modules/@kineticflux/shared-dto/dist/shared/utils/flowIoToZod.js')).href);
const cases = JSON.parse(readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(cases.map(([field, ...value]) => {
  let schema;
  try { schema = flowIoFieldToZod(field); } catch { return { bad: true }; }
  const r = schema.safeParse(value.length > 0 ? value[0] : undefined);
  if (!r.success) return { refused: true };
  return r.data === undefined ? { none: true } : { value: r.data };
})));
