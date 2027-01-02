// Node's side of `job30_gathered_inputs_match_node`: random values, brought by wires and by
// variables, into the inputs of every step, and what the real `gatherInputsForVertex` makes of them.
// Writes `[{ case, node }, …]` to stdout. Arguments: seed, cases for each step.
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const dist = process.env.KF_NODE_RUNNER_DIST;
const load = (rel) => import(pathToFileURL(path.join(dist, rel)).href);
// The function is private to its module. In memory only.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('/dist/engine/executor.js')) return nextLoad(url, context);
    return { format: 'module', shortCircuit: true, source: `${readFileSync(fileURLToPath(url), 'utf8')}\nexport { gatherInputsForVertex };` };
  },
});
const { gatherInputsForVertex } = await load('engine/executor.js');
const { manifestOf } = await load('engine/index.js');
const { ALL_COMPONENTS } = await load('connectors/index.js');

let state = Number(process.argv[2] ?? 1) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];

const VALUES = [
  null, null, '', ' ', '\u0000', '\u0085', '\ufeff', '\t\n', '.', '..', '/', 'a/../b', '%2e%2E', 'x', 'abc', 'id-1', '#1001', 'a?b=1', 'a#b', 'null', '{}', '[]', '[{}]', '"x"', '12', ' 12 ', '12abc', '0x10', '1e3', '19.99', 'true', 'YES', 'no',
  0, -0, 1, 12, -3, 19.99, 19.99 * 100, 0.00005, 1e21, 1e-7, 1.5, 9007199254740991, -1e10, true, false,
  {}, [], [null], ['a'], [''], { a: 1.5 }, { a: null }, { id: { $nin: [] } }, { id: '' }, { id: 'x' }, { a: { b: [1, 2e21, { c: 'é"' }] } }, [{}], 'line\nbreak', 'a,b=c', 'DELETE', 'GET',
];
const EMPTIES = [null, null, null, '', ' ', '\u0000', '\ufeff', {}, [], [null], { a: null }, { id: '' }, '..', '#1', '?a'];
const value = () => (random() < 0.4 ? pick(EMPTIES) : pick(VALUES));
const FILTERS = ['', '', '', '', "| default('')", "| default(' ')", "| default('x')", "| default('{}')"];
const variable = (from) => `{{${from}.${pick(random() < 0.03 ? ['missing'] : ['v', 'v', 'v', 'w', 'deep.v'])}${pick(FILTERS)}}}`;
const text = (from) => {
  if (random() < 0.02) return pick(['{"id":{{a.v}', '{"id":', '{{a.', '{{nobody.v}}', '{"a":{{a.v}}]']);
  const v = () => variable(from);
  return pick([
    v, v, v, v, () => ` ${v()} `, () => `/a/${v()}`, () => `/a/${v()}/b`, () => `${v()}/`, () => `a${v()}`, () => `${v()}${v()}`, () => `https://h.example/a/${v()}?q=${v()}`,
    () => `https://h.example/a?q=${v()}`, () => `{"id":${v()}}`, () => `{"id":"${v()}"}`, () => `[${v()}]`, () => `Say {"a":${v()}} now`, () => `{"a":${v()}}\n{"b":"${v()}"}`,
    () => `cn=${v()},dc=x`, () => `Hello ${v()}, bye`, v, v, v,
  ])();
};

const perStep = Number(process.argv[3] ?? 6);
const manifests = new Map(ALL_COMPONENTS.map((c) => { const m = manifestOf(c); return [m.componentId, m]; }));
const out = [];
for (const component of ALL_COMPONENTS) {
  const manifest = manifests.get(`${component.vendor}.${component.componentName}`);
  // The steps with rules of their own get more.
  const isSpecial = component.changesByFilter || component.deletedPaths || component.neverEmptied || manifest.inputs.some((i) => i.name === 'url');
  const open = manifest.inputs.filter((i) => ['STRING', 'MULTILINE_STRING', 'DATA', 'INTEGER'].includes(i.type));
  for (let n = 0; n < (component.vendor === 'kineticflux' || component.vendor === 'mongodb' ? 15 : isSpecial ? 3 : 1) * perStep; n++) {
    const chosen = open.length > 0 ? pick(open) : undefined; // gets a value in any case
    const sources = ['a', 'b', 'c'].map((id) => {
      const source = pick(ALL_COMPONENTS);
      return { id, componentId: `${source.vendor}.${source.componentName}`, failed: random() < 0.15, outputs: { v: value(), w: value(), deep: { v: value() }, error: { message: 'no' } } };
    });
    // One or two inputs in most cases, so that one mistake does not hide the next.
    const chance = pick([0.1, 0.2, 0.5]);
    if (manifest.inputs.some((i) => i.name === 'url') && random() < 0.5) sources[0].outputs.v = pick(['.', '..', '%2e', '#1', 'x?y', 'a/../b', 'x']);
    const config = {};
    const edges = [{ source: 'a', sourceHandle: 'v', target: 's', targetHandle: 'trigger' }];
    for (const input of manifest.inputs) {
      const kind = input === chosen ? random() * (chance + 0.1) : random();
      if (input.type === 'CONNECTOR_INSTANCE') config[input.name] = 'conn';
      else if (kind < chance) config[input.name] = input.name === 'url' && random() < 0.7 ? `https://h.example/a/${variable('a')}/b${pick(['', `?q=${variable('b')}`, '#x'])}` : text(pick(['a', 'a', 'b', 'c']));
      else if (kind < chance + 0.15 && input.type === 'DROPDOWN') config[input.name] = pick(input.options ?? ['x'])?.value ?? pick(VALUES);
      else if (kind < chance + 0.2) config[input.name] = pick(VALUES);
      if (random() < chance || (input === chosen && kind > chance)) for (let i = random() < 0.2 ? 2 : 1; i > 0; i--) {
        const from = pick(sources);
        edges.push({ source: from.id, sourceHandle: from.failed ? 'error' : pick(['v', 'v', 'v', 'w', 'gone']), target: 's', targetHandle: input.name, ...(from.failed ? { kind: 'ERROR' } : {}) });
      }
    }
    // Mostly a method that changes something, where there is one.
    if ('method' in config && random() < 0.7) config.method = pick(['DELETE', 'PUT', 'PATCH', 'POST', 'GET']);
    for (const s of sources) if (s.failed) s.outputs = { error: s.outputs.error };
    const given = { componentId: manifest.componentId, config, sources, edges };
    const byId = new Map(ALL_COMPONENTS.map((c) => [`${c.vendor}.${c.componentName}`, c]));
    const vertices = sources.map((s) => ({ id: s.id, componentType: s.componentId, componentClass: byId.get(s.componentId) }));
    const graph = {
      vertices,
      getVertex: (id) => vertices.find((v) => v.id === id),
      isSameForEveryItem: () => false,
      incomingEdges: () => edges.map((e) => ({ fromVertexId: e.source, fromOutput: e.sourceHandle, toInput: e.targetHandle, kind: e.kind ?? 'DATA' })),
    };
    const warnings = [];
    const plain = JSON.parse(JSON.stringify(given));
    let node;
    try {
      const got = gatherInputsForVertex(
        { id: 's', componentType: manifest.componentId, componentClass: component, config: plain.config }, graph,
        Object.fromEntries(plain.sources.map((s) => [s.id, s.outputs])), {}, manifests,
        { runStartedAt: '2026-12-31T00:00:00.000Z', logEmit: (_, { message }) => warnings.push(message) },
        new Map(sources.map((s) => [s.id, s.failed ? 'FAILED_HANDLED' : 'BUILT'])),
      );
      node = { inputs: got.inputs, failures: [...got.errorPayloadInputs].sort(), refusal: got.refusal ? [got.refusal.code, got.refusal.message] : null };
    } catch (e) {
      node = { error: [e.detail?.code ?? e.name, e.message] };
    }
    out.push({ case: given, node: { ...node, warnings: warnings.sort() } });
  }
}
process.stdout.write(JSON.stringify(out));
