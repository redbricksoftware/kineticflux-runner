// Node's side of `job34_mapper_with_model`: random mappings that ask a language model, run through the real Data
// Mapper component with a model of scripted answers. Writes what the model was asked, what was recorded and the result.
// Arguments: seed, number of cases.
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const load = (rel) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, rel)).href);
const { DataMapperComponent } = await load('components/data-mapper/data-mapper.component.js');
const { disposeJsTransformPool } = await load('components/data-mapper/transforms/jsTransform.js');
const { LlmClientError } = await load('engine/llm.js');
const { BudgetExceededError } = await load('engine/budget.js');

let state = Number(process.argv[2] ?? 1) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const chance = (p) => random() < p;
const many = (low, high, make) => Array.from({ length: low + Math.floor(random() * (high - low + 1)) }, (_, i) => make(i));

const NAMES = ['name', 'total', 'tags', 'a b', '10', '2'];
const leaf = () => pick(['x', '', 'Grüße 😀', 'a "q" \\ {b: [1,2]}', '{{$.name}}', 0, -0, 1.5, 1e21, 1e-7, 12, true, false, null, [], {}]);
const value = (depth = 0) => (depth < 2 && chance(0.3) ? (chance(0.5) ? many(0, 3, () => value(depth + 1)) : Object.fromEntries(many(0, 3, () => [pick(NAMES), value(depth + 1)]))) : leaf());
const record = () => (chance(0.9) ? Object.fromEntries(many(0, 5, () => [pick(NAMES), value()])) : value());
const PATHS = ['$.name', '$.total', '$.tags', '$.tags[0]', '$.a.b', '$', '$.missing', '$[', '$.tags[', '$..x', '$.name.first'];
const place = () => pick([...PATHS, 'name', '', ' $.name ']);
const prompt = (extra = []) => many(1, 4, () => pick(['Sum up ', 'and ', '{{', '}}', `{{${place()}}}`, `{{${pick([...PATHS, ...extra])}}}`, '\n'])).join('');
const bindings = (text) => { const used = [...text.matchAll(/\{\{([^{}]*)\}\}/g)].map((m) => m[1].trim()); return chance(0.6) ? [] : used.filter(() => chance(0.85)).concat(chance(0.2) ? ['$.other'] : []); };
const schema = (depth = 0) => (depth < 2 && chance(0.4) ? (chance(0.3) ? { kind: 'array', element: schema(depth + 1), optional: chance(0.4) } : { kind: 'object', fields: Object.fromEntries(many(0, 3, () => [pick(NAMES), schema(depth + 1)])), optional: chance(0.4) }) : { kind: 'scalar', scalarType: pick(['string', 'number', 'boolean']), optional: chance(0.5) });
const fitting = (tree) => (tree.kind === 'array' ? many(0, 2, () => fitting(tree.element)) : tree.kind === 'object' ? Object.fromEntries(Object.entries(tree.fields).filter(([, f]) => !f.optional || chance(0.6)).map(([k, f]) => [k, fitting(f)])) : tree.scalarType === 'string' ? pick(['s', '']) : tree.scalarType === 'number' ? pick([1, 2.5]) : chance(0.5));

function newCase() {
  const ai = chance(0.45);
  const open = { kind: 'object', fields: {}, optional: false };
  const target = ai ? schema() : open;
  const config = { mode: ai ? 'ai' : 'manual', source: { kind: 'manual', inferred: open }, target: { kind: 'manual', inferred: target }, mappings: [], dynamicFields: [], outputMode: pick(['single', 'wrapInArray']), errorMode: pick(['fail', 'emitEmpty', 'fallback']) };
  if (chance(0.5)) config.fallbackPayload = { fallback: 1 };
  if (ai) {
    const text = prompt();
    config.ai = { model: 'm', prompt: text, bindings: chance(0.4) ? 'wholePayload' : bindings(text), ...(chance(0.5) ? { temperature: pick([0, 0.2, 1]) } : {}) };
  } else {
    const names = many(1, 3, (i) => `f${i}`);
    config.dynamicFields = names.map((name, i) => {
      const earlier = names.slice(0, i).map((n) => `$dynamic.${n}`);
      if (chance(0.25)) return { id: name, name, scope: '$', outputType: 'string', kind: 'template', template: { tokens: [{ kind: 'literal', value: 't:' }, { kind: 'fieldRef', path: pick([...PATHS, ...earlier]) }] } };
      const text = prompt(earlier);
      return { id: name, name, scope: chance(0.03) ? '$.lines[*]' : '$', outputType: pick(['string', 'number', 'boolean']), kind: 'llm', llm: { model: 'm', prompt: text, bindings: bindings(text), ...(chance(0.5) ? { temperature: 0.3 } : {}) } };
    });
    config.mappings = names.map((name, i) => ({ id: `m${i}`, scope: '$', sourcePath: `$.$dynamic.${name}`, targetPath: `$.${name}`, transforms: [] }));
  }
  const usage = () => ({ inputTokens: pick([0, 3, 100]), outputTokens: pick([0, 7]), ...(chance(0.2) ? { cacheReadTokens: 5 } : {}) });
  const answer = () => {
    if (chance(0.12)) return { error: { status: pick([400, 401, 429, 500, 503]), message: 'The model said no', ...(chance(0.5) ? { usage: usage() } : {}) } };
    const data = ai ? (chance(0.75) ? fitting(target) : value()) : chance(0.9) ? { value: value() } : value();
    return { data, usage: usage() };
  };
  return { config, source: chance(0.35) ? many(0, 3, record) : record(), answers: many(12, 12, answer), model: pick(['gpt-4o', 'gpt-5', 'claude-opus-4-8']), hasModel: chance(0.96), budget: chance(0.15) ? pick([0, 1, 2]) : 99 };
}

const out = [];
for (let n = Number(process.argv[3] ?? 50); n > 0; n--) {
  const test = JSON.parse(JSON.stringify(newCase()));
  const calls = [];
  const recorded = [];
  const warnings = [];
  const answers = structuredClone(test.answers);
  const llm = {
    provider: test.model.startsWith('claude') ? 'anthropic' : 'openai',
    model: test.model,
    async extractJson(messages, schemaOfAnswer, { temperature }) {
      calls.push({ messages: messages.map(({ role, text }) => [role, text]), schema: schemaOfAnswer, temperature: temperature ?? null });
      const next = answers.shift();
      if (next.error) throw new LlmClientError(next.error.message, this.provider, next.error.status, next.error.usage ? { usage: next.error.usage } : {});
      return { data: next.data, usage: next.usage, stopReason: 'end_turn' };
    },
  };
  let asked = 0;
  const ctx = {
    inputs: { source: structuredClone(test.source), config: structuredClone(test.config), ...(test.hasModel ? { llm } : {}) },
    signal: new AbortController().signal,
    budget: { assertCanProceed: async () => { if (asked++ >= test.budget) throw new BudgetExceededError('org'); } },
    emit: (log) => warnings.push(log.message),
    recordLlmUsage: (usage) => recorded.push(usage),
  };
  let node;
  try {
    const { result } = await new DataMapperComponent().build(ctx);
    node = { ok: JSON.stringify(result) ?? 'undefined' };
  } catch (e) {
    node = { error: e.message, retryable: e.retryable === true };
  }
  out.push({ ...test, calls, recorded, warnings, node, asked });
}
await disposeJsTransformPool().catch(() => {});
process.stdout.write(JSON.stringify(out));
