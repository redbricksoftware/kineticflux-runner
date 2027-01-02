// Node's side of `job34_paths`: random paths on random data, through dotPath, the conditions and the JSONPath of the real runner.
// Arguments: seed, number of cases; or `limits`.
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const load = (rel) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, rel)).href);
const { dotPath } = await load('components/filter/dotPath.js');
const { evaluatePredicate } = await load('components/shared/predicate.js');
const { selectJsonPath } = await load('components/shared/limitedJsonPath.js');

let state = Number(process.argv[2]) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const chance = (p) => random() < p;
const many = (low, high, make) => Array.from({ length: low + Math.floor(random() * (high - low + 1)) }, (_, i) => make(i));

const NAMES = ['a', 'a', 'b', 'b', 'c', 'id', '0', '1', '01', 'length', 'a.b', 'a b', "it's", 'x,y', '*', '..', '^', '~', '$', '$ref', '', 'é', '😀', '1:2', '@string()', '`a', 'undefined', '#0', 'constructor', '__proto__', 'a\\b', '"q"', 'a]b', '-1', 'a;b', '%@%', '?(x)'];
const scalar = () => pick(['', 'a', 'abc', 'é😀', '5', ' 7 ', '0x10', '1e3', 'true', 'null', 0, -0, 1, 5, 1.5, -2, 1e21, 1e-7, true, false, null]);
const value = (depth) => {
  const r = random();
  if (depth === 0 || r < 0.25) return scalar();
  if (r < 0.55) return many(0, 4, () => value(depth - 1));
  return Object.fromEntries(many(0, 4, () => [pick(NAMES), value(depth - 1)]));
};
const int = () => pick(['', '', '0', '1', '2', '-1', '-2', '-9', '9', '-', '00', '+1']);
const quoted = (name) => { const q = pick(["'", "'", '"']); return q + (chance(0.5) ? name.replaceAll(/['"\\]/g, '\\$&') : name) + q; };
const PARTS = [
  () => '.' + pick(NAMES), () => '.' + pick(NAMES), () => '.' + pick(NAMES), () => '[' + quoted(pick(NAMES)) + ']', () => '[' + pick(['0', '1', '2', '-1', '01', '*', 'a', '5']) + ']',
  () => '.*', () => '[*]', () => '..' + pick(NAMES), () => '..*', () => '..', () => '^', () => '~', () => '.^', () => '.~',
  () => '[' + int() + ':' + int() + (chance(0.4) ? ':' + int() : '') + ']',
  () => '[' + many(2, 3, () => quoted(pick(NAMES))).join(pick([',', ', ', ' ,'])) + ']', () => '[' + many(2, 3, () => pick(['0', '1', 'a', 'b', '*', '-1', '0:2', '^'])).join(pick([',', ', '])) + ']',
  () => pick(['.', '']) + '@' + pick(['string', 'number', 'integer', 'scalar', 'boolean', 'object', 'array', 'null', 'other', 'undefined', 'nonFinite', 'jsonReference', 'x']) + pick(['()', '()', '()', '(1)', '(x)']),
  () => '.`' + pick(NAMES), () => pick(['[?(@.a)]', "[?(@.a=='b')]", '[(@.length-1)]', '[?(@.a[0])]', '.$', '[', ']', "'", '"', ';', ' ', '#0', '[#1]']),
];
// A part that exists in the data, most of the time.
const step = (at) => {
  if (at === null || typeof at !== 'object' || chance(0.15)) return [pick(PARTS)(), undefined];
  const keys = Object.keys(at);
  if (!keys.length || chance(0.25)) return [pick(PARTS)(), keys.length ? at[pick(keys)] : undefined];
  const key = pick(keys);
  const written = Array.isArray(at) ? pick([`[${key}]`, `.${key}`, '[*]', '.*', `[${int()}:${int()}]`, `[${key},${pick(keys)}]`]) : pick([`.${key}`, `.${key}`, `[${quoted(key)}]`, `..${key}`, '.*', '[*]', `[${quoted(key)},${quoted(pick(keys))}]`, `[${key},${pick(keys)}]`, `.\`${key}`]);
  return [written, at[key]];
};
const jsonPath = (data) => {
  if (chance(0.7)) {
    let made = pick(['$', '$', '$', '']);
    for (let at = data, n = 1 + Math.floor(random() * 5); n > 0; n--) { const [written, next] = step(at); made += written; at = next; }
    return made.toWellFormed();
  }
  let made = pick(['$', '$', '$', '$', '$', '', 'a', 'b', '$.', '$$']) + many(0, 5, () => pick(PARTS)()).join('');
  if (chance(0.1)) { const at = Math.floor(random() * (made.length + 1)); made = made.slice(0, at) + pick(['.', '[', ']', "'", '"', '^', '~', ',', ';', '\\', '(', ')', ' ']) + made.slice(at); }
  return made.toWellFormed();
};
const dots = (data) => {
  if (chance(0.3)) return anyDots();
  const names = [];
  for (let at = data, n = 1 + Math.floor(random() * 4); n > 0 && at !== null && typeof at === 'object'; n--) { const name = chance(0.1) ? pick(NAMES) : pick([...Object.keys(at), ...(Array.isArray(at) ? ['length'] : [])]) ?? 'a'; names.push(name); at = at[name]; }
  return names.join('.') || 'a';
};
const anyDots = () => many(1, 4, () => pick(NAMES)).join('.') + (chance(0.05) ? '.' : '');
const copy = (made) => JSON.parse(JSON.stringify(made));

// Half of a character cannot be in a text of Rust.
const whole = (made) => (typeof made === 'string' ? made.toWellFormed() : Array.isArray(made) ? made.map(whole) : made && typeof made === 'object' ? Object.fromEntries(Object.entries(made).map(([key, inner]) => [key, whole(inner)])) : made);

if (process.argv[2] === 'limits') {
  const list = (length, make = () => 0) => Array.from({ length }, (_, at) => make(at));
  const deep = (levels, inner) => { let made = inner; for (let n = 0; n < levels; n++) made = { a: made }; return made; };
  const wide = (keys) => Object.fromEntries(list(keys, (at) => ['k' + at, 0]));
  const tries = [
    ['path of 2000', '$' + '.a'.repeat(999) + 'b', { a: 1 }], ['path of 2001', '$' + '.a'.repeat(1000), { a: 1 }], ['path of emoji, 2001', '$.' + '😀'.repeat(999) + 'b', { a: 1 }],
    ['1414 x 1414', '$[*][*]', list(1413, () => list(1413))], ['1416 x 1416', '$[*][*]', list(1416, () => list(1416))],
    ['one name of 4 x 660000', `$[*]['a']`, list(1000, () => 0)], ['long names', `$[*]['${'n'.repeat(1900)}','b']`, list(8200, () => ({ b: 1 }))], ['long names, more', `$[*]['${'n'.repeat(1900)}','b']`, list(8500, () => ({ b: 1 }))],
    ['descend twice', '$..*..*', list(700, () => list(3, () => list(3)))], ['descend three times', '$..*..*..*', deep(60, list(40))], ['descend three times, less', '$..*..*..*', deep(20, list(10))],
    ['deep', '$..a', deep(115, 1)], ['deep, twice', '$..*..a', deep(115, list(60))], ['deep, three times', '$..*..*..a', deep(115, list(9))],
    ['wide, 100 keys', '$[*].*.b', list(150, () => wide(100))], ['passed: 100 keys', '$..[*].b', list(300, () => wide(100))], ['passed: 101 keys', '$..*..b', list(200, () => wide(101))],
    ['passed by many', `$[${list(2000 / 2 - 10, () => '*').join(',')}].b`, wide(2500)], ['passed by fewer', `$[${list(500, () => '*').join(',')}].b`, wide(2500)],
    ['union of 900', `$[${list(900, () => '0').join(',')}]`, [1]], ['parents', '$[*][*]^', list(200, () => list(200))], ['parents of parents', '$[*][*]^^[*]', list(40, () => list(40))], ['parents, more', '$[*][*]^[*]', list(100, () => list(100))], ['parents, less', '$[*][*]^[*]', list(60, () => list(60))],
  ];
  process.stdout.write(JSON.stringify(tries.map(([name, jsonpath, data]) => {
    try {
      return { name, jsonpath, data, node: { count: selectJsonPath(jsonpath, data).length } };
    } catch (error) {
      return { name, jsonpath, data, node: { error: error.message } };
    }
  })), () => process.exit(0));
  await new Promise(() => {});
}

const cases = [];
for (let n = Number(process.argv[3]); n > 0; n--) {
  const data = copy(chance(0.9) ? pick([() => many(1, 4, () => value(3)), () => Object.fromEntries(many(1, 5, () => [pick(NAMES), value(3)]))])() : value(4));
  const field = dots(data);
  const at = dotPath(data, field);
  const predicate = { field, operator: pick(['eq', 'neq', 'contains', 'gt', 'lt', 'in', 'exists']) };
  if (chance(0.9)) predicate.value = copy(chance(0.3) && at !== undefined ? at : predicate.operator === 'in' && chance(0.8) ? many(0, 3, () => (chance(0.4) && at !== undefined ? at : scalar())) : value(1));
  const warnings = [];
  const matches = evaluatePredicate(data, predicate, (event) => warnings.push(event.message), 'IfThenSplit');
  const jsonpath = jsonPath(data);
  let selected;
  try {
    const found = selectJsonPath(jsonpath, data);
    selected = { ok: found === undefined ? null : found, none: found === undefined };
  } catch (error) {
    selected = { error: error.message };
  }
  // As text: the order of the keys counts.
  cases.push({ data, field, predicate, jsonpath, dot: at === undefined ? null : JSON.stringify(at), matches, warning: warnings[0] ?? null, selected: JSON.stringify(whole(selected)) });
}
process.stdout.write(JSON.stringify(cases));
