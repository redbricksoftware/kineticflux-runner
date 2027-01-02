// Node's side of `job34_templates`: random Handlebars templates, rendered by the renderer of the runner.
// Arguments: seed, number of cases.
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const dist = process.env.KF_NODE_RUNNER_DIST;
const { render } = await import(pathToFileURL(path.join(dist, 'components/template-render/render.js')).href);
const print = console.log;
// `{{log}}` and refused properties write here. The process of the runner ignores that too.
for (const name of ['log', 'info', 'warn', 'error', 'debug']) console[name] = () => {};

let state = Number(process.argv[2]) >>> 0;
const random = () => {
  state = (state + 0x6d2b79f5) >>> 0;
  let t = state;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = (list) => list[Math.floor(random() * list.length)];
const chance = (p) => random() < p;
const some = (max, make, glue = '') => Array.from({ length: Math.floor(random() * (max + 1)) }, make).join(glue);

const KEYS = ['a', 'b', 'items', 'user', 'name', 'first name', '0', '1', 'length', 'true', 'é', 'x-y', 'toHTML', 'constructor', 'this', 'if', '@index', 'lookup'];
const TEXTS = ['', 'x', '<b>&"\'`=</b>', 'Zoë 😀', ' a\n b ', '0', '{{a}}', '\u0000\u2028', 'a.b', 'p1', 'name'];
const NUMBERS = [0, -0, 1, -1, 2.5, 1e21, 1e-7, 123456789012, 0.1];
function value(depth) {
  const kind = Math.floor(random() * (depth > 0 ? 9 : 5));
  if (kind < 2) return pick(TEXTS);
  if (kind === 2) return pick(NUMBERS);
  if (kind === 3) return chance(0.5);
  if (kind === 4) return null;
  if (kind < 7) return Array.from({ length: Math.floor(random() * 4) }, () => value(depth - 1));
  return object(depth - 1);
}
function object(depth) {
  const made = {};
  for (let i = Math.floor(random() * 6); i > 0; i--) made[chance(0.8) ? pick(KEYS.slice(0, 7)) : pick(KEYS)] = value(depth);
  return made;
}

const NAMES = ['a', 'b', 'items', 'user', 'name', '[first name]', '[0]', '0', 'length', 'missing', 'x-y', 'é', 'v', 'i', 'toHTML', 'constructor', '__proto__', '"a"', "'first name'"];
const word = () => (chance(0.85) ? pick(NAMES.slice(0, 5)) : pick(NAMES));
function pathOf() {
  const start = pick(['', '', '', '', '', './', '../', '../../', 'this.', '@root.', 'this/', '']);
  if (chance(0.12)) return pick(['this', '.', '..', '@index', '@key', '@first', '@last', '@../index', '@../key', '@root', '@missing', '@partial-block', '@level']);
  return start + word() + (chance(0.35) ? pick(['.', '/', '.']) + word() : '') + (chance(0.08) ? '.' + word() : '');
}
const LITERALS = ['"t<"', "'u'", '1', '0', '-3', '2.50', 'true', 'false', 'null', 'undefined', '""', '"a"', '"items"'];
function param(depth) {
  const r = random();
  if (r < 0.65) return pathOf();
  if (r < 0.85 || depth === 0) return pick(LITERALS);
  return `(${pick(['lookup', 'lookup', 'lookup', 'missing', 'if', 'a', 'with'])} ${some(3, () => param(depth - 1), ' ')}${hash(depth - 1)})`;
}
const hash = (depth) => (chance(0.15) ? some(2, () => ` ${pick(['a', 'name', 'v', 'includeZero', 'level'])}=${param(Math.max(depth, 0))}`) : '');
const space = () => (chance(0.1) ? pick([' ', '\n', '\t']) : '');
const open = () => '{{' + (chance(0.08) ? '~' : '');
const close = () => space() + (chance(0.08) ? '~' : '') + '}}';
const blockParams = () => (chance(0.15) ? pick([' as |v|', ' as |v i|', ' as |a|', ' as |i v|', ' as ||']) : '');
const PARTIALS = ['p1', 'p2', 'p3', 'some/part', 'missing', '[p 4]', '"p1"'];
function node(depth) {
  const r = random();
  if (r < 0.25) return pick([' ', '\n', 'text', '<i>', '  \n', '\\', '\\\\', '}', '{', '"', 'é😀', '\r\n', ', ', '\t']);
  if (r < 0.5) return open() + (chance(0.1) ? '&' : space()) + pathOf() + close();
  if (r < 0.57) return `{{{${space()}${pathOf()}${space()}}}}`;
  if (r < 0.63) return open() + `${pick(['lookup', 'lookup', 'log', 'missing', 'a', 'if', 'each', 'with', 'helperMissing', 'blockHelperMissing'])} ${some(3, () => param(1), ' ')}${hash(1)}` + close();
  if (r < 0.65) return pick(['{{! a comment }}', '{{!-- {{a}} --}}', '{{!}}', '{{~! x ~}}', '\n  {{! alone }}  \n']);
  if (r < 0.67) return pick(['\\{{a}}', '\\\\{{a}}', '{{{{raw}}}} {{a}} {{{{/raw}}}}', '{{{{a}}}}x{{b}}{{{{/a}}}}', '{{* a}}']);
  if (r < 0.68) return open() + pick(LITERALS) + close();
  if (r < 0.76) return `${chance(0.3) ? '\n  ' : ''}{{${chance(0.05) ? '~' : ''}> ${chance(0.9) ? pick(PARTIALS) : `(lookup . ${param(0)})`}${chance(0.4) ? ' ' + param(1) : ''}${hash(1)}${close()}${chance(0.3) ? '\n' : ''}`;
  if (depth === 0) return 'end';
  if (r < 0.78) return `{{#> ${chance(0.7) ? pick(['p1', 'p2', 'layout', 'missing']) : 'inl'}${hash(1)}}}${nodes(depth - 1)}{{/${'p1'}}}`.replace(/\{\{#> ([^ }]+)([^]*)\{\{\/p1\}\}$/, (_, name, rest) => `{{#> ${name}${rest}{{/${name}}}`);
  if (r < 0.8) return `{{#*inline "${pick(['inl', 'p1'])}"}}${nodes(depth - 1)}{{/inline}}${chance(0.7) ? '{{> inl}}' : ''}`;
  if (r < 0.83) return `{{^${pathOf()}}}${nodes(depth - 1)}{{/a}}`.replace(/\{\{\^([^}]+)\}\}([^]*)\{\{\/a\}\}$/, (_, name, rest) => `{{^${name}}}${rest}{{/${name}}}`);
  if (r < 0.87) { const p = pathOf(); return `{{#${p}${blockParams()}}}${nodes(depth - 1)}${chance(0.3) ? '{{^}}' + nodes(depth - 1) : ''}{{/${p}}}`; }
  const name = pick(['if', 'if', 'if', 'unless', 'each', 'each', 'each', 'with', 'with', 'lookup', 'missing']);
  const line = chance(0.3) ? '\n' : '';
  const params = chance(0.96) ? ' ' + param(1) : pick(['', ` ${param(0)} ${param(0)}`]);
  const other = chance(0.3) ? `${line}${open()}${pick(['else', 'else', '^', `else if ${param(1)}`, `else each ${param(0)}`, `else with ${param(0)} as |v|`])}${close()}${nodes(depth - 1)}` : '';
  return `${line}${open()}#${name}${params}${hash(1)}${blockParams()}${close()}${line}${nodes(depth - 1)}${other}${line}${open()}/${name}${close()}${line}`;
}
const nodes = (depth) => some(4, () => node(depth));
// A half of a character does not exist in the texts of a run.
const whole = (value) => JSON.parse(JSON.stringify(value), (_, v) => (typeof v === 'string' ? v.toWellFormed() : v));
function damaged(text) {
  const at = Math.floor(random() * (text.length + 1));
  return chance(0.5) ? text.slice(0, at) + text.slice(at + 1 + Math.floor(random() * 3)) : text.slice(0, at) + pick(['{{', '}}', '{', '}', '#', '/', '|', '"', '=', '(', '@', '~', '\\', '.', '[']) + text.slice(at);
}

const cases = [];
for (let i = Number(process.argv[3]); i > 0; i--) {
  let template = nodes(3) + node(3);
  if (chance(0.08)) template = damaged(template);
  const partials = {};
  for (const name of ['p1', 'p2', 'p3', 'some/part', 'layout', 'p 4', 'inl']) {
    if (chance(0.5)) partials[name] = chance(0.1) ? damaged(nodes(1)) : name === 'layout' ? `<${nodes(1)}{{> @partial-block}}>` : nodes(chance(0.3) ? 2 : 1);
  }
  const data = chance(0.05) ? null : chance(0.06) ? [value(2), value(2)] : object(3);
  // As the worker reads it from the database.
  const input = whole({ template, data, strictMode: chance(0.15), partials });
  let node_;
  try {
    node_ = { ok: render(input) };
  } catch (err) {
    node_ = { error: err.message.slice(0, 2000) };
  }
  cases.push(whole({ input, node: node_ }));
}
print(JSON.stringify(cases));
