// Node's side of `job34_csv`: random texts and rows through the real CSV step, and through the CSV of the file step.
// Arguments: seed, number of cases.
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const load = (rel) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, rel)).href);
const { CsvParserComponent } = await load('components/csv-parser/csv-parser.component.js');
const { serializeCsv } = await load('components/shared/file-serializers/csvSerializer.js');
// Papa Parse says here that it has renamed a column.
console.warn = () => {};

let state = Number(process.argv[2]) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const chance = (p) => random() < p;
const many = (low, high, make) => Array.from({ length: low + Math.floor(random() * (high - low + 1)) }, (_, i) => make(i));

const DELIMITERS = [',', ',', ';', '\t', '\\t', '|', '', '||', ' ', '"', '\n', 'é', 'a', '\\t;', '\u001e', '$', '\ufeff'];
const QUOTES = ['"', '"', "'", '', '$', '``', '😀', '|', '.', 'é', '$&', "$'"];
const WORDS = ['a', 'b', 'a_1', 'id', '10', '2', '__proto__', '__parsed_extra', '', ' a', 'é😀', '\ufeffa', '0', '01', '4294967295', 'constructor'];
const digit = () => String(Math.floor(random() * 10));
const two = (low, high) => String(low + Math.floor(random() * (high - low + 1))).padStart(2, '0');
const date = () => `${pick(['2026', '2024', '2023', '0000', '0099', '1969', '9999', '1900'])}-${two(0, 13)}-${two(0, 32)}T${two(0, 25)}:${two(0, 59)}${chance(0.7) ? ':' + two(0, 59) + (chance(0.5) ? '.' + many(1, 5, digit).join('') : '') : ''}${chance(0.6) ? 'Z' : pick(['+', '-']) + two(0, 25) + ':' + two(0, 59)}`;
const number = () => pick(['', '-', '+', ' ', '\u00a0']) + pick(['1', '0', '007', '12345678901234567890', '9007199254740991', '9007199254740993', '3.50', '.5', '5.', '1e3', '1E-7', '2e400', '-0', '0x10', '1,5', 'Infinity', 'NaN']) + pick(['', '', ' ', '\u0085']);
const text = () => pick([() => pick(WORDS), () => pick(WORDS), number, date, () => pick(['true', 'TRUE', 'True', 'false', 'null', '=1+1', '-x', '@a', '\tx', ' x ', 'x y', '\ufeff', '$&', "$'", '$$'])])();

function csvText(delimiter, quote) {
  const real = delimiter.replaceAll('\\t', '\t') || pick([',', ';', '\t', '|']);
  const q = quote || '"';
  const end = pick(['\n', '\r\n', '\r']);
  const field = () => {
    const inner = chance(0.1) ? text() + pick([real, end, q, q + q, ' ']) + text() : text();
    if (chance(0.25)) return q + (chance(0.9) ? inner.replaceAll(q, () => q + q) : inner) + q + (chance(0.15) ? pick([' ', 'x', q, '\t ', '\ufeff']) : '');
    return inner;
  };
  const width = 1 + Math.floor(random() * 4);
  let made = (chance(0.08) ? '\ufeff' : '') + many(0, 7, () => (chance(0.12) ? pick(['', ' ', real]) : many(chance(0.8) ? width : 1, width + (chance(0.15) ? 2 : 0), field).join(real))).join(chance(0.95) ? end : '\n') + (chance(0.5) ? end : '');
  if (chance(0.2)) { const at = Math.floor(random() * (made.length + 1)); made = made.slice(0, at) + pick([q, real, end, '\n', '\r', '"', ' ']) + made.slice(at); }
  // Halves of a character do not exist in the texts of a run.
  return made.toWellFormed();
}
const value = (depth) => {
  const r = random();
  if (r < 0.5 || depth === 0) return chance(0.7) ? text() : pick([0, -0, 1.5, 1e21, 1e-7, true, false, null, '', -5]);
  if (r < 0.75) return many(0, 3, () => value(depth - 1));
  return Object.fromEntries(many(0, 3, () => [pick(WORDS), value(depth - 1)]));
};

const component = new CsvParserComponent();
const cases = [];
for (let n = Number(process.argv[3]); n > 0; n--) {
  const inputs = { operation: chance(0.65) ? 'parse' : 'stringify' };
  const delimiter = chance(0.3) ? ',' : pick(DELIMITERS);
  const quote = chance(0.5) ? '"' : pick(QUOTES);
  if (delimiter !== ',' || chance(0.5)) inputs.delimiter = delimiter;
  if (quote !== '"' || chance(0.5)) inputs.quoteChar = quote;
  if (chance(0.5)) inputs.header = chance(0.5);
  if (chance(0.5)) inputs.dynamicTyping = chance(0.8);
  inputs.data = chance(0.02) ? pick([null, 5, {}, true]) : inputs.operation === 'parse' ? csvText(delimiter, quote) : many(0, 5, () => pick([() => value(1), () => many(0, 4, () => value(1)), () => Object.fromEntries(many(0, 4, () => [pick(WORDS), value(1)]))])());
  // Papa Parse never converts the cells of a column with the name of something every object has. Rust does.
  if (inputs.dynamicTyping && typeof inputs.data === 'string') inputs.data = inputs.data.replaceAll('constructor', 'column');
  const case_ = JSON.parse(JSON.stringify({ inputs }));
  try {
    case_.node = { ok: await component.build({ inputs: structuredClone(case_.inputs) }) };
  } catch (error) {
    case_.node = { error: error.message };
  }
  if (inputs.operation === 'stringify') case_.file = serializeCsv(case_.inputs.data).toString('utf8');
  // As text: the order of the keys counts.
  cases.push({ inputs: case_.inputs, node: JSON.stringify(case_.node), file: case_.file });
}
process.stdout.write(JSON.stringify(cases));
