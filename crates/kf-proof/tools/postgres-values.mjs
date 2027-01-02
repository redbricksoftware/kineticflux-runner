// Node's side of `job34_postgres_texts_match_node`: random texts that a server could send, for each type, and what
// the parsers of the real runner make of them. Writes `[[oid, text, json or null for an error], …]`.
// Arguments: seed, texts for each type. Run with TZ=UTC, as the runner does.
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const load = (rel) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, rel)).href);
const { limitedPostgresTypes } = await load('components/shared/net/postgresValues.js');
const { DatabaseReplyLimit } = await load('components/shared/net/databaseReplyLimit.js');

let state = Number(process.argv[2] ?? 1) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const int = (low, high) => low + Math.floor(random() * (high - low + 1));
const two = (n) => String(n).padStart(2, '0');

const number = () => pick([() => String(int(-1000, 1000)), () => String(int(-1e9, 1e9) / 1000), () => `${int(-99, 99)}e${int(-330, 330)}`, () => pick(['NaN', 'Infinity', '-Infinity', '0', '-0', '.5', '5.', '1e', '1e+', '+7', '9223372036854775807', '123456789012345680000', '0x10', 'inf', '1_000', '']), () => '9'.repeat(int(1, 400))])();
const year = () => pick([() => int(1900, 2100), () => two(int(0, 99)), () => String(int(0, 120)).padStart(4, '0'), () => int(1000, 99999), () => pick([275759, 275760, 275761, 262142, 262143, 294276, 5874897, '9'.repeat(40)])])();
const date = () => `${year()}-${two(random() < 0.9 ? int(1, 12) : int(0, 99))}-${two(random() < 0.9 ? int(1, 31) : int(0, 99))}`;
const time = () => `${two(random() < 0.95 ? int(0, 24) : int(0, 99))}:${two(int(0, 60))}:${two(int(0, 60))}${pick(['', '', `.${int(0, 999999)}`, `.${two(int(0, 99))}5`, '.0005'])}`;
const zone = () => pick(['', '', '+00', '-05', '+05:30', '-04:56:02', 'Z', '+', '-3', '+99999999999999999', '+0530', ' +02']);
const stamp = () => (random() < 0.1 ? pick(['infinity', '-infinity', '31.01.2024 10:11:12', '31/01/2024', '']) : `${date()} ${time()}${zone()}${random() < 0.15 ? ' BC' : ''}`);
const span = () => {
  if (random() < 0.15) return pick(['', '@ 1 year 2 days 3 hours 4 mins 5.6 secs', '1-0 +2 +3:04:05.6', 'P1Y2DT3H4M5.6S', '+1-2 +3 +4:05:06', '00:00:00', '-00:00:00.5', '1 year 1 year', '2 days 1 year']);
  const parts = [[() => `${int(-9, 9)} ${pick(['year', 'years'])}`, 0.4], [() => `${int(-9, 9)} ${pick(['mon', 'mons'])}`, 0.4], [() => `${int(-99, 99)} ${pick(['day', 'days'])}`, 0.5], [() => `${pick(['', '', '-', '+'])}${time()}`, 0.7]];
  return parts.filter(([, chance]) => random() < chance).map(([make]) => make()).join(pick([' ', ' ', '  ', '']));
};
const point = () => `(${number()},${number()})`;
const circle = () => `<${point()},${number()}>`;
const bytes = () => pick([() => `\\x${Array.from({ length: int(0, 8) }, () => pick([...'0123456789abcdefABCDEF'])).join('')}`, () => Array.from({ length: int(0, 8) }, () => pick(['a', '\\\\', '\\000', '\\377', '\\400', '\\777', 'é', ' ', '\\'])).join('')])();
const bool = () => pick(['t', 'f', 'true', 'TRUE', 'yes', 'on', '1', '0', 'T', '']);
const plain = { 16: bool, 17: bytes, 20: number, 21: number, 23: number, 26: number, 700: number, 701: number, 600: point, 718: circle, 1082: () => `${date()}${random() < 0.15 ? ' BC' : ''}`, 1114: stamp, 1184: stamp, 1186: span };
const arrays = { 1000: bool, 1001: bytes, 1005: number, 1007: number, 1016: number, 1017: point, 1021: number, 1022: number, 1231: number, 1115: stamp, 1182: date, 1185: stamp, 1187: span, 1009: () => pick(['a', 'NULL', '', 'a b', 'é"', '\\', '{}', ',']) };
const list = (element, depth = 0) => `{${Array.from({ length: int(0, 3) }, () => (depth < 2 && random() < 0.2 ? list(element, depth + 1) : random() < 0.1 ? 'NULL' : random() < 0.8 ? `"${element().replace(/["\\]/g, '\\$&')}"` : element())).join(',')}}`;
const MARKS = [...'0123456789-+:. ,(){}<>"\\/TZBCeE', 'é', '😀', '\n', '\u2028', '\u00a0', '\ufeff', '\u0085', '٣', ' BC', '99999999999999999999'];
function spoil(text) {
  const chars = [...text];
  for (let n = int(1, 3); n > 0; n--) {
    const at = int(0, chars.length);
    pick([() => chars.splice(at, 1), () => chars.splice(at, 0, pick(MARKS)), () => chars.splice(at, 1, pick(MARKS)), () => chars.splice(at)])();
  }
  return chars.join('');
}

const out = [];
for (const [oid, make] of [...Object.entries(plain), ...Object.entries(arrays).map(([id, element]) => [id, () => list(element)])]) {
  const parse = limitedPostgresTypes(new DatabaseReplyLimit({ server: 'Postgres', maxRows: 1e9 })).getTypeParser(Number(oid));
  for (let n = Number(process.argv[3] ?? 100); n > 0; n--) {
    // A circle is cut by the halves of an emoji in JavaScript.
    const text = random() < 0.003 ? make() + ' '.repeat(1000) : random() < 0.5 ? spoil(make()) : make();
    if (oid === '718' && text.includes('😀')) continue;
    let json = null;
    try { json = JSON.stringify(parse(text)) ?? 'undefined'; } catch { /* an error */ }
    out.push([Number(oid), text.isWellFormed() ? text : '', text.isWellFormed() ? json : undefined]);
  }
}
process.stdout.write(JSON.stringify(out.filter(([, , json]) => json !== undefined)));
