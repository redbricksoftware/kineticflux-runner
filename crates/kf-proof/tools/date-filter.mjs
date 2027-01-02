// Node's side of `job30_dates_match_node`: random values, formats and zones, and what the real resolver makes of
// `{{a.v | date(format, zone)}}`. Writes `{ weeks, cases: [[template, value, answer], …] }`. Arguments: seed, cases.
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { readFileSync } from 'node:fs';

const { resolveTemplate } = await import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, 'engine/template-expressions/resolver.js')).href);
// The tz database 2026f changed Cuba. Rust has it, this Node perhaps not yet.
const isOld = process.versions.tz < '2026f';
const zones = Object.keys(JSON.parse(readFileSync(new URL('../../kf-engine/assets/time_zones.json', import.meta.url), 'utf8')).names)
  .filter((name) => !(isOld && ['cuba', 'america/havana'].includes(name)));

let state = Number(process.argv[2] ?? 1) >>> 0;
const random = () => { state = (state + 0x6d2b79f5) >>> 0; let t = state; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const pick = (list) => list[Math.floor(random() * list.length)];
const int = (low, high) => low + Math.floor(random() * (high - low + 1));
const two = (n) => String(n).padStart(2, '0');

const PRESETS = ['iso', 'iso', 'date', 'datestamp', 'datetime', 'timestamp', 'time', 'unix', 'unixms'];
const TOKENS = 'S u SSS s ss uu uuu m mm h hh H HH Z ZZ ZZZ ZZZZ ZZZZZ z a d dd c ccc cccc ccccc E EEE EEEE EEEEE L LL LLL LLLL LLLLL M MM MMM MMMM MMMMM y yy yyyy yyyyyy G GG GGGGG kk kkkk W WW n nn ii iiii o ooo q qq X x D DD DDD DDDD t tt ttt tttt T TT TTT TTTT f ff fff ffff F FF FFF FFFF'.split(' ');
const OTHER = ['-', '/', ' ', ':', '  ', 'é', '😀😀', 'yyy', 'SS', 'b', 'Q', 'GGG', "'", "''", "'at'", "'o''clock'", "'T'", ',', '.'];
const format = () => (random() < 0.3 ? pick(PRESETS) : Array.from({ length: int(1, 6) }, () => (random() < 0.7 ? pick(TOKENS) : pick(OTHER))).join(pick(['', ' ', '-'])));
const zone = () => (random() < 0.15 ? pick(['UTC', 'gmt', '+05:30', '-0330', '+09', '-00:00', '+24:00', 'Mars/Base', '', 'local', 'Z', 'UTC+3', 'PST', 'America/new_york', 'Factory']) : random() < 0.3 ? pick(['America/New_York', 'Europe/Berlin', 'Europe/Dublin', 'Australia/Lord_Howe', 'America/Vancouver', 'Africa/Casablanca', 'Asia/Kathmandu']) : pick(zones));
const year = () => { const r = random(); return r < 0.8 ? String(int(1970, 2099)) : r < 0.9 ? String(int(1, 9999)).padStart(4, '0') : pick(['-', '+']) + String(int(0, 280000)).padStart(6, '0'); };
const date = () => pick([
  () => `${year()}-${two(int(1, 12))}-${two(int(1, 28))}`, () => `${year()}-${two(int(1, 12))}-${two(int(1, 28))}`, () => `${year()}-${two(int(0, 13))}-${two(int(0, 32))}`,
  () => `${int(1970, 2099)}${two(int(1, 12))}${two(int(1, 31))}`, () => `${int(1970, 2099)}-W${two(int(0, 54))}-${int(0, 8)}`, () => `${int(1970, 2099)}W${two(int(1, 53))}`,
  () => `${int(1970, 2099)}-${String(int(0, 367)).padStart(3, '0')}`, () => `${int(1970, 2099)}`, () => `${int(1970, 2099)}-${two(int(1, 12))}`,
])();
const time = () => `${two(random() < 0.05 ? pick([24, 25]) : int(0, 23))}${pick(['', `:${two(int(0, 59))}`, `:${two(int(0, 59))}:${two(random() < 0.05 ? 60 : int(0, 59))}`, `:${two(int(0, 59))}:${two(int(0, 59))}${pick(['.', ','])}${pick(['5', '057', '999999', '001', '29'])}`, `${two(int(0, 59))}${two(int(0, 59))}`, ':00:00'])}`;
const offset = () => pick(['', 'Z', 'z', 'Z', '+02:00', '-0530', '+14', '-00:30', '[Europe/Berlin]', '-05:00[America/New_York]', '[Nowhere/At]', '[UTC]', '+99:99', ' ']);
const value = () => {
  const r = random();
  if (r < 0.25) return pick([() => int(0, 4102444800) * 1000, () => int(-4e9, 8e9) * 1000 + int(0, 999), () => int(-1e7, 1e7) + 0.5, () => int(-863e13, 863e13), () => 8.64e15 + 1, () => -0.5, () => 0])();
  if (r < 0.3) return pick([null, true, {}, [], '', ' ', 'tomorrow', '07/04/2026', '2026-07-04 10:00:00', '2026-07-04T', '2026-7-4', '1751600000', '２０２６-07-04', '2026-07-04T10:00:00Z\n']);
  if (r < 0.33) return pick(['', 'T']) + time() + offset();
  return random() < 0.2 ? date() : `${date()}${pick(['T', 'T', 'T', 't', ' '])}${time()}${offset()}`;
};
const quoted = (text) => `'${text.replace(/[\\']/g, '\\$&')}'`;

const week = new Intl.Locale('en-US');
const cases = [];
for (let n = Number(process.argv[3] ?? 1000); n > 0; n--) {
  const v = value();
  const template = `{{a.v | date(${quoted(format())}${random() < 0.1 ? '' : `, ${quoted(zone())}`})}}`;
  const answer = resolveTemplate(template, { vertexId: 'n', inputName: 'i', inputType: 'STRING', upstreamOutputs: { a: { v } }, now: '2026-12-31T00:00:00.000Z' });
  cases.push([template, v, answer.ok ? answer.value : { code: answer.error.code }]);
}
process.stdout.write(JSON.stringify({ hasWeeks: 'minimalDays' in (week.getWeekInfo?.() ?? week.weekInfo), cases }));
