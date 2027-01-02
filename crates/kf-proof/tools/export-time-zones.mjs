// Writes `crates/kf-engine/assets/time_zones.json`: the names of time zones that Node accepts (ICU also knows
// old ones such as `PST`), and how `Intl` calls the time in each of them ("EDT", "Eastern Daylight Time").
// A zone without a name of its own for an offset is written as `GMT-4`, and is left out here.
//   node export-time-zones.mjs <file with the names of the tz database, one in a line> > time_zones.json
import { readFileSync } from 'node:fs';

const known = readFileSync(process.argv[2], 'utf8').split('\n').filter(Boolean);
const byLower = new Map(known.map((name) => [name.toLowerCase(), name]));
const letters = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'];
const three = letters.flatMap((a) => letters.flatMap((b) => letters.map((c) => a + b + c)));
const resolved = (timeZone) => {
  try { return new Intl.DateTimeFormat('en-US', { timeZone }).resolvedOptions().timeZone; } catch { return undefined; }
};

const DAY = 86_400_000;
const names = {};
function periods(timeZone) {
  const format = (timeZoneName) => new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName, year: 'numeric' });
  const [short, long, offset] = ['short', 'long', 'longOffset'].map(format);
  const part = (formatter, at) => formatter.formatToParts(at).find((p) => p.type === 'timeZoneName').value;
  const at = (ms) => `${part(offset, ms).slice(3)}|${part(short, ms)}|${part(long, ms)}`;
  const result = [{ from: null, names: {} }];
  let before = null;
  const times = [];
  for (let ms = Date.UTC(1850, 0, 1); ms < Date.UTC(2101, 0, 1); ms += (ms < 0 ? 28 : 7) * DAY) times.push(ms);
  for (const ms of times) {
    const now = at(ms);
    if (now === before) continue;
    before = now;
    const [off, ...called] = now.split('|');
    const entry = JSON.stringify(called.map((name) => (/^GMT[+-]/.test(name) ? null : name)));
    let period = result.at(-1);
    if (period.names[off] !== undefined && period.names[off] !== entry) {
      let [low, high] = [ms - 28 * DAY, ms];
      while (high - low > 1) {
        const middle = Math.floor((low + high) / 2);
        if (at(middle) === now) high = middle; else low = middle;
      }
      result.push((period = { from: high, names: {} }));
    }
    period.names[off] = entry;
  }
  // The names that ICU has for a group of zones end with the year 9999, those of one zone do not.
  const last = { from: 253_402_300_740_000, names: {} };
  for (let month = 0; month < 12; month++) {
    const [off, ...called] = at(Date.UTC(12_000, month, 15)).split('|');
    last.names[off] = JSON.stringify(called.map((name) => (/^GMT[+-]/.test(name) ? null : name)));
  }
  if (Object.entries(last.names).some(([off, entry]) => result.at(-1).names[off] !== entry)) result.push(last);
  return result.map(({ from, names }) => [from, Object.fromEntries(Object.entries(names).filter(([, v]) => v !== '[null,null]').map(([k, v]) => [k, JSON.parse(v)]))]);
}

const sets = [];
for (const name of [...known, ...three]) {
  const zone = resolved(name);
  const lower = name.toLowerCase();
  if (zone === undefined || names[lower]) continue;
  const own = byLower.get(lower) ?? byLower.get(zone.toLowerCase());
  if (own === undefined) { console.error(`no rules for ${name} (${zone})`); continue; }
  // Not of the zone that it stands for: `Etc/Greenwich` stands for UTC and has names of its own.
  const text = JSON.stringify(periods(name));
  if (!sets.includes(text)) sets.push(text);
  names[lower] = [own, sets.indexOf(text)];
}
console.error(`${Object.keys(names).length} names, ${sets.length} sets; tz ${process.versions.tz}, refused: ${known.filter((n) => resolved(n) === undefined).join(' ')}`);
process.stdout.write(`{"names":${JSON.stringify(names)},\n"called":[\n${sets.join(',\n')}\n]}\n`);
