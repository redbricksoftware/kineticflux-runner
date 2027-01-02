/**
 * Manifest & Zod coverage verifier for recorded ACTION steps.
 *
 * Enforces the manager verdict rules (2026-12-31):
 *   1. Every non-connection input appears in >= 1 passing `ordinary` case with
 *      a non-default value.
 *   2. Every enum/dropdown option appears in >= 1 passing `ordinary` case.
 *   3. Every list (array) input appears empty (`[]`, when schema allows) AND
 *      with >= 2 entries across passing `ordinary` cases.
 *   4. For text-bearing steps, passing `ordinary` inputs contain all 7 special
 *      markers: `é`, an emoji, `"`, `&`, `/`, `%`, `\n` (or the 5 path-safe
 *      markers `é`, emoji, `"`, `&`, `%` when `opts.pathOnlyNoSlashNewline`).
 */
export const SPECIAL_TEXT = 'Café 🚀 "a&b/c%20"\nline2';
export const PATH_SPECIAL_TEXT = 'Café🚀"a&b%20';

const EMOJI_RE = /\p{Extended_Pictographic}/u;
const SPECIAL_MARKERS = [
  ['é', (s) => s.includes('é')],
  ['emoji', (s) => EMOJI_RE.test(s)],
  ['"', (s) => s.includes('"')],
  ['&', (s) => s.includes('&')],
  ['/', (s) => s.includes('/')],
  ['%', (s) => s.includes('%')],
  ['\\n', (s) => s.includes('\n')],
];
const PATH_SPECIAL_MARKERS = SPECIAL_MARKERS.filter(([name]) => name !== '/' && name !== '\\n');

export function unwrapZod(zf) {
  let cur = zf;
  let defVal;
  let hasDefault = false;
  let isOpt = false;
  while (cur && cur.def) {
    const t = cur.def.type;
    if (t === 'optional' || t === 'nullable') {
      isOpt = true;
      cur = cur.def.innerType;
    } else if (t === 'default' || t === 'prefault') {
      isOpt = true;
      hasDefault = true;
      defVal = typeof cur.def.defaultValue === 'function' ? cur.def.defaultValue() : cur.def.defaultValue;
      cur = cur.def.innerType;
    } else if (t === 'pipe') {
      cur = cur.def.in;
    } else {
      break;
    }
  }
  const t = cur?.def?.type;
  let entries;
  if (t === 'enum' && cur.def.entries) {
    entries = Object.values(cur.def.entries);
  } else if (t === 'literal' && Array.isArray(cur.def.values)) {
    entries = cur.def.values;
  } else if (t === 'union' && Array.isArray(cur.def.options)) {
    const lits = [];
    let allLit = true;
    for (const o of cur.def.options) {
      if (o?.def?.type === 'literal' && Array.isArray(o.def.values)) lits.push(...o.def.values);
      else if (o?.def?.type === 'enum' && o.def.entries) lits.push(...Object.values(o.def.entries));
      else allLit = false;
    }
    if (allLit && lits.length > 0) entries = lits;
  }
  return { type: t, entries, defVal, hasDefault, isOpt, raw: cur };
}

export function enumOptionsOf(inp, zf) {
  const seen = new Set();
  const out = [];
  const push = (v) => {
    const key = typeof v === 'string' ? `s:${v}` : `j:${JSON.stringify(v)}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(v);
    }
  };
  if (Array.isArray(inp?.options)) {
    for (const o of inp.options) {
      if (o !== null && typeof o === 'object' && 'value' in o) push(o.value);
      else push(o);
    }
  }
  const u = unwrapZod(zf);
  if (Array.isArray(u.entries)) {
    for (const v of u.entries) push(v);
  }
  return out;
}

export function defaultOf(inp, zf) {
  if (inp && Object.prototype.hasOwnProperty.call(inp, 'default') && inp.default !== undefined) {
    return { hasDefault: true, value: inp.default };
  }
  if (inp && Object.prototype.hasOwnProperty.call(inp, 'defaultValue') && inp.defaultValue !== undefined) {
    return { hasDefault: true, value: inp.defaultValue };
  }
  const u = unwrapZod(zf);
  if (u.hasDefault) return { hasDefault: true, value: u.defVal };
  return { hasDefault: false, value: undefined };
}

function sameValue(a, b) {
  if (Object.is(a, b)) return true;
  if (a === undefined || b === undefined || a === null || b === null) return false;
  if (typeof a === 'object' && typeof b === 'object') {
    return JSON.stringify(a) === JSON.stringify(b);
  }
  return false;
}

function collectStrings(value, out) {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === 'object') {
    if (value.handleType === 'file') return;
    for (const v of Object.values(value)) collectStrings(v, out);
  }
}

export function verifyStepCoverage(Step, manifest, recordedCases, opts = {}) {
  const kind = String(Step.kind).toUpperCase();
  if (kind !== 'ACTION') return;

  const ordCases = recordedCases.filter((c) => c.kind === 'ordinary' && c.outcome?.status === 'ok');
  const parsedInputs = ordCases.map((c) => JSON.parse(c.inputs));
  const shape = Step.inputSchema?.shape ?? {};
  const missing = [];
  let hasFreeText = false;

  for (const inp of manifest?.inputs ?? []) {
    const name = inp.name;
    if (name === 'connectorInstanceId') continue;

    const zf = shape[name];
    const u = unwrapZod(zf);
    const enumOpts = enumOptionsOf(inp, zf);
    const def = defaultOf(inp, zf);
    const vals = parsedInputs
      .map((obj) => (Object.prototype.hasOwnProperty.call(obj, name) ? obj[name] : undefined))
      .filter((v) => v !== undefined && v !== null);

    // 1. Non-default value check.
    if (vals.length === 0) {
      missing.push(`input "${name}" never provided`);
    } else if (def.hasDefault) {
      if (!vals.some((v) => !sameValue(v, def.value))) {
        missing.push(`input "${name}" only given default ${JSON.stringify(def.value)}`);
      }
    } else if (u.type === 'boolean' || inp.type === 'BOOLEAN') {
      if (!vals.some((v) => v === true)) {
        missing.push(`boolean input "${name}" never given true`);
      }
    }

    // 2. Enum option coverage (also matches elements of multiselect arrays).
    for (const opt of enumOpts) {
      if (!vals.some((v) => sameValue(v, opt) || (Array.isArray(v) && v.some((el) => sameValue(el, opt))))) {
        missing.push(`enum "${name}" missing option ${JSON.stringify(opt)}`);
      }
    }

    // 3. Array (list) empty & >=2 coverage.
    if (u.type === 'array') {
      const emptyAllowed = !zf || zf.safeParse([]).success;
      if (emptyAllowed && !vals.some((v) => Array.isArray(v) && v.length === 0)) {
        missing.push(`array "${name}" missing empty [] case`);
      }
      if (!vals.some((v) => Array.isArray(v) && v.length >= 2)) {
        missing.push(`array "${name}" missing >=2 item case`);
      }
    }

    // Track whether this step has any free-text input eligible for special characters.
    if (
      (u.type === 'string' && enumOpts.length === 0 && (!zf || zf.safeParse(SPECIAL_TEXT).success)) ||
      u.type === 'record' ||
      u.type === 'unknown' ||
      u.type === 'any'
    ) {
      hasFreeText = true;
    }
  }

  // 4. Special text markers check.
  if (hasFreeText && !opts.skipSpecialText) {
    const allStrings = [];
    for (const obj of parsedInputs) {
      const copy = { ...obj };
      delete copy.connectorInstanceId;
      collectStrings(copy, allStrings);
    }
    const joined = allStrings.join('\u0000');
    const markers = opts.pathOnlyNoSlashNewline ? PATH_SPECIAL_MARKERS : SPECIAL_MARKERS;
    for (const [label, testFn] of markers) {
      if (!testFn(joined)) {
        missing.push(`special text missing ${label}`);
      }
    }
  }

  if (missing.length > 0) {
    const id = `${Step.vendor}.${Step.componentName}`;
    throw new Error(`[COVERAGE INCOMPLETE] ${id}:\n  - ${missing.join('\n  - ')}`);
  }
}
