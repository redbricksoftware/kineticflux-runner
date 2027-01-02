/**
 * Shared helpers for building chapter-5.2 matrix recording suites (G2–G5).
 *
 * For every HTTP action step, `makeActionCases` generates:
 *   - 1+ `ordinary` case(s) (MUST succeed in Node; recorder aborts otherwise)
 *   - `odd input` case(s) (schema validation failure -> zodFirstPath)
 *   - `vendor error` cases (401, 429 numeric Retry-After, 429 HTTP-Date Retry-After, 500, plus extras)
 *   - `unreadable answer` cases (all 5 canonical answers from everyStep.unreadableAnswers.test.ts)
 *   - `sign-in` cases (missing connection + wrong authType)
 */
export const UUID = '11111111-1111-4111-8111-111111111111';

export const j = (v) => JSON.stringify(v);

export const jsonAns = (status, body, extraHeaders = []) => ({
  status,
  headers: [['content-type', 'application/json'], ...extraHeaders],
  bodyBase64: Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8').toString('base64'),
});

export const emptyAns = (status = 204, extraHeaders = []) => ({
  status,
  headers: extraHeaders,
  bodyBase64: '',
});

export const textAns = (status, text, contentType = 'text/plain', extraHeaders = []) => ({
  status,
  headers: [['content-type', contentType], ...extraHeaders],
  bodyBase64: Buffer.from(text, 'utf8').toString('base64'),
});

export const binAns = (status, buf, contentType = 'application/octet-stream', extraHeaders = []) => ({
  status,
  headers: [['content-type', contentType], ...extraHeaders],
  bodyBase64: Buffer.from(buf).toString('base64'),
});

export const UNREADABLE_ANSWERS = [
  ['nothing', textAns(200, '', 'application/json')],
  ['html', textAns(200, '<html><body>Down for maintenance</body></html>', 'text/html')],
  ['empty_obj', jsonAns(200, {})],
  ['other', jsonAns(200, { maintenance: true, note: 'x' })],
  ['no_content', emptyAns(204)],
];

export const STANDARD_ERRORS = [
  ['err_401', jsonAns(401, { error: 'Unauthorized', message: 'Invalid credentials' })],
  ['err_429_numeric', jsonAns(429, { error: 'Rate limit exceeded', message: 'Too many requests' }, [['retry-after', '3']])],
  ['err_429_date', jsonAns(429, { error: 'Rate limit exceeded', message: 'Too many requests' }, [['retry-after', 'Thu, 01 Jan 2026 00:00:05 GMT']])],
  ['err_500', jsonAns(500, { error: 'Internal Server Error', message: 'Boom' })],
];

/**
 * Build a full matrix for one action step.
 * @param {object} spec
 * @param {string} spec.component
 * @param {object} spec.connection
 * @param {Array<{name: string, inputs: object, answers: Array<object>}>} spec.ordinary
 * @param {Array<object>} [spec.preAnswers] - answers for calls before the target request (e.g. token mint, user lookup)
 * @param {Array<object>} [spec.odd] - extra odd-input cases `{name, inputs, answers?}`
 * @param {Array<object>} [spec.extraErrors] - extra vendor-error cases `{name, answers, inputs?}`
 * @param {boolean} [spec.skipUnreadable] - for passthroughs that pass raw answers through
 * @param {boolean} [spec.wrongAuthType] - override wrong authType test
 */
export function makeActionCases(spec) {
  const {
    component,
    connection,
    ordinary,
    preAnswers = [],
    odd = [],
    extraErrors = [],
    skipUnreadable = false,
    omitSignIn = false,
    rateLimitRetries = 0,
    serverErrorRetries = 0,
  } = spec;

  const base = ordinary[0];
  const baseInputs = j({ connectorInstanceId: UUID, ...base.inputs });
  const cases = [];

  // 1. Ordinary case(s) — MUST succeed in Node.
  for (const ord of ordinary) {
    cases.push({
      name: ord.name,
      kind: 'ordinary',
      inputs: j({ connectorInstanceId: UUID, ...ord.inputs }),
      connection: ord.connection ?? connection,
      preparedAnswers: ord.answers,
    });
  }

  // 2. Odd input case(s) — schema validation / bad input.
  for (const o of odd) {
    cases.push({
      name: o.name,
      kind: 'odd input',
      inputs: j({ connectorInstanceId: UUID, ...o.inputs }),
      connection,
      preparedAnswers: o.answers ?? [],
    });
  }

  // 3. Vendor error cases (401, 429 numeric, 429 date, 500 + extras).
  for (const [errName, errAns] of STANDARD_ERRORS) {
    const repeats = errName.startsWith('err_429')
      ? 1 + rateLimitRetries
      : errName === 'err_500'
        ? 1 + serverErrorRetries
        : 1;
    cases.push({
      name: `vendor_${errName}`,
      kind: 'vendor error',
      inputs: baseInputs,
      connection,
      preparedAnswers: [...preAnswers, ...Array.from({ length: repeats }, () => errAns)],
    });
  }
  for (const ex of extraErrors) {
    cases.push({
      name: ex.name,
      kind: 'vendor error',
      inputs: ex.inputs ? j({ connectorInstanceId: UUID, ...ex.inputs }) : baseInputs,
      connection: ex.connection ?? connection,
      preparedAnswers: ex.answers,
    });
  }

  // 4. Unreadable answers (all 5 canonical answers from everyStep.unreadableAnswers.test.ts).
  if (!skipUnreadable) {
    for (const [uName, uAns] of UNREADABLE_ANSWERS) {
      cases.push({
        name: `unreadable_${uName}`,
        kind: 'unreadable answer',
        inputs: baseInputs,
        connection,
        preparedAnswers: [...preAnswers, uAns],
      });
    }
  }

  // 5. Sign-in errors (missing connection + wrong authType).
  if (!omitSignIn) {
    cases.push({
      name: 'signin_missing_connection',
      kind: 'sign-in',
      inputs: baseInputs,
      connection: { missing: true },
      preparedAnswers: [],
    });
    cases.push({
      name: 'signin_wrong_authtype',
      kind: 'sign-in',
      inputs: baseInputs,
      connection: { authType: 'WRONG_AUTH_TYPE', creds: {} },
      preparedAnswers: [],
    });
  }

  return { component, cases };
}

import {
  PATH_SPECIAL_TEXT,
  SPECIAL_TEXT,
  defaultOf,
  enumOptionsOf,
  unwrapZod,
} from './coverage.mjs';

export { PATH_SPECIAL_TEXT, SPECIAL_TEXT };

/**
 * Helper for standard `*_api_request` passthrough actions.
 * Covers all 5 HTTP method enum values, non-default timeoutSeconds/raiseOnStatus,
 * headers, queryParams (with SPECIAL_TEXT in URL query), path (path-safe special chars),
 * and body (with SPECIAL_TEXT in body).
 */
export function makePassthroughEntry(component, connection, extraOdd = [], extraOrdinary = [], extraErrors = []) {
  return makeActionCases({
    component,
    connection,
    extraErrors,
    ordinary: [
      {
        name: 'ordinary_get_json',
        inputs: {
          method: 'GET',
          path: '/items',
          queryParams: { q: SPECIAL_TEXT },
          headers: { 'x-trace': '1' },
          timeoutSeconds: 15,
        },
        answers: [jsonAns(200, { items: [{ id: '1' }] })],
      },
      {
        name: 'ordinary_post_json',
        inputs: {
          method: 'POST',
          path: '/items',
          body: { name: 'Ada', note: SPECIAL_TEXT },
        },
        answers: [jsonAns(201, { id: '2', name: 'Ada' })],
      },
      {
        name: 'ordinary_put_json',
        inputs: {
          method: 'PUT',
          path: '/items/1',
          body: { name: 'Ada Put' },
        },
        answers: [jsonAns(200, { id: '1', name: 'Ada Put' })],
      },
      {
        name: 'ordinary_patch_json',
        inputs: {
          method: 'PATCH',
          path: '/items/1',
          body: { name: 'Ada Patch' },
        },
        answers: [jsonAns(200, { id: '1', name: 'Ada Patch' })],
      },
      {
        name: 'ordinary_delete',
        inputs: {
          method: 'DELETE',
          path: '/items/1',
          raiseOnStatus: false,
        },
        answers: [emptyAns(204)],
      },
      ...extraOrdinary,
    ],
    odd: [
      { name: 'odd_missing_path', inputs: { method: 'GET' } },
      { name: 'odd_invalid_method', inputs: { method: 'TRACE', path: '/items' } },
      ...extraOdd,
    ],
    skipUnreadable: true,
  });
}

function sameVal(a, b) {
  if (Object.is(a, b)) return true;
  if (a === undefined || b === undefined || a === null || b === null) return false;
  if (typeof a === 'object' && typeof b === 'object') return JSON.stringify(a) === JSON.stringify(b);
  return false;
}

function hasSpecialMarkers(inputsList, pathOnly = false) {
  const strs = [];
  const collect = (v) => {
    if (typeof v === 'string') strs.push(v);
    else if (Array.isArray(v)) v.forEach(collect);
    else if (v && typeof v === 'object' && v.handleType !== 'file') Object.values(v).forEach(collect);
  };
  for (const obj of inputsList) {
    const copy = { ...obj };
    delete copy.connectorInstanceId;
    collect(copy);
  }
  const joined = strs.join('\u0000');
  const checks = [
    joined.includes('é'),
    /\p{Extended_Pictographic}/u.test(joined),
    joined.includes('"'),
    joined.includes('&'),
    joined.includes('%'),
  ];
  if (!pathOnly) {
    checks.push(joined.includes('/'), joined.includes('\n'));
  }
  return checks.every(Boolean);
}

function guessNonDefaultValue(inp, zf, baseVal) {
  const name = inp.name;
  const u = unwrapZod(zf);
  const enumOpts = enumOptionsOf(inp, zf);
  const def = defaultOf(inp, zf);
  const lname = name.toLowerCase();

  if (baseVal !== undefined && baseVal !== null) {
    if (def.hasDefault && sameVal(baseVal, def.value)) {
      // fall through to pick a non-default
    } else if (u.type === 'boolean' && baseVal === false) {
      return true;
    } else {
      return baseVal;
    }
  }

  if (enumOpts.length > 0) {
    const nonDef = def.hasDefault ? enumOpts.find((o) => !sameVal(o, def.value)) : enumOpts[0];
    return nonDef !== undefined ? nonDef : enumOpts[0];
  }
  if (u.type === 'boolean' || inp.type === 'BOOLEAN') {
    return def.hasDefault ? !def.value : true;
  }
  if (u.type === 'number' || u.type === 'int' || /INT|NUM/i.test(inp.type ?? '')) {
    const cand = def.hasDefault && typeof def.value === 'number' ? def.value + 1 : 2;
    if (!zf || zf.safeParse(cand).success) return cand;
    for (const n of [1, 5, 10, 0, 100]) {
      if ((!def.hasDefault || n !== def.value) && zf.safeParse(n).success) return n;
    }
    return cand;
  }
  if (u.type === 'array') {
    const elType = u.raw?.def?.element?.def?.type;
    if (elType === 'array') return [['a', '1'], ['b', '2']];
    if (elType === 'string') return ['alpha', 'beta'];
    if (elType === 'number') return [1, 2];
    return [{ a: '1' }, { b: '2' }];
  }
  if (u.type === 'record') {
    if (lname.includes('header')) return { 'x-kf-test': '1' };
    if (lname.includes('propert') || lname.includes('field') || lname.includes('meta') || lname.includes('filter') || lname.includes('param')) {
      return { note: SPECIAL_TEXT };
    }
    return { key: 'val' };
  }
  if (u.type === 'unknown' || u.type === 'any') {
    if (lname.includes('body')) return { text: SPECIAL_TEXT };
    return { k: 'v' };
  }
  if (inp.type === 'FILE') {
    return {
      handleType: 'file',
      bytes: Buffer.from('abc', 'utf8').toString('base64'),
      filename: 'a.txt',
      mimeType: 'text/plain',
      sizeBytes: 3,
    };
  }
  // String heuristics
  if (lname.includes('email') || lname === 'to' || lname === 'cc' || lname === 'bcc' || lname === 'replyto' || lname === 'from') {
    return 'opt@example.com';
  }
  if (lname.includes('url') || lname.includes('link') || lname.includes('website') || lname.includes('avatar')) {
    return 'https://example.com/x';
  }
  if (lname.includes('timezone')) return 'UTC';
  if (lname.includes('date') || lname.includes('since') || lname.includes('until') || lname.includes('timemin') || lname.includes('timemax') || lname.includes('after') || lname.includes('before')) {
    if (!zf || zf.safeParse('2026-01-02T12:00:00Z').success) return '2026-01-02T12:00:00Z';
    return '2026-01-02';
  }
  if (lname.includes('phone') || lname.includes('mobile')) return '+15550199';
  if (lname.includes('color') || lname.includes('colour')) return '#112233';
  if (lname.includes('priority')) return '2';
  if (lname.includes('cursor') || lname.includes('token') || lname.includes('offset') || lname.includes('page')) return 'cur_2';
  if (lname.includes('customerid') && zf && !zf.safeParse('cus_2').success) return '1234567890';
  if (lname.includes('uuid') || lname.endsWith('pageid') || lname.endsWith('databaseid')) {
    if (zf && !zf.safeParse('opt-1').success) return '248104cd-477e-80fd-b757-e945d38000bd';
  }
  if (lname.includes('parentfolder') || lname.includes('folderid')) return 'fld_opt_1';
  if (lname.includes('mime')) return 'text/plain';
  if (lname.includes('locale') || lname.includes('lang')) return 'en';
  if (lname.includes('currency')) return 'usd';
  if (!zf || zf.safeParse('opt-value').success) return 'opt-value';
  return '1';
}

function isBodyLikeField(name) {
  return /(body|text|content|message|description|desc|notes?|comment|summary|title|subject|label|name|query|q|formula|prompt|html|markdown|caption|reason|value|search|instruction|snippet|location)/i.test(name);
}

/**
 * Automatically synthesize missing `ordinary` cases so every ACTION step satisfies
 * the manager's coverage rules (all inputs non-default, all enum options, empty +
 * >=2 arrays, and special text markers) without hand-writing boilerplate per step.
 *
 * `opts`:
 *   - values: `{ [fieldName]: value }` override for auto-filled optional inputs
 *   - enumOverrides: `{ [fieldName]: { [optionValue]: extraFieldsObject } }`
 *   - answersFor: `(inputsObj, caseName, baseAnswers) => PreparedAnswer[]`
 *   - specialTextField: force which field receives SPECIAL_TEXT (or PATH_SPECIAL_TEXT)
 *   - skipOptionals: `string[]` (not recommended)
 *   - coverageOpts: forwarded to `verifyStepCoverage` (e.g. `{ pathOnlyNoSlashNewline: true }`)
 */
export function withAutoCoverage(spec, runner, opts = {}) {
  spec = withAutoOdd(spec, runner);
  const Step = runner.byId.get(spec.component);
  if (!Step || String(Step.kind).toUpperCase() !== 'ACTION') return spec;

  if (opts.coverageOpts) spec.coverageOpts = opts.coverageOpts;

  const manifest = runner.manifestOf(Step);
  const shape = Step.inputSchema?.shape ?? {};
  const firstOrd = spec.cases.find((c) => c.kind === 'ordinary');
  if (!firstOrd) return spec;

  const baseObj = JSON.parse(firstOrd.inputs);
  const baseAnswers = firstOrd.preparedAnswers;
  const getAnswers = (obj, caseName) => (opts.answersFor ? opts.answersFor(obj, caseName, baseAnswers) : baseAnswers);

  const ordObjs = () => spec.cases.filter((c) => c.kind === 'ordinary').map((c) => JSON.parse(c.inputs));
  const insertIdx = () => {
    let idx = 0;
    for (let i = 0; i < spec.cases.length; i++) {
      if (spec.cases[i].kind === 'ordinary') idx = i + 1;
    }
    return idx;
  };
  const pushOrd = (name, obj) => {
    spec.cases.splice(insertIdx(), 0, {
      name,
      kind: 'ordinary',
      inputs: JSON.stringify(obj),
      connection: firstOrd.connection,
      preparedAnswers: getAnswers(obj, name),
    });
  };

  // 1. Ensure every non-connection input appears with a non-default value.
  const allOptObj = { ...baseObj };
  let needAllOpt = false;
  for (const inp of manifest?.inputs ?? []) {
    const name = inp.name;
    if (name === 'connectorInstanceId') continue;
    const zf = shape[name];
    const u = unwrapZod(zf);
    const def = defaultOf(inp, zf);
    const vals = ordObjs()
      .map((o) => o[name])
      .filter((v) => v !== undefined && v !== null);
    const covered =
      vals.length > 0 &&
      (!def.hasDefault || vals.some((v) => !sameVal(v, def.value))) &&
      (!(u.type === 'boolean' || inp.type === 'BOOLEAN') || def.hasDefault || vals.some((v) => v === true));
    const needTwoArr = u.type === 'array' && !vals.some((v) => Array.isArray(v) && v.length >= 2);
    if (!covered || needTwoArr) {
      needAllOpt = true;
      if (opts.values && Object.prototype.hasOwnProperty.call(opts.values, name)) {
        allOptObj[name] = opts.values[name];
      } else if (needTwoArr) {
        allOptObj[name] = guessNonDefaultValue(inp, zf, undefined);
        if (!Array.isArray(allOptObj[name]) || allOptObj[name].length < 2) {
          allOptObj[name] = ['a', 'b'];
        }
      } else {
        allOptObj[name] = guessNonDefaultValue(inp, zf, baseObj[name]);
      }
    }
  }
  if (needAllOpt) {
    if (opts.allOptExtra) Object.assign(allOptObj, opts.allOptExtra);
    pushOrd('ordinary_all_optionals', allOptObj);
  }

  // 2. Ensure every enum option appears at least once.
  for (const inp of manifest?.inputs ?? []) {
    const name = inp.name;
    if (name === 'connectorInstanceId') continue;
    const zf = shape[name];
    const optsList = enumOptionsOf(inp, zf);
    for (const opt of optsList) {
      const vals = ordObjs().map((o) => o[name]);
      if (vals.some((v) => sameVal(v, opt))) continue;
      const obj = { ...baseObj, [name]: opt };
      const extra = opts.enumOverrides?.[name]?.[String(opt)];
      if (extra) Object.assign(obj, extra);
      const safeOpt = String(opt).replace(/[^a-zA-Z0-9_-]/g, '_');
      pushOrd(`ordinary_enum_${name}_${safeOpt}`, obj);
    }
  }

  // 3. Ensure every array input appears empty ([]) when schema allows.
  for (const inp of manifest?.inputs ?? []) {
    const name = inp.name;
    if (name === 'connectorInstanceId') continue;
    const zf = shape[name];
    const u = unwrapZod(zf);
    if (u.type !== 'array') continue;
    if (zf && !zf.safeParse([]).success) continue;
    const vals = ordObjs().map((o) => o[name]);
    if (vals.some((v) => Array.isArray(v) && v.length === 0)) continue;
    pushOrd(`ordinary_list_empty_${name}`, { ...baseObj, [name]: [] });
  }

  // 4. Ensure special text markers appear in a free-text field.
  const pathOnly = Boolean(opts.coverageOpts?.pathOnlyNoSlashNewline);
  if (!opts.coverageOpts?.skipSpecialText && !hasSpecialMarkers(ordObjs(), pathOnly)) {
    const textVal = pathOnly ? PATH_SPECIAL_TEXT : SPECIAL_TEXT;
    const candidates = (manifest?.inputs ?? [])
      .filter((inp) => inp.name !== 'connectorInstanceId')
      .map((inp) => ({ inp, zf: shape[inp.name], u: unwrapZod(shape[inp.name]), e: enumOptionsOf(inp, shape[inp.name]) }))
      .filter(({ zf, u, e }) => (u.type === 'string' && e.length === 0 && (!zf || zf.safeParse(textVal).success)) || u.type === 'record');

    const chosen = opts.specialTextField
      ? candidates.find((c) => c.inp.name === opts.specialTextField)
      : candidates.find((c) => c.u.type === 'string' && isBodyLikeField(c.inp.name)) ||
        candidates.find((c) => c.u.type === 'string') ||
        candidates[0];

    if (chosen) {
      const obj = { ...baseObj };
      if (chosen.u.type === 'record') {
        const prev = typeof obj[chosen.inp.name] === 'object' && obj[chosen.inp.name] !== null ? obj[chosen.inp.name] : {};
        obj[chosen.inp.name] = { ...prev, note: textVal };
      } else {
        obj[chosen.inp.name] = textVal;
      }
      pushOrd('ordinary_special_text', obj);
    }
  }

  return spec;
}

/**
 * Auto-build a generic `odd_missing_required` case from a component's manifest
 * when a suite entry doesn't provide one explicitly.
 */
export function withAutoOdd(spec, runner) {
  const Step = runner.byId.get(spec.component);
  if (!Step) return spec;
  if (spec.cases.some((c) => c.kind === 'odd input')) return spec;
  const manifest = runner.manifestOf(Step);
  const reqInputs = (manifest?.inputs ?? []).filter((i) => i.required && i.type !== 'CONNECTOR_INSTANCE');
  const firstCase = spec.cases[0];
  if (!firstCase) return spec;
  const baseObj = JSON.parse(firstCase.inputs);
  if (reqInputs.length > 0) {
    const dropKey = reqInputs[0].name;
    delete baseObj[dropKey];
    spec.cases.splice(1, 0, {
      name: `odd_missing_${dropKey}`,
      kind: 'odd input',
      inputs: JSON.stringify(baseObj),
      connection: firstCase.connection,
      preparedAnswers: [],
    });
  } else {
    const optInputs = (manifest?.inputs ?? []).filter((i) => i.type !== 'CONNECTOR_INSTANCE');
    if (optInputs.length > 0) {
      const target = optInputs[0];
      const badVal = /INT|NUM/i.test(target.type ?? '')
        ? 'not-a-number'
        : /BOOL/i.test(target.type ?? '')
          ? 'not-a-bool'
          : 12345;
      baseObj[target.name] = badVal;
      spec.cases.splice(1, 0, {
        name: `odd_invalid_${target.name}`,
        kind: 'odd input',
        inputs: JSON.stringify(baseObj),
        connection: firstCase.connection,
        preparedAnswers: [],
      });
    } else {
      baseObj.connectorInstanceId = 12345;
      spec.cases.splice(1, 0, {
        name: 'odd_invalid_connectorInstanceId',
        kind: 'odd input',
        inputs: JSON.stringify(baseObj),
        connection: firstCase.connection,
        preparedAnswers: [],
      });
    }
  }
  return spec;
}
