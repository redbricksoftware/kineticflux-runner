import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { nodeRunnerDist } from './node-runner.mjs';

const distRoot = nodeRunnerDist;
const compRoot = path.join(distRoot, 'components');
const loadComp = (rel) => import(pathToFileURL(path.join(compRoot, rel)).href);

const U = '01950000-0000-7000-8000-000000000001';

const S = {
  'http-request/http-request.component.js': [
    'validate_http_request_inputs',
    {
      method: 'POST',
      url: 'https://a.b/c',
      connectorInstanceId: U,
      bodyType: 'json',
      body: { a: 1 },
      queryParams: { a: 'b' },
      headers: { x: 'y' },
      timeoutSeconds: 5,
      maxAttempts: 2,
      retryOnStatuses: [500],
      followRedirects: true,
      retryNonIdempotent: false,
    },
  ],
  'database-query/database-query.component.js': [
    'validate_database_query_inputs',
    {
      provider: 'postgres',
      operation: 'query',
      postgresConnection: U,
      sql: 'select 1',
      parameters: [1],
      timeoutMs: 5,
    },
  ],
  'loop/loop.component.js': [
    'validate_loop_inputs',
    {
      items: [1],
      itemsPath: 'a',
      concurrency: 2,
      errorMode: 'continue',
      endVertexId: 'e',
    },
  ],
  'merge/merge.component.js': [
    'validate_merge_inputs',
    {
      left: [],
      right: [],
      mode: 'inner',
      leftKey: 'a',
      rightKey: 'b',
    },
  ],
  'if-then-split/if-then-split.component.js': [
    'validate_if_then_split_inputs',
    {
      data: { a: 1 },
      predicate: { field: 'a', operator: 'eq', value: 1 },
    },
  ],
};

const V = [
  null,
  '',
  ' ',
  'x',
  0,
  1,
  1.5,
  11,
  301,
  -1,
  1e21,
  true,
  [],
  [1],
  ['1'],
  ['500'],
  ['x'],
  [null],
  [1.5],
  [''],
  [true],
  [' 5 '],
  ['5e2'],
  {},
  { a: 1 },
  { a: null },
  { a: 'b' },
  'GET',
  'get',
  'DELETE',
  'full',
  'query',
  '{"a":1}',
  ' [1]',
  '{bad',
  '01950000-0000-7000-8000-00000000000G',
  '00000000-0000-0000-0000-000000000000',
  '01950000000070008000000000000001',
  '{01950000-0000-7000-8000-000000000001}',
  'urn:uuid:01950000-0000-7000-8000-000000000001',
  '01950000-0000-F000-8000-000000000001',
  '01950000-0000-7000-8000-000000000001',
  'ftp://a',
  'mailto:a',
  'a.b/c',
  ' https://a.b ',
  'http://',
  'https://a b/',
  'exists',
  'raw',
  'none',
];

const COERCE_EDGE = [
  'inf',
  'Inf',
  'INF',
  'infinity',
  '+inf',
  '-inf',
  'Infinity',
  '+Infinity',
  '-Infinity',
  'nan',
  'NaN',
  'NAN',
  [true],
  [false],
  [null],
  [''],
  ['5e2'],
  [' 500 '],
  ['0x1f4'],
  ['0o764'],
  ['0b111110100'],
  '+0x10',
  '-0x10',
  '0x1f4.0',
  500.0,
  '-0',
  '-0.0',
  [[5]],
  [[true]],
  [5, 6],
  '\u00a0500\u00a0',
  '\ufeff500',
];

const MINIMAL_DEFAULTS = {
  'validate_http_request_inputs': {
    url: 'https://a.b/c',
    connectorInstanceId: U,
    extraKey: 123,
  },
  'validate_database_query_inputs': {
    provider: 'postgres',
    operation: 'query',
    sql: 'select 1',
    extraKey: 123,
  },
  'validate_loop_inputs': {
    items: [1],
    endVertexId: 'e',
    extraKey: 123,
  },
  'validate_merge_inputs': {
    left: [],
    right: [],
    mode: 'concat',
    extraKey: 123,
  },
  'validate_if_then_split_inputs': {
    data: { a: 1 },
    predicate: { field: 'a', operator: 'eq' },
    extraKey: 123,
  },
};

const out = [];
for (const [f, [fn, good]] of Object.entries(S)) {
  const m = await loadComp(f);
  const C = Object.values(m).find((x) => x?.inputSchema);
  const T = (why, v) => {
    const r = C.inputSchema.safeParse(structuredClone(v));
    out.push({
      fn,
      why,
      input: v,
      ok: r.success,
      data: r.success ? r.data : null,
      error: r.success
        ? ''
        : r.error.issues[0].path.join('.') + ': ' + r.error.issues[0].message,
    });
  };
  T('good', good);
  T('minimal defaults + strip extra', MINIMAL_DEFAULTS[fn]);
  const paths = Object.keys(good).map((k) => [k]);
  if (good.predicate) {
    paths.push(
      ['predicate', 'field'],
      ['predicate', 'operator'],
      ['predicate', 'value'],
    );
  }
  for (const p of paths) {
    const mk = (fnn) => {
      const c = structuredClone(good);
      let o = c;
      for (const k of p.slice(0, -1)) o = o[k];
      fnn(o, p.at(-1));
      return c;
    };
    T(
      p.join('.') + ' missing',
      mk((o, k) => delete o[k]),
    );
    for (const v of V) {
      T(
        p.join('.') + '=' + JSON.stringify(v),
        mk((o, k) => (o[k] = v)),
      );
    }
  }
  if (fn.includes('merge')) {
    for (const k of ['leftKey', 'rightKey']) {
      for (const v of ['', ' ', null]) {
        T('concat ' + k + '=' + JSON.stringify(v), {
          ...good,
          mode: 'concat',
          [k]: v,
        });
      }
    }
  }
  if (fn.includes('http_request')) {
    for (const x of COERCE_EDGE) {
      T('retryOnStatuses=' + JSON.stringify([x]), {
        url: 'https://a.b/c',
        connectorInstanceId: U,
        retryOnStatuses: [x],
      });
    }
  }
}

process.stdout.write(JSON.stringify(out));
