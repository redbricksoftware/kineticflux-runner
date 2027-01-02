/**
 * 40 whole-flow definitions for A13 (recorded against the real Node worker).
 *
 * Every graph uses ReactFlow format as saved by the web app:
 *   { nodes: [{ id, type: 'component', position, data: { componentId, componentVersion, ... } }], edges: [{ id, source, sourceHandle, target, targetHandle }], viewport }
 *
 * Placeholders resolved at runtime by run-flow.mjs:
 *   $VENDOR_URL -> http://127.0.0.1:<vendorPort>
 */
export const EMPTY_VIEWPORT = { x: 0, y: 0, zoom: 1 };

export const CONN_NONE = '01950000-0000-7000-8000-000000000901';
export const CONN_BEARER = '01950000-0000-7000-8000-000000000902';

export const BASE_CONNECTIONS = {
  [CONN_NONE]: { vendor: 'generic_http', authType: 'NONE', creds: {} },
  [CONN_BEARER]: { vendor: 'generic_http', authType: 'BEARER', creds: { token: 'inv-flow-bearer-tok-998877' } },
};

function node(id, componentId, componentVersion, data = {}, x = 0, y = 0) {
  return {
    id,
    type: 'component',
    position: { x, y },
    data: { componentId, componentVersion, ...data },
  };
}

function edge(id, source, sourceHandle, target, targetHandle) {
  return { id, source, sourceHandle, target, targetHandle };
}

function graph(nodes, edges) {
  return { nodes, edges, viewport: { ...EMPTY_VIEWPORT } };
}

function httpNode(id, url, extra = {}, x = 200, y = 0) {
  return node(id, 'kineticflux.http_request', 9, {
    connectorInstanceId: CONN_NONE,
    method: 'GET',
    url,
    ...extra,
  }, x, y);
}

function mapperNode(id, mappings, x = 200, y = 0) {
  return node(id, 'core.data-mapper', 6, {
    config: { mode: 'manual', errorMode: 'fail', mappings, target: { inferred: { kind: 'object', fields: {} } } },
  }, x, y);
}

function makeFlow(id, category, spec) {
  return {
    formatVersion: 1,
    format: 'kf-flow-recording-v1',
    id,
    category,
    description: spec.description,
    connections: spec.connections ?? BASE_CONNECTIONS,
    ...(spec.secrets ? { secrets: spec.secrets } : {}),
    ...(spec.assertNoLeak ? { assertNoLeak: spec.assertNoLeak } : {}),
    ...(spec.runConfig ? { runConfig: spec.runConfig } : {}),
    ...(spec.actions ? { actions: spec.actions } : {}),
    ...(spec.vendorAnswers ? { vendorAnswers: spec.vendorAnswers } : {}),
    ...(spec.allowedOrders ? { allowedOrders: spec.allowedOrders } : {}),
    graph: spec.graph,
    inputs: spec.inputs ?? {},
  };
}

export function buildFlowSpecs() {
  const flows = [];

  // ── 01–04: Linear flows ───────────────────────────────────────────────────
  flows.push(makeFlow('01-linear-manual-logger', 'linear', {
    description: 'manual_trigger -> logger',
    graph: graph(
      [
        node('t1', 'generic.manual_trigger', 1),
        node('l1', 'core.logger', 2, { level: 'info', message: 'hello' }, 200, 0),
      ],
      [edge('e1', 't1', 'trigger', 'l1', 'data')],
    ),
    inputs: { t1: { payload: { ok: true, n: 42 } } },
  }));

  flows.push(makeFlow('02-linear-webhook-mapper-template', 'linear', {
    description: 'webhook_trigger -> data-mapper -> template-render',
    graph: graph(
      [
        node('t1', 'generic.webhook_trigger', 1),
        mapperNode('m1', [
          { scope: '$', sourcePath: '$.customer', targetPath: '$.name', transforms: [{ kind: 'builtin', op: 'TRIM' }] },
          { scope: '$', sourcePath: '$.total', targetPath: '$.amount', transforms: [] },
        ], 200, 0),
        node('r1', 'core.template-render', 3, {
          template: 'Order for {{name}}: ${{amount}}',
          strictMode: true,
        }, 400, 0),
      ],
      [
        edge('e1', 't1', 'body', 'm1', 'source'),
        edge('e2', 'm1', 'result', 'r1', 'data'),
      ],
    ),
    inputs: { t1: { body: { customer: '  Alice  ', total: 19 }, headers: {}, query: {} } },
  }));

  flows.push(makeFlow('03-linear-csv-filter-json', 'linear', {
    description: 'csv-parser -> filter -> json-transform stringify',
    graph: graph(
      [
        node('c1', 'core.csv-parser', 3, { operation: 'parse', header: true, dynamicTyping: true }),
        node('f1', 'core.filter', 2, { predicates: [{ field: 'active', operator: 'eq', value: true }] }, 200, 0),
        node('j1', 'core.json-transform', 2, { operation: 'stringify', pretty: false }, 400, 0),
      ],
      [
        edge('e1', 'c1', 'result', 'f1', 'items'),
        edge('e2', 'f1', 'filtered', 'j1', 'data'),
      ],
    ),
    inputs: { c1: { data: 'name,active\nAda,true\nBob,false\nGrace,true' } },
  }));

  flows.push(makeFlow('04-linear-http-json-select', 'linear', {
    description: 'http_request GET -> json-transform select',
    graph: graph(
      [
        httpNode('h1', '$VENDOR_URL/order/101', { maxAttempts: 1 }, 0, 0),
        node('j1', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.order.id' }, 200, 0),
      ],
      [edge('e1', 'h1', 'body', 'j1', 'data')],
    ),
    vendorAnswers: [{ path: '/order/101', status: 200, json: { order: { id: 'ORD-101', status: 'paid' } } }],
  }));

  // ── 05–10: Branching, skipping, and rejoining ─────────────────────────────
  flows.push(makeFlow('05-branch-if-then-skips-else', 'branch', {
    description: 'if-then-split takes then branch and marks else branch SKIPPED',
    graph: graph(
      [
        node('s1', 'core.if-then-split', 2, { predicate: { field: 'priority', operator: 'eq', value: 'high' } }),
        node('t1', 'core.logger', 2, { level: 'info', message: 'then' }, 200, -100),
        node('f1', 'core.logger', 2, { level: 'info', message: 'else' }, 200, 100),
      ],
      [
        edge('e1', 's1', 'then', 't1', 'data'),
        edge('e2', 's1', 'else', 'f1', 'data'),
      ],
    ),
    inputs: { s1: { data: { priority: 'high', ticket: 7 } } },
  }));

  flows.push(makeFlow('06-branch-if-else-skips-then', 'branch', {
    description: 'if-then-split takes else branch and marks then branch SKIPPED',
    graph: graph(
      [
        node('s1', 'core.if-then-split', 2, { predicate: { field: 'priority', operator: 'eq', value: 'high' } }),
        node('t1', 'core.logger', 2, { level: 'info', message: 'then' }, 200, -100),
        node('f1', 'core.logger', 2, { level: 'info', message: 'else' }, 200, 100),
      ],
      [
        edge('e1', 's1', 'then', 't1', 'data'),
        edge('e2', 's1', 'else', 'f1', 'data'),
      ],
    ),
    inputs: { s1: { data: { priority: 'low', ticket: 8 } } },
  }));

  flows.push(makeFlow('07-diamond-join-merge-concat', 'branch', {
    description: 'Diamond fan-out (2 branches) joining at core.merge concat',
    graph: graph(
      [
        node('src', 'core.logger', 2, { level: 'info', message: 'start' }),
        node('left', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.a' }, 200, -80),
        node('right', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.b' }, 200, 80),
        node('m1', 'core.merge', 1, { mode: 'concat' }, 400, 0),
      ],
      [
        edge('e1', 'src', 'data', 'left', 'data'),
        edge('e2', 'src', 'data', 'right', 'data'),
        edge('e3', 'left', 'result', 'm1', 'left'),
        edge('e4', 'right', 'result', 'm1', 'right'),
      ],
    ),
    inputs: { src: { data: { a: [1, 2], b: [3, 4] } } },
    allowedOrders: [{ mode: 'unorderedVertices', vertexIds: ['left', 'right'] }],
  }));

  flows.push(makeFlow('08-diamond-join-merge-inner', 'branch', {
    description: 'Diamond fan-out joining at core.merge inner join by id',
    graph: graph(
      [
        node('src', 'core.logger', 2, { level: 'info', message: 'start' }),
        node('left', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.users' }, 200, -80),
        node('right', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.scores' }, 200, 80),
        node('m1', 'core.merge', 1, { mode: 'inner', leftKey: 'id', rightKey: 'id' }, 400, 0),
      ],
      [
        edge('e1', 'src', 'data', 'left', 'data'),
        edge('e2', 'src', 'data', 'right', 'data'),
        edge('e3', 'left', 'result', 'm1', 'left'),
        edge('e4', 'right', 'result', 'm1', 'right'),
      ],
    ),
    inputs: { src: { data: { users: [{ id: 1, name: 'A' }, { id: 2, name: 'B' }], scores: [{ id: 1, score: 99 }] } } },
    allowedOrders: [{ mode: 'unorderedVertices', vertexIds: ['left', 'right'] }],
  }));

  flows.push(makeFlow('09-branch-nested-cascading-skip', 'branch', {
    description: 'Nested if-then-split causes cascading SKIPPED downstream',
    graph: graph(
      [
        node('s1', 'core.if-then-split', 2, { predicate: { field: 'ok', operator: 'eq', value: true } }),
        node('s2', 'core.if-then-split', 2, { predicate: { field: 'n', operator: 'gt', value: 10 } }, 200, -80),
        node('l_hi', 'core.logger', 2, { level: 'info', message: 'hi' }, 400, -140),
        node('l_lo', 'core.logger', 2, { level: 'info', message: 'lo' }, 400, -20),
        node('l_else', 'core.logger', 2, { level: 'info', message: 'else' }, 200, 80),
      ],
      [
        edge('e1', 's1', 'then', 's2', 'data'),
        edge('e2', 's2', 'then', 'l_hi', 'data'),
        edge('e3', 's2', 'else', 'l_lo', 'data'),
        edge('e4', 's1', 'else', 'l_else', 'data'),
      ],
    ),
    inputs: { s1: { data: { ok: false, n: 20 } } },
  }));

  flows.push(makeFlow('10-branch-skip-to-rejoin-logger', 'branch', {
    description: 'Skipped branch joins taken branch at downstream logger',
    graph: graph(
      [
        node('s1', 'core.if-then-split', 2, { predicate: { field: 'flag', operator: 'eq', value: true } }),
        node('t1', 'core.logger', 2, { level: 'info', message: 'then' }, 200, -80),
        node('f1', 'core.logger', 2, { level: 'info', message: 'else' }, 200, 80),
        node('join', 'core.logger', 2, { level: 'info', message: 'after' }, 400, 0),
      ],
      [
        edge('e1', 's1', 'then', 't1', 'data'),
        edge('e2', 's1', 'else', 'f1', 'data'),
        edge('e3', 't1', 'data', 'join', 'data'),
        edge('e4', 'f1', 'data', 'join', 'data'),
      ],
    ),
    inputs: { s1: { data: { flag: true, v: 'x' } } },
  }));

  // ── 11–14: Parallel branches at once ──────────────────────────────────────
  flows.push(makeFlow('11-parallel-two-http-merge', 'parallel', {
    description: 'Two parallel HTTP branches merged into one array',
    graph: graph(
      [
        node('src', 'generic.manual_trigger', 1),
        httpNode('h1', '$VENDOR_URL/a', { maxAttempts: 1 }, 200, -80),
        httpNode('h2', '$VENDOR_URL/b', { maxAttempts: 1 }, 200, 80),
        node('m1', 'core.merge', 1, { mode: 'concat' }, 400, 0),
      ],
      [
        edge('e1', 'src', 'trigger', 'h1', 'headers'),
        edge('e2', 'src', 'trigger', 'h2', 'headers'),
        edge('e3', 'h1', 'body', 'm1', 'left'),
        edge('e4', 'h2', 'body', 'm1', 'right'),
      ],
    ),
    inputs: { src: {} },
    vendorAnswers: [
      { path: '/a', status: 200, delayMs: 80, json: [{ src: 'a' }] },
      { path: '/b', status: 200, delayMs: 20, json: [{ src: 'b' }] },
    ],
    allowedOrders: [{ mode: 'unorderedVertices', vertexIds: ['h1', 'h2'] }],
  }));

  flows.push(makeFlow('12-parallel-three-branches-delays', 'parallel', {
    description: 'Three independent parallel HTTP branches with staggered delays',
    graph: graph(
      [
        httpNode('h1', '$VENDOR_URL/p1', { maxAttempts: 1 }, 0, -100),
        httpNode('h2', '$VENDOR_URL/p2', { maxAttempts: 1 }, 0, 0),
        httpNode('h3', '$VENDOR_URL/p3', { maxAttempts: 1 }, 0, 100),
      ],
      [],
    ),
    vendorAnswers: [
      { path: '/p1', status: 200, delayMs: 120, json: { p: 1 } },
      { path: '/p2', status: 200, delayMs: 10, json: { p: 2 } },
      { path: '/p3', status: 200, delayMs: 60, json: { p: 3 } },
    ],
    allowedOrders: [{ mode: 'unorderedVertices', vertexIds: ['h1', 'h2', 'h3'] }],
  }));

  flows.push(makeFlow('13-parallel-one-fails', 'parallel', {
    description: 'Two parallel HTTP branches where one fails with 500',
    graph: graph(
      [
        httpNode('h_ok', '$VENDOR_URL/ok', { maxAttempts: 1 }, 0, -80),
        httpNode('h_err', '$VENDOR_URL/err', { maxAttempts: 1 }, 0, 80),
      ],
      [],
    ),
    vendorAnswers: [
      { path: '/ok', status: 200, delayMs: 30, json: { ok: true } },
      { path: '/err', status: 500, delayMs: 10, json: { err: 'boom' } },
    ],
    allowedOrders: [{ mode: 'unorderedVertices', vertexIds: ['h_ok', 'h_err'] }],
  }));

  flows.push(makeFlow('14-parallel-with-halt', 'parallel', {
    description: 'Branch hits core.halt while sibling runs',
    graph: graph(
      [
        node('s1', 'core.if-then-split', 2, { predicate: { field: 'stop', operator: 'eq', value: true } }),
        node('halt1', 'core.halt', 2, { reason: 'stopped by rule' }, 200, -80),
        node('l1', 'core.logger', 2, { level: 'info', message: 'continue' }, 200, 80),
      ],
      [
        edge('e1', 's1', 'then', 'halt1', 'reason'),
        edge('e2', 's1', 'else', 'l1', 'data'),
      ],
    ),
    inputs: { s1: { data: { stop: true } } },
  }));

  // ── 15–21: Loops ──────────────────────────────────────────────────────────
  function loopFlow(id, description, items, opts = {}) {
    const bodyNodes = opts.bodyNodes ?? [
      node('body1', 'core.logger', 2, { level: 'info', message: 'iter' }, 200, 0),
    ];
    const bodyEdges = opts.bodyEdges ?? [
      edge('e_in', 'loop1', 'item', 'body1', 'data'),
      edge('e_out', 'body1', 'data', 'end1', 'bodyResult'),
    ];
    const afterNodes = opts.afterNodes ?? [
      node('after1', 'core.logger', 2, { level: 'info', message: 'done' }, 600, 0),
    ];
    const afterEdges = opts.afterEdges ?? [
      edge('e_done', 'loop1', 'done', 'after1', 'data'),
    ];
    return makeFlow(id, 'loop', {
      description,
      ...(opts.vendorAnswers ? { vendorAnswers: opts.vendorAnswers } : {}),
      ...(opts.allowedOrders ? { allowedOrders: opts.allowedOrders } : {}),
      ...(opts.runConfig ? { runConfig: opts.runConfig } : {}),
      graph: graph(
        [
          node('loop1', 'core.loop', 3, {
            concurrency: opts.concurrency ?? 1,
            errorMode: opts.errorMode ?? 'fail-fast',
            endVertexId: 'end1',
          }),
          ...bodyNodes,
          node('end1', 'core.loop-end', 2, { loopId: 'loop1' }, 400, 0),
          ...afterNodes,
        ],
        [...bodyEdges, ...afterEdges],
      ),
      inputs: { loop1: { items } },
    });
  }

  flows.push(loopFlow('15-loop-empty', 'Loop with empty array []', []));
  flows.push(loopFlow('16-loop-single-item', 'Loop with 1 item', [{ id: 1, name: 'only' }]));
  flows.push(loopFlow('17-loop-five-sequential', 'Loop with 5 items sequential', [1, 2, 3, 4, 5]));
  flows.push(loopFlow('18-loop-five-concurrent', 'Loop with 5 items concurrency=3', [1, 2, 3, 4, 5], {
    concurrency: 3,
    allowedOrders: [{ mode: 'unorderedLoopIterations', loopVertexId: 'loop1' }],
  }));
  flows.push(loopFlow(
    '19-loop-1000-items',
    'Loop with 1,000 items (stress)',
    Array.from({ length: 1000 }, (_, i) => i),
    {
      concurrency: 1,
      runConfig: { pollTimeoutMs: 60_000 },
      bodyNodes: [node('body1', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.item' }, 200, 0)],
      bodyEdges: [
        edge('e_in', 'loop1', 'item', 'body1', 'data'),
        edge('e_out', 'body1', 'result', 'end1', 'bodyResult'),
      ],
    },
  ));
  flows.push(loopFlow('20-loop-error-fail-fast', 'Loop error in middle with errorMode=fail-fast', [
    { ok: true, id: 1 },
    { ok: false, id: 2 },
    { ok: true, id: 3 },
  ], {
    errorMode: 'fail-fast',
    bodyNodes: [
      node('s1', 'core.if-then-split', 2, { predicate: { field: 'item.ok', operator: 'eq', value: true } }, 200, 0),
      node('j_bad', 'core.json-transform', 2, { operation: 'parse' }, 300, 80),
    ],
    bodyEdges: [
      edge('e_in', 'loop1', 'item', 's1', 'data'),
      edge('e_ok', 's1', 'then', 'end1', 'bodyResult'),
      edge('e_err_in', 's1', 'else', 'j_bad', 'data'),
      edge('e_err_out', 'j_bad', 'result', 'end1', 'bodyResult'),
    ],
  }));
  flows.push(loopFlow('21-loop-error-continue', 'Loop error in middle with errorMode=continue', [
    { ok: true, id: 1 },
    { ok: false, id: 2 },
    { ok: true, id: 3 },
  ], {
    errorMode: 'continue',
    bodyNodes: [
      node('s1', 'core.if-then-split', 2, { predicate: { field: 'item.ok', operator: 'eq', value: true } }, 200, 0),
      node('j_bad', 'core.json-transform', 2, { operation: 'parse' }, 300, 80),
    ],
    bodyEdges: [
      edge('e_in', 'loop1', 'item', 's1', 'data'),
      edge('e_ok', 's1', 'then', 'end1', 'bodyResult'),
      edge('e_err_in', 's1', 'else', 'j_bad', 'data'),
      edge('e_err_out', 'j_bad', 'result', 'end1', 'bodyResult'),
    ],
  }));

  // ── 22–26: Error branches & terminators ───────────────────────────────────
  flows.push(makeFlow('22-error-branch-recovered', 'error', {
    description: 'HTTP 500 caught via error port into core.error-handler',
    graph: graph(
      [
        httpNode('h1', '$VENDOR_URL/fail', { maxAttempts: 1 }, 0, 0),
        node('ok1', 'core.logger', 2, { level: 'info', message: 'normal' }, 200, -80),
        node('eh1', 'core.error-handler', 1, { fallbackValue: { recovered: true } }, 200, 80),
      ],
      [
        edge('e1', 'h1', 'body', 'ok1', 'data'),
        edge('e2', 'h1', '__error__', 'eh1', 'caughtError'),
      ],
    ),
    vendorAnswers: [{ path: '/fail', status: 500, json: { error: 'boom' } }],
  }));

  flows.push(makeFlow('23-error-branch-to-halt', 'error', {
    description: 'HTTP 404 caught via error port into core.halt',
    graph: graph(
      [
        httpNode('h1', '$VENDOR_URL/missing', { maxAttempts: 1 }, 0, 0),
        node('halt1', 'core.halt', 2, { reason: 'missing upstream' }, 200, 80),
      ],
      [edge('e1', 'h1', '__error__', 'halt1', 'reason')],
    ),
    vendorAnswers: [{ path: '/missing', status: 404, json: { error: 'not found' } }],
  }));

  flows.push(makeFlow('24-unhandled-error-fails-run', 'error', {
    description: 'Unhandled JSON parse error fails the run',
    graph: graph(
      [node('j1', 'core.json-transform', 2, { operation: 'parse' })],
      [],
    ),
    inputs: { j1: { data: '{not valid json' } },
  }));

  flows.push(makeFlow('25-error-port-skipped-on-success', 'error', {
    description: 'Successful HTTP request marks error-handler SKIPPED',
    graph: graph(
      [
        httpNode('h1', '$VENDOR_URL/ok', { maxAttempts: 1 }, 0, 0),
        node('ok1', 'core.logger', 2, { level: 'info', message: 'normal' }, 200, -80),
        node('eh1', 'core.error-handler', 1, { fallbackValue: { recovered: true } }, 200, 80),
      ],
      [
        edge('e1', 'h1', 'body', 'ok1', 'data'),
        edge('e2', 'h1', '__error__', 'eh1', 'caughtError'),
      ],
    ),
    vendorAnswers: [{ path: '/ok', status: 200, json: { ok: true } }],
  }));

  flows.push(makeFlow('26-invalid-input-validation-error', 'error', {
    description: 'merge inner without join keys raises EngineValidationError',
    graph: graph(
      [node('m1', 'core.merge', 1, { mode: 'inner' })],
      [],
    ),
    inputs: { m1: { left: [{ id: 1 }], right: [{ id: 1 }] } },
  }));

  // ── 27–31: Retries ────────────────────────────────────────────────────────
  flows.push(makeFlow('27-step-retry-succeeds', 'retry', {
    description: 'http_request retries 503 -> 503 -> 200 inside step',
    graph: graph([httpNode('h1', '$VENDOR_URL/flaky', { maxAttempts: 3, retryOnStatuses: ['503'] }, 0, 0)], []),
    vendorAnswers: [
      { seq: 1, status: 503, json: { err: 'busy 1' } },
      { seq: 2, status: 503, json: { err: 'busy 2' } },
      { seq: 3, status: 200, json: { ok: true, attempt: 3 } },
    ],
  }));

  flows.push(makeFlow('28-step-retry-exhausted', 'retry', {
    description: 'http_request exhausts maxAttempts=3 on 503',
    graph: graph([httpNode('h1', '$VENDOR_URL/down', { maxAttempts: 3, retryOnStatuses: ['503'] }, 0, 0)], []),
    vendorAnswers: [
      { seq: 1, status: 503, json: { err: 'down' } },
      { seq: 2, status: 503, json: { err: 'down' } },
      { seq: 3, status: 503, json: { err: 'down' } },
    ],
  }));

  flows.push(makeFlow('29-run-auto-retry-succeeds', 'retry', {
    description: 'Run-level autoRetry succeeds on attempt 2 with seedOutputs',
    runConfig: { autoRetry: true, maxRetries: 2, pollTimeoutMs: 45_000 },
    graph: graph(
      [
        node('prep', 'core.logger', 2, { level: 'info', message: 'prep' }, 0, 0),
        httpNode('h1', '$VENDOR_URL/flaky-run', { maxAttempts: 1 }, 200, 0),
      ],
      [edge('e1', 'prep', 'data', 'h1', 'headers')],
    ),
    inputs: { prep: { data: { 'x-step': '1' } } },
    vendorAnswers: [
      { seq: 1, status: 503, json: { err: 'transient' } },
      { seq: 2, status: 200, json: { ok: true, recoveredOnAttempt: 2 } },
    ],
  }));

  flows.push(makeFlow('30-run-auto-retry-exhausted', 'retry', {
    description: 'Run-level autoRetry exhausts maxRetries=2 on 503',
    runConfig: { autoRetry: true, maxRetries: 2, pollTimeoutMs: 45_000 },
    graph: graph([httpNode('h1', '$VENDOR_URL/always-503', { maxAttempts: 1 }, 0, 0)], []),
    vendorAnswers: [{ status: 503, json: { err: 'still down' } }],
  }));

  flows.push(makeFlow('31-deterministic-400-no-retry', 'retry', {
    description: 'Deterministic 400 error does NOT trigger run-level autoRetry',
    runConfig: { autoRetry: true, maxRetries: 3 },
    graph: graph([httpNode('h1', '$VENDOR_URL/bad', { maxAttempts: 1 }, 0, 0)], []),
    vendorAnswers: [{ status: 400, json: { err: 'bad request' } }],
  }));

  // ── 32–34: Sub-flow / callable flows ──────────────────────────────────────
  flows.push(makeFlow('32-subflow-typed-return', 'subflow', {
    description: 'Callable flow: flow_input_trigger -> template-render -> flow_return',
    graph: graph(
      [
        node('in1', 'generic.flow_input_trigger', 1, {
          __inputs: [{ name: 'payload', type: 'OBJECT', required: true }],
          __outputs: [{ name: 'greeting', type: 'STRING', required: true }],
        }),
        node('tpl', 'core.template-render', 3, { template: 'Hello, {{name}}!' }, 200, 0),
        node('ret', 'core.flow_return', 2, {
          __fields: [{ name: 'greeting', type: 'STRING', required: true }],
        }, 400, 0),
      ],
      [
        edge('e1', 'in1', 'payload', 'tpl', 'data'),
        edge('e2', 'tpl', 'rendered', 'ret', 'greeting'),
      ],
    ),
    inputs: { in1: { payload: { name: 'World' } } },
  }));

  flows.push(makeFlow('33-subflow-branched-return', 'subflow', {
    description: 'Callable flow with if-then-split returning one of two values',
    graph: graph(
      [
        node('in1', 'generic.flow_input_trigger', 1, {
          __inputs: [{ name: 'payload', type: 'OBJECT', required: true }],
          __outputs: [{ name: 'grade', type: 'STRING', required: true }],
        }),
        node('s1', 'core.if-then-split', 2, { predicate: { field: 'score', operator: 'gt', value: 50 } }, 200, 0),
        node('p', 'core.template-render', 3, { template: 'PASS' }, 400, -80),
        node('f', 'core.template-render', 3, { template: 'FAIL' }, 400, 80),
        node('ret', 'core.flow_return', 2, {
          __fields: [{ name: 'grade', type: 'STRING', required: true }],
        }, 600, 0),
      ],
      [
        edge('e1', 'in1', 'payload', 's1', 'data'),
        edge('e2', 's1', 'then', 'p', 'data'),
        edge('e3', 's1', 'else', 'f', 'data'),
        edge('e4', 'p', 'rendered', 'ret', 'grade'),
        edge('e5', 'f', 'rendered', 'ret', 'grade'),
      ],
    ),
    inputs: { in1: { payload: { score: 80 } } },
  }));

  flows.push(makeFlow('34-subflow-missing-output-fails', 'subflow', {
    description: 'Callable flow missing required flow_return field fails',
    graph: graph(
      [
        node('in1', 'generic.flow_input_trigger', 1, {
          __inputs: [{ name: 'x', type: 'STRING', required: true }],
          __outputs: [{ name: 'out', type: 'STRING', required: true }],
        }),
        node('ret', 'core.flow_return', 2, {
          __fields: [{ name: 'out', type: 'STRING', required: true }],
        }, 200, 0),
      ],
      [],
    ),
    inputs: { in1: { x: 'val' } },
  }));

  // ── 35: Wait / delay ──────────────────────────────────────────────────────
  flows.push(makeFlow('35-wait-delay-passthrough', 'wait', {
    description: 'core.delay waits 150ms and passes payload through',
    graph: graph(
      [
        node('d1', 'core.delay', 4, { mode: 'duration', durationMs: 150, passthrough: { after: 'wait' } }),
        node('l1', 'core.logger', 2, { level: 'info', message: 'resumed' }, 200, 0),
      ],
      [edge('e1', 'd1', 'passthrough', 'l1', 'data')],
    ),
  }));

  // ── 36–37: Cancellation ───────────────────────────────────────────────────
  flows.push(makeFlow('36-cancel-during-step', 'cancel', {
    description: 'Cancel requested while HTTP step is waiting on slow vendor',
    actions: { cancelOnVendorRequest: 1 },
    graph: graph(
      [
        httpNode('h1', '$VENDOR_URL/slow', { maxAttempts: 1, timeoutSeconds: 30 }, 0, 0),
        node('l1', 'core.logger', 2, { level: 'info', message: 'never' }, 200, 0),
      ],
      [edge('e1', 'h1', 'body', 'l1', 'data')],
    ),
    vendorAnswers: [{ path: '/slow', status: 200, delayMs: 10_000, json: { slow: true } }],
  }));

  flows.push(makeFlow('37-cancel-between-steps', 'cancel', {
    description: 'Cancel requested right after step 1 finishes before step 2 runs',
    actions: { cancelOnEvent: { type: 'vertex-built', vertexId: 'd1' } },
    graph: graph(
      [
        node('d1', 'core.delay', 4, { mode: 'duration', durationMs: 100, passthrough: { step: 1 } }),
        node('d2', 'core.delay', 4, { mode: 'duration', durationMs: 5000, passthrough: { step: 2 } }, 200, 0),
        node('l1', 'core.logger', 2, { level: 'info', message: 'never' }, 400, 0),
      ],
      [
        edge('e1', 'd1', 'passthrough', 'd2', 'passthrough'),
        edge('e2', 'd2', 'passthrough', 'l1', 'data'),
      ],
    ),
  }));

  // ── 38: Run time limit ────────────────────────────────────────────────────
  flows.push(makeFlow('38-run-timeout-limit', 'timeout', {
    description: 'WORKER_MAX_RUN_TIMEOUT_S=2 kills 15s core.delay run',
    runConfig: { workerMaxRunTimeoutS: 2, pollTimeoutMs: 20_000, dedicatedWorker: true },
    graph: graph([node('d1', 'core.delay', 4, { mode: 'duration', durationMs: 15_000 })], []),
  }));

  // ── 39: Secrets in inputs & outputs ───────────────────────────────────────
  flows.push(makeFlow('39-secrets-redacted-in-outputs', 'secrets', {
    description: 'Bearer credential sent to vendor and echoed back is scrubbed from persisted rows/events',
    assertNoLeak: ['inv-flow-bearer-tok-998877', 'postgres://svcuser:InvDbPass998877@db.invalid/app'],
    graph: graph(
      [
        node('h1', 'kineticflux.http_request', 9, {
          connectorInstanceId: CONN_BEARER,
          method: 'POST',
          url: '$VENDOR_URL/echo-secret',
          bodyType: 'json',
          maxAttempts: 1,
        }),
        node('l1', 'core.logger', 2, { level: 'info', message: 'echoed' }, 200, 0),
      ],
      [edge('e1', 'h1', 'body', 'l1', 'data')],
    ),
    inputs: { h1: { body: { note: 'conn=postgres://svcuser:InvDbPass998877@db.invalid/app' } } },
    vendorAnswers: [
      {
        path: '/echo-secret',
        status: 200,
        json: {
          echo: 'token=inv-flow-bearer-tok-998877 dsn=postgres://svcuser:InvDbPass998877@db.invalid/app',
        },
      },
    ],
  }));

  // ── 40: 1 MB payload ──────────────────────────────────────────────────────
  const bigStr = 'A'.repeat(920_000);
  flows.push(makeFlow('40-payload-1mb', 'payload', {
    description: '~920 KB payload passes through json-transform select -> logger',
    runConfig: { pollTimeoutMs: 45_000 },
    graph: graph(
      [
        node('j1', 'core.json-transform', 2, { operation: 'select', jsonPath: '$.blob' }, 0, 0),
        node('l1', 'core.logger', 2, { level: 'info', message: 'big' }, 200, 0),
      ],
      [
        edge('e1', 'j1', 'result', 'l1', 'data'),
      ],
    ),
    inputs: { j1: { data: { blob: bigStr } } },
  }));

  return flows;
}
