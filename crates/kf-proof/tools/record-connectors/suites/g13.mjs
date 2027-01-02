/**
 * Group G13 recording suite: 4 GraphQL / REST vector vendors, 17 actions.
 *   monday (5), braintree (4), newrelic (4), weaviate (4).
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import { binAns, emptyAns, jsonAns, makeActionCases, makePassthroughEntry, textAns, withAutoCoverage } from '../suite-helpers.mjs';

const distRoot = process.env.KF_NODE_RUNNER_DIST || '';
const requireFromRunner = distRoot ? createRequire(path.join(distRoot, 'index.js')) : null;
const { WeaviateDefinition } = requireFromRunner ? requireFromRunner('@weaviate/core/proto') : {};
const grpcRespType = WeaviateDefinition?.methods?.search?.responseType;

const grpcFrame = (kind, data) => {
  const head = Buffer.alloc(5);
  head[0] = kind;
  head.writeUInt32BE(data.length, 1);
  return Buffer.concat([head, data]);
};
const grpcTrailer = (status, message = '') =>
  grpcFrame(0x80, Buffer.from(`grpc-status: ${status}\r\ngrpc-message: ${encodeURIComponent(message)}\r\n`));
const grpcAns = (bodyBuf, extraHeaders = []) => ({
  status: 200,
  headers: [['content-type', 'application/grpc-web+proto'], ...extraHeaders],
  bodyBase64: bodyBuf.toString('base64'),
});
const grpcOk = (reply) =>
  grpcAns(Buffer.concat([grpcFrame(0, grpcRespType.encode(grpcRespType.fromPartial(reply)).finish()), grpcTrailer(0)]));

const WV_SCHEMA = jsonAns(200, { class: 'Article', properties: [{ name: 'title', dataType: ['text'] }] });
const WV_NO_GRPC = textAns(404, 'not found');
const WV_GQL_OK = jsonAns(200, { data: { Get: { Article: [{ title: 'Hello', _additional: { id: '36ddd591-2dee-4e7e-a3cc-eb86d30a4303' } }] } } });

const G13_COVERAGE_OVERRIDES = {
  'weaviate.weaviate_insert_object': {
    values: { className: 'Article', properties: { title: 'Hello' } },
  },
  'weaviate.weaviate_search': {
    values: { className: 'Article', mode: 'nearVector', vector: [0.1, 0.2], properties: '["title"]', distance: '0.2', alpha: '0.5' },
    enumOverrides: { mode: { hybrid: { query: 'hello' } } },
    specialTextField: 'query',
    skipAutoLists: true,
    extraOrdinary: [
      {
        name: 'ordinary_empty_vector_hybrid',
        inputs: { className: 'Article', mode: 'hybrid', query: 'hello', vector: [], properties: '["title"]' },
        answers: [WV_NO_GRPC, WV_GQL_OK],
      },
      {
        name: 'ordinary_certainty',
        inputs: { className: 'Article', mode: 'nearVector', vector: [0.1, 0.2], properties: '["title"]', certainty: '0.8' },
        answers: [WV_NO_GRPC, WV_GQL_OK],
      },
      {
        name: 'ordinary_auto_schema',
        inputs: { className: 'Article', mode: 'nearVector', vector: [0.1, 0.2] },
        answers: [WV_SCHEMA, WV_NO_GRPC, WV_GQL_OK],
      },
    ],
  },
};

export function buildSuite(runner) {
  const mondayConn = { authType: 'API_KEY', creds: { apiToken: 'mon_invented' } };
  const btConn = {
    authType: 'API_KEY',
    creds: {
      merchantId: 'bt_merch_invented',
      publicKey: 'bt_pub_invented',
      privateKey: 'bt_priv_invented',
      environment: 'sandbox',
    },
  };
  const nrConn = { authType: 'API_KEY', creds: { apiKey: 'nr_invented', accountId: '1' } };
  const wvConn = { authType: 'API_KEY', creds: { baseUrl: 'https://weaviate.example.com', apiKey: 'wv_invented' } };

  const raw = [
    // --- braintree (4) ---
    makePassthroughEntry('braintree.braintree_api_request', btConn),
    makeActionCases({
      component: 'braintree.braintree_get_transaction',
      connection: btConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { transactionId: 'tx_1' },
        answers: [jsonAns(200, { data: { node: { id: 'tx_1', status: 'SUBMITTED_FOR_SETTLEMENT', amount: { value: '10.00', currencyCode: 'USD' } } } })],
      }],
    }),
    makeActionCases({
      component: 'braintree.braintree_list_customers',
      connection: btConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: { search: { customers: { edges: [{ node: { id: 'c_1', firstName: 'Ada' } }], pageInfo: { hasNextPage: false } } } } })],
      }],
    }),
    makeActionCases({
      component: 'braintree.braintree_search_transactions',
      connection: btConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: {},
        answers: [jsonAns(200, { data: { search: { transactions: { edges: [{ node: { id: 'tx_1', status: 'SETTLED' } }], pageInfo: { hasNextPage: false } } } } })],
      }],
    }),

    // --- monday (5) ---
    makePassthroughEntry('monday.monday_api_request', mondayConn),
    makeActionCases({
      component: 'monday.monday_create_item',
      connection: mondayConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { boardId: '123', itemName: 'Task 1' },
        answers: [jsonAns(200, { data: { create_item: { id: '123456', name: 'Task 1' } }, extensions: {} })],
      }],
    }),
    makeActionCases({
      component: 'monday.monday_get_board',
      connection: mondayConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { boardId: '123' },
        answers: [jsonAns(200, { data: { boards: [{ id: '123', name: 'Main Board' }] } })],
      }],
    }),
    makeActionCases({
      component: 'monday.monday_list_boards',
      connection: mondayConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: { boards: [{ id: '123', name: 'Main Board' }] } })],
      }],
    }),
    makeActionCases({
      component: 'monday.monday_list_items',
      connection: mondayConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { boardId: '123' },
        answers: [jsonAns(200, { data: { boards: [{ items_page: { items: [{ id: '123456', name: 'Task 1' }] } }] } })],
      }],
    }),

    // --- newrelic (4) ---
    makePassthroughEntry('newrelic.newrelic_api_request', nrConn),
    makeActionCases({
      component: 'newrelic.newrelic_get_application',
      connection: nrConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { applicationId: 101 },
        answers: [jsonAns(200, { application: { id: 101, name: 'web-app' } })],
      }],
    }),
    makeActionCases({
      component: 'newrelic.newrelic_list_applications',
      connection: nrConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { applications: [{ id: 101, name: 'web-app' }] })],
      }],
    }),
    makeActionCases({
      component: 'newrelic.newrelic_run_nrql_query',
      connection: nrConn,
      ordinary: [{
        name: 'ordinary_run',
        inputs: { nrql: 'SELECT count(*) FROM Transaction' },
        answers: [jsonAns(200, { data: { actor: { account: { nrql: { results: [{ count: 42 }] } } } } })],
      }],
    }),

    // --- weaviate (4) ---
    makePassthroughEntry('weaviate.weaviate_api_request', wvConn),
    makeActionCases({
      component: 'weaviate.weaviate_delete_object',
      connection: wvConn,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { className: 'Article', id: '36ddd591-2dee-4e7e-a3cc-eb86d30a4303' },
        answers: [emptyAns(204)],
      }],
    }),
    makeActionCases({
      component: 'weaviate.weaviate_insert_object',
      connection: wvConn,
      ordinary: [{
        name: 'ordinary_insert',
        inputs: { className: 'Article', properties: { title: 'Hello' } },
        answers: [jsonAns(200, { class: 'Article', id: '36ddd591-2dee-4e7e-a3cc-eb86d30a4303', properties: { title: 'Hello' } })],
      }],
    }),
    makeActionCases({
      component: 'weaviate.weaviate_search',
      connection: wvConn,
      preAnswers: [WV_NO_GRPC],
      ordinary: [{
        name: 'ordinary_search',
        inputs: { className: 'Article', mode: 'nearVector', vector: [0.1, 0.2], properties: '["title"]' },
        answers: [WV_NO_GRPC, WV_GQL_OK],
      }],
    }),
  ];

  return raw.map((spec) => {
    const ov = G13_COVERAGE_OVERRIDES[spec.component];
    if (ov?.extraOrdinary) {
      const firstOrd = spec.cases.find((c) => c.kind === 'ordinary');
      for (const eo of ov.extraOrdinary) {
        spec.cases.splice(1, 0, {
          name: eo.name,
          kind: 'ordinary',
          inputs: JSON.stringify({ connectorInstanceId: '11111111-1111-4111-8111-111111111111', ...eo.inputs }),
          connection: firstOrd.connection,
          preparedAnswers: eo.answers,
        });
      }
    }
    return withAutoCoverage(spec, runner, ov);
  }).map((spec) => {
    if (spec.component === 'weaviate.weaviate_search' && grpcRespType) {
      const baseInputs = JSON.stringify({
        connectorInstanceId: '11111111-1111-4111-8111-111111111111',
        className: 'Article',
        mode: 'nearVector',
        vector: [0.1, 0.2],
        properties: '["title"]',
      });
      const conn = spec.cases[0].connection;
      const multi = grpcOk({
        results: [
          { metadata: { id: 'w1', distance: 0.12, distancePresent: true }, properties: { nonRefProps: { fields: { title: { textValue: 'First' } } } } },
          { metadata: { id: 'w2', distance: 0.34, distancePresent: true }, properties: { nonRefProps: { fields: { title: { textValue: 'Second' } } } } },
        ],
      });
      const empty = grpcOk({ results: [] });
      const truncated = grpcAns(Buffer.concat([grpcFrame(0, Buffer.alloc(10)), grpcTrailer(0)]).subarray(0, 9));
      const oversized = grpcAns(Buffer.concat([Buffer.from([0x00, 0x00, 0xff, 0xff, 0xff, 0x01, 0x02]), grpcTrailer(0)]));
      const extraCases = [
        { name: 'ordinary_grpc_web_multi_results', kind: 'ordinary', inputs: baseInputs, connection: conn, preparedAnswers: [multi] },
        { name: 'ordinary_grpc_web_empty', kind: 'ordinary', inputs: baseInputs, connection: conn, preparedAnswers: [empty] },
        { name: 'vendor_grpc_status_trailer', kind: 'vendor error', inputs: baseInputs, connection: conn, preparedAnswers: [grpcAns(grpcTrailer(7, 'forbidden by policy'))] },
        { name: 'vendor_grpc_status_header', kind: 'vendor error', inputs: baseInputs, connection: conn, preparedAnswers: [grpcAns(Buffer.alloc(0), [['grpc-status', '16'], ['grpc-message', 'invalid%20key']])] },
        { name: 'unreadable_grpc_truncated_frame', kind: 'unreadable answer', inputs: baseInputs, connection: conn, preparedAnswers: [truncated] },
        { name: 'unreadable_grpc_oversized_length', kind: 'unreadable answer', inputs: baseInputs, connection: conn, preparedAnswers: [oversized] },
      ];
      spec.cases.push(...extraCases);
    }
    return spec;
  });
}
