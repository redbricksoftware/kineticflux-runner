/**
 * Group G17 Part 1 recording suite (A9 HTTP steps, no containers needed):
 *   - adp.adp_api_request (version 4): svc egress proxy HMAC-v2 POST
 *   - adp.adp_tools (version 1): zero-HTTP preview Tool[] descriptors
 *   - mcp.mcp_tools (version 2): MCP Streamable HTTP JSON-RPC discovery
 */
import {
  emptyAns,
  jsonAns,
  makeActionCases,
  withAutoCoverage,
} from '../suite-helpers.mjs';

const ADP_CONN = {
  authType: 'ADP_MTLS_OAUTH',
  creds: {},
};

const MCP_CONN = {
  vendor: 'mcp',
  authType: 'MCP_SERVER',
  creds: {
    serverUrl: 'https://mcp.example.com/mcp',
    token: 'mcp_invented_token',
  },
};

const adpResp = (statusCode, body, extraHeaders = []) => ({
  status: 200,
  headers: [['content-type', 'application/json'], ...extraHeaders],
  bodyBase64: Buffer.from(JSON.stringify({ statusCode, body }), 'utf8').toString('base64'),
});

const proxyErr = (status, body = { message: 'proxy error' }, extraHeaders = []) => ({
  status,
  headers: [['content-type', 'application/json'], ...extraHeaders],
  bodyBase64: Buffer.from(JSON.stringify(body), 'utf8').toString('base64'),
});

const MCP_INIT_RES = jsonAns(200, {
  jsonrpc: '2.0',
  id: 0,
  result: {
    protocolVersion: '2025-03-26',
    capabilities: { tools: {} },
    serverInfo: { name: 'test-mcp', version: '1.0.0' },
  },
});
const MCP_INITIALIZED_RES = emptyAns(202);
const MCP_TOOLS_PAGE1 = jsonAns(200, {
  jsonrpc: '2.0',
  id: 1,
  result: {
    tools: [
      {
        name: 'repo.search',
        description: 'Search\u200b repos\u202e cleanly',
        inputSchema: {
          type: 'object',
          properties: { query: { type: 'string', description: 'Query text' } },
          required: ['query'],
        },
      },
      {
        name: 'bad_schema_tool',
        description: 'Has invalid non-object schema',
        inputSchema: { type: 'string' },
      },
    ],
    nextCursor: 'cursor-2',
  },
});
const MCP_TOOLS_PAGE2 = jsonAns(200, {
  jsonrpc: '2.0',
  id: 2,
  result: {
    tools: [
      {
        name: 'get_item',
        description: 'Fetch an item by ID.',
        inputSchema: {
          type: 'object',
          properties: { id: { type: 'string' } },
          required: ['id'],
        },
      },
    ],
  },
});

const ADP_ENDPOINTS = [
  'Workers',
  'Worker Demographics',
  'Pay Statements',
  'Pay Statements (Workforce Now)',
  'Time Cards',
  'Team Time Cards',
  'Jobs (Workforce Now)',
  'Other (custom path)',
];

const ADP_TOOLS_TILES = [
  'Worker',
  'Pay Statements',
  'Time Off',
  'Worker Assignment',
  'Worker Assignment v3',
  'Worker HR Profiles',
  'Worker Lifecycle',
  'Worker Identification',
  'Worker Biological',
  'Worker Deployment',
  'Worker Leaves',
  'Worker Payroll Instructions',
  'Worker Personal Communication',
  'Worker Business Communication',
  'Worker Compensation',
  'Worker Demographic',
  'Pay Data Input',
  'Pay Distributions',
  'US Tax Profiles',
  'Deduction Configurations',
  'Time Cards',
  'Team Time Cards',
  'Work Schedules',
  'Talent',
  'Job Applicants',
  'Job Requisitions',
  'Applicant Onboarding',
  'Benefits',
  'Data Collection Entries',
];

const G17_COVERAGE_OVERRIDES = {
  'adp.adp_api_request': {
    values: {
      endpoint: 'Other (custom path)',
      custom_path: '/hr/v2/workers',
      resource_id: 'AOID-1',
      method: 'POST',
      query_params: { $filter: "name eq 'A'" },
      body: [{ key: 'a', value: 1 }],
      result_mode: 'All',
      timeout: 15,
      raise_on_status: true,
    },
    coverageOpts: { skipSpecialText: true },
  },
  'adp.adp_tools': {
    values: {
      tiles: ADP_TOOLS_TILES,
      raise_on_status: true,
    },
    coverageOpts: { skipSpecialText: true },
  },
};

export function buildSuite(runner) {
  process.env.SVC_INTERNAL_URL = 'https://svc.internal.test';
  process.env.SVC_INTERNAL_TOKEN = 'svc-internal-token-invented-0001';

  const adpWorkersPage1 = Array.from({ length: 100 }, (_, i) => ({ associateOID: `w-${i}` }));
  const adpApiBase = makeActionCases({
    component: 'adp.adp_api_request',
    connection: ADP_CONN,
    ordinary: [
      {
        name: 'ordinary_top20_workers',
        inputs: { endpoint: 'Workers', method: 'GET', result_mode: 'Top 20' },
        answers: [adpResp(200, { workers: [{ associateOID: 'w-1' }] })],
      },
      {
        name: 'ordinary_all_paginated_past_end',
        inputs: { endpoint: 'Workers', method: 'GET', result_mode: 'All', timeout: 15 },
        answers: [
          adpResp(200, { workers: adpWorkersPage1, meta: { completeIndicator: false } }),
          adpResp(400, { confirmMessage: { confirmMessageID: { idValue: 'past-end' } } }),
        ],
      },
      {
        name: 'ordinary_all_unpaged_pay_statements',
        inputs: { endpoint: 'Pay Statements', resource_id: 'AOID-1', method: 'GET', result_mode: 'All' },
        answers: [adpResp(200, { payStatements: [{ id: 'ps-1' }] })],
      },
      {
        name: 'ordinary_post_body',
        inputs: {
          endpoint: 'Other (custom path)',
          custom_path: '/events/hr/v1/worker.change',
          method: 'POST',
          query_params: { mode: 'sync' },
          body: [{ key: 'event', value: 'hire' }],
          raise_on_status: false,
        },
        answers: [adpResp(200, { ok: true })],
      },
      {
        name: 'ordinary_404_not_raised',
        inputs: { endpoint: 'Workers', resource_id: 'missing', method: 'GET', raise_on_status: false },
        answers: [adpResp(404, { error: 'not found' })],
      },
      ...ADP_ENDPOINTS.map((ep) => ({
        name: `ordinary_endpoint_${ep.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
        inputs: {
          endpoint: ep,
          ...(ep === 'Other (custom path)' ? { custom_path: '/hr/v2/custom' } : {}),
          ...(['Pay Statements', 'Pay Statements (Workforce Now)', 'Time Cards', 'Team Time Cards'].includes(ep)
            ? { resource_id: 'AOID-1' }
            : {}),
          method: 'GET',
          result_mode: 'Top 20',
        },
        answers: [adpResp(200, { items: [] })],
      })),
    ],
    extraErrors: [
      {
        name: 'vendor_404_raise_on_status',
        inputs: { endpoint: 'Workers', method: 'GET', raise_on_status: true },
        answers: [adpResp(404, { error: 'not found' })],
      },
      {
        name: 'vendor_adp_401_terminal',
        inputs: { endpoint: 'Workers', method: 'GET' },
        answers: [adpResp(401, { error: 'unauthorized' })],
      },
      {
        name: 'vendor_proxy_refused_credentials',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [proxyErr(400, { secret: 'hidden' }, [['x-kf-adp-refused', 'credentials'], ['x-kf-adp-reached', 'no']])],
      },
      {
        name: 'vendor_proxy_refused_disabled',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [proxyErr(400, { secret: 'hidden' }, [['x-kf-adp-refused', 'disabled'], ['x-kf-adp-reached', 'no']])],
      },
      {
        name: 'vendor_proxy_refused_request',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [proxyErr(400, { secret: 'hidden' }, [['x-kf-adp-refused', 'request'], ['x-kf-adp-reached', 'no']])],
      },
      {
        name: 'vendor_proxy_500_post_not_reached',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [proxyErr(500, { error: 'down' }, [['x-kf-adp-reached', 'no']])],
      },
      {
        name: 'vendor_proxy_500_post_maybe_reached',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [proxyErr(500, { error: 'down' }, [['x-kf-adp-reached', 'maybe']])],
      },
      {
        name: 'vendor_proxy_424_post_maybe_reached',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [proxyErr(424, { error: 'failed dependency' }, [['x-kf-adp-reached', 'maybe']])],
      },
      {
        name: 'vendor_proxy_network_error',
        inputs: { endpoint: 'Workers', method: 'POST', body: [{ key: 'a', value: 1 }] },
        answers: [{ networkError: { code: 'ECONNRESET', message: 'socket hang up' } }],
      },
    ],
  });
  // adp_api_request proxies via svc and never calls ctx.connectorInstanceResolver.
  adpApiBase.cases = adpApiBase.cases.filter((c) => c.kind !== 'sign-in');

  const adpToolsBase = makeActionCases({
    component: 'adp.adp_tools',
    connection: ADP_CONN,
    ordinary: [
      {
        name: 'ordinary_empty_tiles',
        inputs: { tiles: [] },
        answers: [],
      },
      {
        name: 'ordinary_worker_tile',
        inputs: { tiles: ['Worker'], raise_on_status: false },
        answers: [],
      },
      {
        name: 'ordinary_unknown_tile_skipped',
        inputs: { tiles: ['DoesNotExist'], raise_on_status: true },
        answers: [],
      },
    ],
  });
  // adp_tools is pure local descriptor assembly (0 HTTP calls, never resolves creds).
  adpToolsBase.cases = adpToolsBase.cases.filter(
    (c) => c.kind !== 'vendor error' && c.kind !== 'unreadable answer' && c.kind !== 'sign-in',
  );

  const mcpBase = makeActionCases({
    component: 'mcp.mcp_tools',
    connection: MCP_CONN,
    preAnswers: [MCP_INIT_RES, MCP_INITIALIZED_RES, emptyAns(405)],
    ordinary: [
      {
        name: 'ordinary_list_tools_paginated',
        inputs: {},
        answers: [MCP_INIT_RES, MCP_INITIALIZED_RES, emptyAns(405), MCP_TOOLS_PAGE1, MCP_TOOLS_PAGE2],
      },
    ],
    extraErrors: [
      {
        name: 'vendor_bad_control_char_tool_name',
        answers: [
          MCP_INIT_RES,
          MCP_INITIALIZED_RES,
          emptyAns(405),
          jsonAns(200, {
            jsonrpc: '2.0',
            id: 1,
            result: { tools: [{ name: 'bad\u0007name', description: 'x', inputSchema: { type: 'object' } }] },
          }),
        ],
      },
      {
        name: 'vendor_missing_tools_array',
        answers: [
          MCP_INIT_RES,
          MCP_INITIALIZED_RES,
          emptyAns(405),
          jsonAns(200, { jsonrpc: '2.0', id: 1, result: {} }),
        ],
      },
    ],
  });
  mcpBase.cases.push(
    {
      name: 'vendor_ssrf_loopback_refused',
      kind: 'vendor error',
      inputs: JSON.stringify({ connectorInstanceId: '11111111-1111-4111-8111-111111111111' }),
      connection: { vendor: 'mcp', authType: 'MCP_SERVER', creds: { serverUrl: 'http://127.0.0.1:8080/mcp' } },
      preparedAnswers: [],
    },
    {
      name: 'vendor_wrong_vendor_tag',
      kind: 'sign-in',
      inputs: JSON.stringify({ connectorInstanceId: '11111111-1111-4111-8111-111111111111' }),
      connection: { vendor: 'other', authType: 'MCP_SERVER', creds: { serverUrl: 'https://mcp.example.com/mcp' } },
      preparedAnswers: [],
    },
  );

  const raw = [adpApiBase, adpToolsBase, mcpBase];
  return raw.map((spec) => withAutoCoverage(spec, runner, G17_COVERAGE_OVERRIDES[spec.component]));
}
