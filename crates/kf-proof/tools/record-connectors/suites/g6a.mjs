/**
 * Group G6a recording suite: 10 tenant-host / subdomain REST vendors (HTTP Basic), 54 actions.
 *   chargebee (5), connectwise (5), elasticsearch (5), freshdesk (5), freshservice (5),
 *   maxio (5), servicenow (5), woocommerce (5), wufoo (4), zendesk (10).
 */
import { SPECIAL_TEXT, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const ZD_TICKET = {
  id: 35436,
  subject: 'Help',
  status: 'open',
  priority: 'normal',
  tags: ['vip'],
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};

const FD_TICKET = { id: 35436, subject: 'Help', status: 2, priority: 1, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' };

const G6A_COVERAGE_OVERRIDES = {
  'chargebee.chargebee_create_subscription': {
    // PC 1.0 (plan_id + customer_*) and PC 2.0 (item_price_id + customer_id) are mutually exclusive.
    extraOrdinary: [{
      name: 'ordinary_pc1',
      inputs: {
        plan_id: 'plan-1',
        customer_email: 'ada@example.com',
        customer_first_name: SPECIAL_TEXT,
        customer_last_name: 'Lovelace',
      },
      answers: [jsonAns(200, { subscription: { id: '__test__8', status: 'active' }, customer: { id: 'cust_1' } })],
    }],
    skipAutoOptionals: true,
    coverageOpts: { skipSpecialText: true },
  },
  'elasticsearch.elasticsearch_search': {
    extraOrdinary: [{
      name: 'ordinary_special_text_dsl',
      inputs: { index: 'logs', query: JSON.stringify({ match: { title: SPECIAL_TEXT } }) },
      answers: [jsonAns(200, { took: 5, timed_out: false, hits: { total: { value: 1, relation: 'eq' }, hits: [{ _id: '1', _source: { a: 1 } }] } })],
    }],
    values: { query: '{"match_all":{}}' },
    coverageOpts: { skipSpecialText: true },
  },
  'woocommerce.woocommerce_create_order': {
    values: { lineItems: '[{"product_id":93,"quantity":2}]', billing: '{"first_name":"Ada"}' },
  },
  'elasticsearch.elasticsearch_index_document': {
    values: { document: '{"a":1}' },
  },
  'zendesk.zendesk-add-tag-to-ticket': {
    answersFor: (inputs, _caseName, baseAnswers) =>
      inputs.mode === 'replace'
        ? [jsonAns(200, { ticket: { ...ZD_TICKET, tags: inputs.tags } })]
        : baseAnswers,
  },
  'zendesk.zendesk-get-user-by-email': {
    // Only input is email; Node follows up with GET /users/:id/identities on non-exact match.
    answersFor: (_inputs, caseName, baseAnswers) =>
      caseName === 'ordinary_special_text'
        ? [
            jsonAns(200, { users: [{ id: 1, name: 'Ada', email: 'ada@example.com', role: 'end-user' }], count: 1 }),
            jsonAns(200, { identities: [{ id: 10, type: 'email', value: SPECIAL_TEXT }] }),
          ]
        : baseAnswers,
  },
};

export function buildSuite(runner) {
  const chargebeeConn = { authType: 'API_KEY', creds: { site: 'acme', apiKey: 'cb_invented_key' } };
  const cwConn = {
    authType: 'API_KEY',
    creds: { clientId: 'cw-client', companyId: 'acme', publicKey: 'cw_pub', privateKey: 'cw_priv', siteUrl: 'api-na.myconnectwise.net' },
  };
  const esConn = { authType: 'API_KEY', creds: { baseUrl: 'https://es.example.com', username: 'elastic', password: 'es_invented_password' } };
  const fdConn = { authType: 'API_KEY', creds: { subdomain: 'acme', apiKey: 'fd_invented_key' } };
  const fsConn = { authType: 'API_KEY', creds: { domain: 'acme', apiKey: 'fs_invented_key' } };
  const maxioConn = { authType: 'API_KEY', creds: { subdomain: 'acme', apiKey: 'mx_invented_key' } };
  const snowConn = { authType: 'API_KEY', creds: { instance: 'dev12345', username: 'admin', password: 'sn_invented_password' } };
  const wooConn = { authType: 'WOOCOMMERCE_API_KEY', creds: { storeUrl: 'https://shop.example.com', consumerKey: 'ck_invented', consumerSecret: 'cs_invented' } };
  const wufooConn = { authType: 'API_KEY', creds: { subdomain: 'acme', apiKey: 'wf_invented_key' } };
  const zdConn = { authType: 'ZENDESK_API_TOKEN', creds: { subdomain: 'acme', email: 'ada@example.com', apiToken: 'zd_invented_token' } };
  const zdOAuthConn = { authType: 'ZENDESK_OAUTH2', creds: { subdomain: 'acme', accessToken: 'zd_oauth_invented_token' } };

  const raw = [
    // --- chargebee (5) ---
    makePassthroughEntry('chargebee.chargebee_api_request', chargebeeConn),
    makeActionCases({
      component: 'chargebee.chargebee_create_subscription',
      connection: chargebeeConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { item_price_id: 'plan-monthly', customer_id: 'cust_1' },
        answers: [jsonAns(200, { subscription: { id: '__test__8', status: 'active' }, customer: { id: 'cust_1' } })],
      }],
    }),
    makeActionCases({
      component: 'chargebee.chargebee_get_subscription',
      connection: chargebeeConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { subscriptionId: '__test__8' },
        answers: [jsonAns(200, { subscription: { id: '__test__8', status: 'active' }, customer: { id: 'cust_1' } })],
      }],
    }),
    makeActionCases({
      component: 'chargebee.chargebee_list_customers',
      connection: chargebeeConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { list: [{ customer: { id: 'cust_1', email: 'ada@example.com' } }], next_offset: 'off2' })],
      }],
    }),
    makeActionCases({
      component: 'chargebee.chargebee_list_subscriptions',
      connection: chargebeeConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { list: [{ subscription: { id: '__test__8', status: 'active' } }], next_offset: 'off2' })],
      }],
    }),

    // --- connectwise (5) ---
    makePassthroughEntry('connectwise.connectwise_api_request', cwConn),
    makeActionCases({
      component: 'connectwise.connectwise_create_ticket',
      connection: cwConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { summary: 'Printer down', companyId: 10 },
        answers: [jsonAns(201, { id: 5, summary: 'Printer down', company: { id: 10, name: 'Acme' } })],
      }],
    }),
    makeActionCases({
      component: 'connectwise.connectwise_get_ticket',
      connection: cwConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { ticketId: 5 },
        answers: [jsonAns(200, { id: 5, summary: 'Printer down', company: { id: 10, name: 'Acme' } })],
      }],
    }),
    makeActionCases({
      component: 'connectwise.connectwise_list_companies',
      connection: cwConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, [{ id: 10, identifier: 'acme', name: 'Acme' }])],
      }],
    }),
    makeActionCases({
      component: 'connectwise.connectwise_list_tickets',
      connection: cwConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, [{ id: 5, summary: 'Printer down' }])],
      }],
    }),

    // --- elasticsearch (5) ---
    makePassthroughEntry('elasticsearch.elasticsearch_api_request', esConn),
    makeActionCases({
      component: 'elasticsearch.elasticsearch_delete_document',
      connection: esConn,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { index: 'logs', documentId: '1' },
        answers: [jsonAns(200, { _index: 'logs', _id: '1', _version: 2, result: 'deleted' })],
      }],
    }),
    makeActionCases({
      component: 'elasticsearch.elasticsearch_index_document',
      connection: esConn,
      ordinary: [{
        name: 'ordinary_index',
        inputs: { index: 'logs', document: '{"a":1}' },
        answers: [jsonAns(201, { _index: 'logs', _id: 'W0tpsmIBdwcYyG50zbta', _version: 1, result: 'created' })],
      }],
    }),
    makeActionCases({
      component: 'elasticsearch.elasticsearch_list_indices',
      connection: esConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ index: 'logs', health: 'green', status: 'open', 'docs.count': '10' }])],
      }],
    }),
    makeActionCases({
      component: 'elasticsearch.elasticsearch_search',
      connection: esConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { index: 'logs', query: '{"match_all":{}}' },
        answers: [jsonAns(200, { took: 5, timed_out: false, hits: { total: { value: 1, relation: 'eq' }, hits: [{ _id: '1', _source: { a: 1 } }] } })],
      }],
    }),

    // --- freshdesk (5) ---
    makePassthroughEntry('freshdesk.freshdesk_api_request', fdConn),
    makeActionCases({
      component: 'freshdesk.freshdesk_create_ticket',
      connection: fdConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'ada@example.com', subject: 'Help', description: 'Need help' },
        answers: [jsonAns(201, FD_TICKET)],
      }],
    }),
    makeActionCases({
      component: 'freshdesk.freshdesk_get_ticket',
      connection: fdConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { ticketId: 35436 },
        answers: [jsonAns(200, FD_TICKET)],
      }],
    }),
    makeActionCases({
      component: 'freshdesk.freshdesk_list_tickets',
      connection: fdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [FD_TICKET])],
      }],
    }),
    makeActionCases({
      component: 'freshdesk.freshdesk_update_ticket',
      connection: fdConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { ticketId: 35436, subject: 'Help v2' },
        answers: [jsonAns(200, { ...FD_TICKET, subject: 'Help v2' })],
      }],
    }),

    // --- freshservice (5) ---
    makePassthroughEntry('freshservice.freshservice_api_request', fsConn),
    makeActionCases({
      component: 'freshservice.freshservice_create_ticket',
      connection: fsConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { subject: 'Laptop', description: 'Needs RAM', email: 'ada@example.com' },
        answers: [jsonAns(201, { ticket: FD_TICKET })],
      }],
    }),
    makeActionCases({
      component: 'freshservice.freshservice_get_ticket',
      connection: fsConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { ticketId: 35436 },
        answers: [jsonAns(200, { ticket: FD_TICKET })],
      }],
    }),
    makeActionCases({
      component: 'freshservice.freshservice_list_assets',
      connection: fsConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, { assets: [{ id: 1, name: 'MBP', display_id: 1 }] })],
      }],
    }),
    makeActionCases({
      component: 'freshservice.freshservice_list_tickets',
      connection: fsConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, { tickets: [FD_TICKET] })],
      }],
    }),

    // --- maxio (5) ---
    makePassthroughEntry('maxio.maxio_api_request', maxioConn),
    makeActionCases({
      component: 'maxio.maxio_get_subscription',
      connection: maxioConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { subscriptionId: '101' },
        answers: [jsonAns(200, { subscription: { id: 101, state: 'active', balance_in_cents: 0 } })],
      }],
    }),
    makeActionCases({
      component: 'maxio.maxio_list_customers',
      connection: maxioConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [{ customer: { id: 1, email: 'ada@example.com', first_name: 'Ada' } }])],
      }],
    }),
    makeActionCases({
      component: 'maxio.maxio_list_invoices',
      connection: maxioConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, { invoices: [{ uid: 'inv_1', status: 'paid', total_amount: '10.00' }] })],
      }],
    }),
    makeActionCases({
      component: 'maxio.maxio_list_subscriptions',
      connection: maxioConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [{ subscription: { id: 101, state: 'active' } }])],
      }],
    }),

    // --- servicenow (5) ---
    makePassthroughEntry('servicenow.servicenow_api_request', snowConn),
    makeActionCases({
      component: 'servicenow.servicenow_create_incident',
      connection: snowConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { shortDescription: 'DB slow' },
        answers: [jsonAns(201, { result: { sys_id: '46b9490da9fe1981017c1ff3b4d1ff66', number: 'INC1', short_description: 'DB slow' } })],
      }],
    }),
    makeActionCases({
      component: 'servicenow.servicenow_get_incident',
      connection: snowConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { sysId: '46b9490da9fe1981017c1ff3b4d1ff66' },
        answers: [jsonAns(200, { result: { sys_id: '46b9490da9fe1981017c1ff3b4d1ff66', number: 'INC1', short_description: 'DB slow' } })],
      }],
    }),
    makeActionCases({
      component: 'servicenow.servicenow_list_incidents',
      connection: snowConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { result: [{ sys_id: '46b9490da9fe1981017c1ff3b4d1ff66', number: 'INC1', short_description: 'DB slow' }] })],
      }],
    }),
    makeActionCases({
      component: 'servicenow.servicenow_update_incident',
      connection: snowConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { sysId: '46b9490da9fe1981017c1ff3b4d1ff66', shortDescription: 'DB fixed' },
        answers: [jsonAns(200, { result: { sys_id: '46b9490da9fe1981017c1ff3b4d1ff66', number: 'INC1', short_description: 'DB fixed' } })],
      }],
    }),

    // --- woocommerce (5) ---
    makePassthroughEntry('woocommerce.woocommerce_api_request', wooConn),
    makeActionCases({
      component: 'woocommerce.woocommerce_create_order',
      connection: wooConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { lineItems: '[{"product_id":93,"quantity":2}]' },
        answers: [jsonAns(201, { id: 727, number: '727', status: 'processing', total: '20.00' })],
      }],
    }),
    makeActionCases({
      component: 'woocommerce.woocommerce_get_product',
      connection: wooConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { productId: 93 },
        answers: [jsonAns(200, { id: 93, name: 'Mug', price: '10.00', status: 'publish' })],
      }],
    }),
    makeActionCases({
      component: 'woocommerce.woocommerce_list_orders',
      connection: wooConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [{ id: 727, number: '727', status: 'processing', total: '20.00' }])],
      }],
    }),
    makeActionCases({
      component: 'woocommerce.woocommerce_list_products',
      connection: wooConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [{ id: 93, name: 'Mug', price: '10.00', status: 'publish' }])],
      }],
    }),

    // --- wufoo (4) ---
    makePassthroughEntry('wufoo.wufoo_api_request', wufooConn),
    makeActionCases({
      component: 'wufoo.wufoo_get_entries',
      connection: wufooConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { formHash: 'z7x3k1' },
        answers: [jsonAns(200, { Entries: [{ EntryId: '1', Field1: 'Ada' }] })],
      }],
    }),
    makeActionCases({
      component: 'wufoo.wufoo_get_form_fields',
      connection: wufooConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { formHash: 'z7x3k1' },
        answers: [jsonAns(200, { Fields: [{ ID: 'Field1', Title: 'Name', Type: 'text' }] })],
      }],
    }),
    makeActionCases({
      component: 'wufoo.wufoo_list_forms',
      connection: wufooConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { Forms: [{ Name: 'Contact', Hash: 'z7x3k1', EntryCountToday: '1' }] })],
      }],
    }),

    // --- zendesk (10) ---
    makePassthroughEntry('zendesk.zendesk_api_request', zdConn, [], [], [{
      name: 'err_oauth2_rejected',
      connection: zdOAuthConn,
      inputs: { method: 'GET', path: '/items' },
      answers: [],
    }]),
    makeActionCases({
      component: 'zendesk.zendesk-add-comment',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_comment',
          inputs: { ticketId: 35436, body: 'Looking into it' },
          answers: [jsonAns(200, { ticket: ZD_TICKET, audit: {} })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { ticketId: 35436, body: 'Looking into it' },
          answers: [jsonAns(200, { ticket: ZD_TICKET, audit: {} })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-add-tag-to-ticket',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_tag',
          inputs: { ticketId: 35436, tags: ['vip', 'urgent'] },
          answers: [jsonAns(200, { tags: ['vip', 'urgent'] })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { ticketId: 35436, tags: ['vip', 'urgent'] },
          answers: [jsonAns(200, { tags: ['vip', 'urgent'] })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-create-ticket',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_create',
          inputs: { subject: 'Help', commentBody: 'Details', requesterEmail: 'ada@example.com' },
          answers: [jsonAns(201, { ticket: ZD_TICKET, audit: {} })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { subject: 'Help', commentBody: 'Details', requesterEmail: 'ada@example.com' },
          answers: [jsonAns(201, { ticket: ZD_TICKET, audit: {} })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-create-user',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_create',
          inputs: { name: 'Ada', email: 'ada@example.com' },
          answers: [jsonAns(201, { user: { id: 1, name: 'Ada', email: 'ada@example.com', role: 'end-user', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { name: 'Ada', email: 'ada@example.com' },
          answers: [jsonAns(201, { user: { id: 1, name: 'Ada', email: 'ada@example.com', role: 'end-user', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-get-organization',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_get',
          inputs: { organizationId: 100 },
          answers: [jsonAns(200, { organization: { id: 100, name: 'Acme', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { organizationId: 100 },
          answers: [jsonAns(200, { organization: { id: 100, name: 'Acme', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-get-user-by-email',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_get',
          inputs: { email: 'ada@example.com' },
          answers: [jsonAns(200, { users: [{ id: 1, name: 'Ada', email: 'ada@example.com', role: 'end-user' }], count: 1 })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { email: 'ada@example.com' },
          answers: [jsonAns(200, { users: [{ id: 1, name: 'Ada', email: 'ada@example.com', role: 'end-user' }], count: 1 })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-search-tickets',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_search',
          inputs: { query: 'status:open' },
          answers: [jsonAns(200, { results: [ZD_TICKET], count: 1, next_page: null })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { query: 'status:open' },
          answers: [jsonAns(200, { results: [ZD_TICKET], count: 1, next_page: null })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-update-organization',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_update',
          inputs: { organizationId: 100, name: 'Acme Corp' },
          answers: [jsonAns(200, { organization: { id: 100, name: 'Acme Corp', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { organizationId: 100, name: 'Acme Corp' },
          answers: [jsonAns(200, { organization: { id: 100, name: 'Acme Corp', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'zendesk.zendesk-update-ticket',
      connection: zdConn,
      ordinary: [
        {
          name: 'ordinary_update',
          inputs: { ticketId: 35436, subject: 'Help v2' },
          answers: [jsonAns(200, { ticket: { ...ZD_TICKET, subject: 'Help v2' }, audit: {} })],
        },
        {
          name: 'ordinary_oauth2',
          connection: zdOAuthConn,
          inputs: { ticketId: 35436, subject: 'Help v2' },
          answers: [jsonAns(200, { ticket: { ...ZD_TICKET, subject: 'Help v2' }, audit: {} })],
        },
      ],
    }),
  ];

  return raw.map((spec) => {
    const ov = G6A_COVERAGE_OVERRIDES[spec.component];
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
    if (ov?.skipAutoOptionals) return spec;
    return withAutoCoverage(spec, runner, ov);
  });
}
