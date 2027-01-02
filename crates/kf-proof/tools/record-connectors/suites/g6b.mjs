/**
 * Group G6b recording suite: 11 tenant-host / full-URL Bearer & custom-header REST vendors, 54 actions.
 *   auth0 (5), canvas (5), docusign (4), gitlab (5), magento (5), mailchimp (4),
 *   okta (5), shopify (7), shopware (5), splunk (4), workable (5).
 */
import { emptyAns, jsonAns, makeActionCases, makePassthroughEntry, textAns, withAutoCoverage } from '../suite-helpers.mjs';

const G6B_COVERAGE_OVERRIDES = {
  'auth0.auth0_list_connections': {
    values: { cursor: '1' },
    coverageOpts: { skipSpecialText: true },
  },
  'auth0.auth0_list_users': {
    values: { cursor: '1' },
  },
  'docusign.docusign_send_envelope': {
    values: {
      recipients: [
        { email: 'a@example.com', name: 'Ada', roleName: 'Client' },
        { email: 'b@example.com', name: 'Bob', roleName: 'Signer' },
      ],
      documents: [
        { documentBase64: 'YWJj', name: 'a.txt', fileExtension: 'txt', documentId: '1' },
        { documentBase64: 'ZGVm', name: 'b.txt', fileExtension: 'txt', documentId: '2' },
      ],
    },
  },
  'shopify.shopify-get-order': { values: { orderId: '1' } },
};

export function buildSuite(runner) {
  const auth0Conn = { authType: 'API_KEY', creds: { domain: 'acme.auth0.com', accessToken: 'auth0_invented_token' } };
  const canvasConn = { authType: 'API_KEY', creds: { domain: 'acme.instructure.com', accessToken: 'canvas_invented_token' } };
  const docusignConn = { authType: 'API_KEY', creds: { baseUrl: 'https://demo.docusign.net/restapi', accountId: '11111111-1111-4111-8111-111111111111', accessToken: 'ds_invented_token' } };
  const gitlabConn = { authType: 'API_KEY', creds: { accessToken: 'glpat-invented_token' } };
  const magentoConn = { authType: 'API_KEY', creds: { domain: 'shop.example.com', accessToken: 'mag_invented_token' } };
  const mailchimpConn = { authType: 'API_KEY', creds: { apiKey: 'mc_invented-us21' } };
  const oktaConn = { authType: 'API_KEY', creds: { domain: 'acme.okta.com', apiKey: 'okta_invented_token' } };
  const shopifyConn = { authType: 'SHOPIFY_ACCESS_TOKEN', creds: { shop: 'acme.myshopify.com', accessToken: 'shpat_invented_token' } };
  const shopifyOAuthConn = { authType: 'SHOPIFY_OAUTH2', creds: { shop: 'acme.myshopify.com', accessToken: 'shpoa_invented_token' } };
  const shopwareConn = { authType: 'API_KEY', creds: { baseUrl: 'https://shop.shopware.store', accessToken: 'sw_invented_token' } };
  const splunkConn = { authType: 'API_KEY', creds: { baseUrl: 'https://acme.splunkcloud.com:8089', token: 'splunk_invented_token' } };
  const workableConn = { authType: 'API_KEY', creds: { subdomain: 'acme', apiKey: 'wk_invented_token' } };

  const raw = [
    // --- auth0 (5) ---
    makePassthroughEntry('auth0.auth0_api_request', auth0Conn),
    makeActionCases({
      component: 'auth0.auth0_create_user',
      connection: auth0Conn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'ada@example.com', password: 'InventedPassword!1' },
        answers: [jsonAns(201, { user_id: 'auth0|507f1f77bcf86cd799439020', email: 'ada@example.com' })],
      }],
    }),
    makeActionCases({
      component: 'auth0.auth0_get_user',
      connection: auth0Conn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { userId: 'auth0|507f1f77bcf86cd799439020' },
        answers: [jsonAns(200, { user_id: 'auth0|507f1f77bcf86cd799439020', email: 'ada@example.com' })],
      }],
    }),
    makeActionCases({
      component: 'auth0.auth0_list_connections',
      connection: auth0Conn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, { connections: [{ id: 'con_1', name: 'Username-Password-Authentication', strategy: 'auth0' }], start: 0, total: 1 })],
      }],
    }),
    makeActionCases({
      component: 'auth0.auth0_list_users',
      connection: auth0Conn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, { users: [{ user_id: 'auth0|1', email: 'ada@example.com' }], start: 0, total: 1 })],
      }],
    }),

    // --- canvas (5) ---
    makePassthroughEntry('canvas.canvas_api_request', canvasConn),
    makeActionCases({
      component: 'canvas.canvas_get_course',
      connection: canvasConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { courseId: '101' },
        answers: [jsonAns(200, { id: 101, name: 'Algorithms', course_code: 'CS101' })],
      }],
    }),
    makeActionCases({
      component: 'canvas.canvas_list_assignments',
      connection: canvasConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { courseId: '101', perPage: 10 },
        answers: [jsonAns(200, [{ id: 1, name: 'HW1', course_id: 101 }])],
      }],
    }),
    makeActionCases({
      component: 'canvas.canvas_list_courses',
      connection: canvasConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [{ id: 101, name: 'Algorithms', course_code: 'CS101' }])],
      }],
    }),
    makeActionCases({
      component: 'canvas.canvas_list_students',
      connection: canvasConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { courseId: '101', perPage: 10 },
        answers: [jsonAns(200, [{ id: 7, name: 'Ada Lovelace', sortable_name: 'Lovelace, Ada' }])],
      }],
    }),

    // --- docusign (4) ---
    makePassthroughEntry('docusign.docusign_api_request', docusignConn),
    makeActionCases({
      component: 'docusign.docusign_get_envelope',
      connection: docusignConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { envelopeId: '4b728be4' },
        answers: [jsonAns(200, { envelopeId: '4b728be4', status: 'sent', emailSubject: 'Sign NDA', statusDateTime: '2026-01-01T00:00:00Z' })],
      }],
    }),
    makeActionCases({
      component: 'docusign.docusign_list_envelopes',
      connection: docusignConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { fromDate: '2026-01-01' },
        answers: [jsonAns(200, { envelopes: [{ envelopeId: '4b728be4', status: 'sent', emailSubject: 'Sign NDA' }] })],
      }],
    }),
    makeActionCases({
      component: 'docusign.docusign_send_envelope',
      connection: docusignConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { emailSubject: 'Sign NDA' },
        answers: [jsonAns(201, { envelopeId: '4b728be4', status: 'sent', statusDateTime: '2026-01-01T00:00:00Z', uri: '/envelopes/4b728be4' })],
      }],
    }),

    // --- gitlab (5) ---
    makePassthroughEntry('gitlab.gitlab_api_request', gitlabConn),
    makeActionCases({
      component: 'gitlab.gitlab_create_issue',
      connection: gitlabConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { projectId: '4', title: 'Fix CI' },
        answers: [jsonAns(201, { id: 84, iid: 14, project_id: 4, title: 'Fix CI', web_url: 'https://gitlab.com/a/b/-/issues/14' })],
      }],
    }),
    makeActionCases({
      component: 'gitlab.gitlab_get_project',
      connection: gitlabConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { projectId: '4' },
        answers: [jsonAns(200, { id: 4, name: 'app', path_with_namespace: 'acme/app' })],
      }],
    }),
    makeActionCases({
      component: 'gitlab.gitlab_list_merge_requests',
      connection: gitlabConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { projectId: '4', perPage: 10 },
        answers: [jsonAns(200, [{ id: 1, iid: 2, title: 'MR', state: 'opened' }])],
      }],
    }),
    makeActionCases({
      component: 'gitlab.gitlab_list_projects',
      connection: gitlabConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 10 },
        answers: [jsonAns(200, [{ id: 4, name: 'app', path_with_namespace: 'acme/app' }])],
      }],
    }),

    // --- magento (5) ---
    makePassthroughEntry('magento.magento_api_request', magentoConn),
    makeActionCases({
      component: 'magento.magento_get_order',
      connection: magentoConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { orderId: '100' },
        answers: [jsonAns(200, { entity_id: 100, increment_id: '000000100', status: 'processing', grand_total: 42 })],
      }],
    }),
    makeActionCases({
      component: 'magento.magento_get_product',
      connection: magentoConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { sku: 'SKU-1' },
        answers: [jsonAns(200, { id: 1, sku: 'SKU-1', name: 'Mug', price: 10 })],
      }],
    }),
    makeActionCases({
      component: 'magento.magento_list_orders',
      connection: magentoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { items: [{ entity_id: 100, increment_id: '000000100', status: 'processing' }], total_count: 1 })],
      }],
    }),
    makeActionCases({
      component: 'magento.magento_list_products',
      connection: magentoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { items: [{ id: 1, sku: 'SKU-1', name: 'Mug', price: 10 }], total_count: 1 })],
      }],
    }),

    // --- mailchimp (4) ---
    makePassthroughEntry('mailchimp.mailchimp_api_request', mailchimpConn),
    makeActionCases({
      component: 'mailchimp.mailchimp_add_subscriber',
      connection: mailchimpConn,
      ordinary: [{
        name: 'ordinary_add',
        inputs: { listId: 'list1', email: 'ada@example.com' },
        answers: [jsonAns(200, { id: '852aaa9532cb36adfb5e9fef7a4206a9', email_address: 'ada@example.com', status: 'subscribed', list_id: 'list1' })],
      }],
    }),
    makeActionCases({
      component: 'mailchimp.mailchimp_list_audiences',
      connection: mailchimpConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { count: 10 },
        answers: [jsonAns(200, { lists: [{ id: 'list1', name: 'Newsletter', stats: { member_count: 5 } }], total_items: 1 })],
      }],
    }),
    makeActionCases({
      component: 'mailchimp.mailchimp_list_members',
      connection: mailchimpConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { listId: 'list1', count: 10 },
        answers: [jsonAns(200, { members: [{ id: 'm1', email_address: 'ada@example.com', status: 'subscribed' }], total_items: 1 })],
      }],
    }),

    // --- okta (5) ---
    makePassthroughEntry('okta.okta_api_request', oktaConn),
    makeActionCases({
      component: 'okta.okta_assign_user_to_group',
      connection: oktaConn,
      ordinary: [{
        name: 'ordinary_assign',
        inputs: { userId: '00u1', groupId: '00g1' },
        answers: [emptyAns(204)],
      }],
    }),
    makeActionCases({
      component: 'okta.okta_create_user',
      connection: oktaConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.com', login: 'ada@example.com' },
        answers: [jsonAns(200, { id: '00ub0oNGTSWTBKOLGLNR', status: 'STAGED', profile: { login: 'ada@example.com', email: 'ada@example.com' } })],
      }],
    }),
    makeActionCases({
      component: 'okta.okta_get_user',
      connection: oktaConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { userId: '00u1' },
        answers: [jsonAns(200, { id: '00u1', status: 'ACTIVE', profile: { login: 'ada@example.com', email: 'ada@example.com' } })],
      }],
    }),
    makeActionCases({
      component: 'okta.okta_list_users',
      connection: oktaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, [{ id: '00u1', status: 'ACTIVE', profile: { login: 'ada@example.com' } }])],
      }],
    }),

    // --- shopify (7) ---
    makePassthroughEntry('shopify.shopify_api_request', shopifyConn, [], [{
      name: 'ordinary_oauth2',
      connection: shopifyOAuthConn,
      inputs: { method: 'GET', path: '/items' },
      answers: [jsonAns(200, { items: [{ id: '1' }] })],
    }]),
    makeActionCases({
      component: 'shopify.shopify-create-product',
      connection: shopifyConn,
      ordinary: [
        {
          name: 'ordinary_create',
          inputs: { title: 'Shirt' },
          answers: [jsonAns(201, { product: { id: 1072481062, title: 'Shirt', status: 'active' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: shopifyOAuthConn,
          inputs: { title: 'Shirt' },
          answers: [jsonAns(201, { product: { id: 1072481062, title: 'Shirt', status: 'active' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'shopify.shopify-get-order',
      connection: shopifyConn,
      ordinary: [
        {
          name: 'ordinary_get',
          inputs: { orderId: '1' },
          answers: [jsonAns(200, { order: { id: 1, name: '#1001', total_price: '10.00' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: shopifyOAuthConn,
          inputs: { orderId: '1' },
          answers: [jsonAns(200, { order: { id: 1, name: '#1001', total_price: '10.00' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'shopify.shopify-get-product',
      connection: shopifyConn,
      ordinary: [
        {
          name: 'ordinary_get',
          inputs: { productId: '1072481062' },
          answers: [jsonAns(200, { product: { id: 1072481062, title: 'Shirt', status: 'active' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: shopifyOAuthConn,
          inputs: { productId: '1072481062' },
          answers: [jsonAns(200, { product: { id: 1072481062, title: 'Shirt', status: 'active' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'shopify.shopify-list-orders',
      connection: shopifyConn,
      ordinary: [
        {
          name: 'ordinary_list',
          inputs: { limit: 10 },
          answers: [jsonAns(200, { orders: [{ id: 1, name: '#1001', total_price: '10.00' }] })],
        },
        {
          name: 'ordinary_oauth2',
          connection: shopifyOAuthConn,
          inputs: { limit: 10 },
          answers: [jsonAns(200, { orders: [{ id: 1, name: '#1001', total_price: '10.00' }] })],
        },
      ],
    }),
    makeActionCases({
      component: 'shopify.shopify-list-products',
      connection: shopifyConn,
      ordinary: [
        {
          name: 'ordinary_list',
          inputs: { limit: 10 },
          answers: [jsonAns(200, { products: [{ id: 1072481062, title: 'Shirt', status: 'active' }] })],
        },
        {
          name: 'ordinary_oauth2',
          connection: shopifyOAuthConn,
          inputs: { limit: 10 },
          answers: [jsonAns(200, { products: [{ id: 1072481062, title: 'Shirt', status: 'active' }] })],
        },
      ],
    }),
    makeActionCases({
      component: 'shopify.shopify-update-product',
      connection: shopifyConn,
      ordinary: [
        {
          name: 'ordinary_update',
          inputs: { productId: '632910392', title: 'Shirt v2' },
          answers: [jsonAns(200, { product: { id: 632910392, title: 'Shirt v2', status: 'active' } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: shopifyOAuthConn,
          inputs: { productId: '632910392', title: 'Shirt v2' },
          answers: [jsonAns(200, { product: { id: 632910392, title: 'Shirt v2', status: 'active' } })],
        },
      ],
    }),

    // --- shopware (5) ---
    makePassthroughEntry('shopware.shopware_api_request', shopwareConn),
    makeActionCases({
      component: 'shopware.shopware_get_order',
      connection: shopwareConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { orderId: 'ord1' },
        answers: [jsonAns(200, { data: { id: 'ord1', orderNumber: '10001', amountTotal: 25 } })],
      }],
    }),
    makeActionCases({
      component: 'shopware.shopware_get_product',
      connection: shopwareConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { productId: 'prd1' },
        answers: [jsonAns(200, { data: { id: 'prd1', productNumber: 'SW100', name: 'Mug' } })],
      }],
    }),
    makeActionCases({
      component: 'shopware.shopware_list_orders',
      connection: shopwareConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { data: [{ id: 'ord1', orderNumber: '10001' }], total: 1 })],
      }],
    }),
    makeActionCases({
      component: 'shopware.shopware_list_products',
      connection: shopwareConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { data: [{ id: 'prd1', productNumber: 'SW100', name: 'Mug' }], total: 1 })],
      }],
    }),

    // --- splunk (4) ---
    makePassthroughEntry('splunk.splunk_api_request', splunkConn),
    makeActionCases({
      component: 'splunk.splunk_list_indexes',
      connection: splunkConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { entry: [{ name: 'main', content: { totalEventCount: 10 } }] })],
      }],
    }),
    makeActionCases({
      component: 'splunk.splunk_search',
      connection: splunkConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { search: 'search index=main | head 1' },
        answers: [textAns(200, '{"preview":false,"result":{"host":"web1"}}\n', 'application/json')],
      }],
    }),
    makeActionCases({
      component: 'splunk.splunk_submit_event',
      connection: splunkConn,
      ordinary: [{
        name: 'ordinary_submit',
        inputs: { event: 'hello splunk' },
        answers: [textAns(200, '<response><results><result><field k="bytes"><value><text>12</text></value></field></result></results></response>', 'text/xml')],
      }],
    }),

    // --- workable (5) ---
    makePassthroughEntry('workable.workable_api_request', workableConn),
    makeActionCases({
      component: 'workable.workable_create_candidate',
      connection: workableConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { shortcode: 'ENG1', firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.com' },
        answers: [jsonAns(201, { status: 'created', candidate: { id: '3fc9a80f', name: 'Ada Lovelace' } })],
      }],
    }),
    makeActionCases({
      component: 'workable.workable_get_job',
      connection: workableConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { shortcode: 'ENG1' },
        answers: [jsonAns(200, { id: 'job_1', shortcode: 'ENG1', title: 'Engineer', state: 'published' })],
      }],
    }),
    makeActionCases({
      component: 'workable.workable_list_candidates',
      connection: workableConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { candidates: [{ id: '3fc9a80f', name: 'Ada Lovelace' }] })],
      }],
    }),
    makeActionCases({
      component: 'workable.workable_list_jobs',
      connection: workableConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { jobs: [{ shortcode: 'ENG1', title: 'Engineer', state: 'published' }] })],
      }],
    }),
  ];

  return raw.map((spec) => withAutoCoverage(spec, runner, G6B_COVERAGE_OVERRIDES[spec.component]));
}
