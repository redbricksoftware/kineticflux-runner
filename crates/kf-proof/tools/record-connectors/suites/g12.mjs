/**
 * Group G12 recording suite: 14 OAuth2 token-exchange / session-cached / pre-minted REST vendors, 68 actions.
 *   salesforce (6), anaplan (5), box (5), coupa (5), cvent (5), domo (5),
 *   marketo (5), onelogin (5), paylocity (4), paypal (5), sfmc (5),
 *   sugarcrm (5), tableau (3), zoominfo (5).
 */
import { enumOptionsOf } from '../coverage.mjs';
import { binAns, emptyAns, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const SAMPLE_FILE = {
  handleType: 'file',
  bytes: Buffer.from('hi!', 'utf8').toString('base64'),
  filename: 'hello.txt',
  mimeType: 'text/plain',
  sizeBytes: 3,
};

const G12_COVERAGE_OVERRIDES = {
  'anaplan.anaplan-run-export-action': {
    values: { workspaceId: 'ws_1', modelId: 'mod_1', exportId: '116000000001' },
  },
  'box.box_upload_file': {
    values: { folderId: '0', file: SAMPLE_FILE },
  },
  'cvent.cvent-list-attendees': {
    coverageOpts: { skipSpecialText: true },
  },
  'cvent.cvent-list-registrations': {
    coverageOpts: { skipSpecialText: true },
  },
  'marketo.marketo-list-leads': {
    values: { emails: 'a@example.com,b@example.com' },
  },
  'marketo.marketo-trigger-campaign': {
    values: { campaignId: '1', leadIds: '1' },
    coverageOpts: { skipSpecialText: true },
  },
  'paylocity.paylocity-add-employee': {
    values: { employeeData: { firstName: 'Ada', lastName: 'Lovelace' } },
  },
  'paypal.paypal-create-order': {
    values: { amount: '10.00', currencyCode: 'USD' },
    coverageOpts: { skipSpecialText: true },
  },
  'salesforce.salesforce_create_record': {
    values: { sobject: 'Account', fields: { Name: 'Acme' } },
    extraOrdinary: [{
      name: 'ordinary_special_text_fields',
      inputs: { sobject: 'Account', fields: { Name: 'Café 🚀 "a&b/c%20"\nline2' } },
      answers: [
        jsonAns(200, { access_token: 'sf_tok_invented', instance_url: 'https://acme.my.salesforce.com', token_type: 'Bearer' }),
        jsonAns(201, { id: '001D000000IqhSLIAZ', errors: [], success: true }),
      ],
    }],
    coverageOpts: { skipSpecialText: true },
  },
  'salesforce.salesforce_delete_record': {
    coverageOpts: { skipSpecialText: true },
  },
  'salesforce.salesforce_query': {
    values: { bindings: { n: 'Acme' }, nextRecordsUrl: '/services/data/v60.0/query/01g-1' },
  },
  'salesforce.salesforce_update_record': {
    values: { sobject: 'Account', recordId: '001D000000IqhSLIAZ', fields: { Name: 'Acme2' } },
    extraOrdinary: [{
      name: 'ordinary_special_text_fields',
      inputs: { sobject: 'Account', recordId: '001D000000IqhSLIAZ', fields: { Name: 'Café 🚀 "a&b/c%20"\nline2' } },
      answers: [
        jsonAns(200, { access_token: 'sf_tok_invented', instance_url: 'https://acme.my.salesforce.com', token_type: 'Bearer' }),
        emptyAns(204),
      ],
    }],
    coverageOpts: { skipSpecialText: true },
  },
  'salesforce.salesforce_upsert_record': {
    values: { sobject: 'Account', externalIdField: 'Ext__c', fields: { Ext__c: '1', Name: 'Acme' } },
    extraOrdinary: [{
      name: 'ordinary_special_text_fields',
      inputs: { sobject: 'Account', externalIdField: 'Ext__c', fields: { Ext__c: '1', Name: 'Café 🚀 "a&b/c%20"\nline2' } },
      answers: [
        jsonAns(200, { access_token: 'sf_tok_invented', instance_url: 'https://acme.my.salesforce.com', token_type: 'Bearer' }),
        jsonAns(201, { id: '001D000000IqhSLIAZ', errors: [], success: true, created: true }),
      ],
    }],
    coverageOpts: { skipSpecialText: true },
  },
  'sfmc.sfmc-upsert-data-extension-rows': {
    values: { externalKey: 'k', rows: [{ keys: { id: '1' }, values: { name: 'a' } }, { keys: { id: '2' }, values: { name: 'b' } }] },
  },
  'sugarcrm.sugarcrm-create-record': {
    values: { module: 'Leads', fields: { last_name: 'Lovelace' } },
  },
  'zoominfo.zoominfo-enrich-company': {
    values: { companyName: 'Acme' },
    skipAutoEnums: true,
    useAllEnumOptions: 'outputFields',
  },
  'zoominfo.zoominfo-enrich-contact': {
    values: { email: 'a@example.com' },
    skipAutoEnums: true,
    useAllEnumOptions: 'outputFields',
  },
};

export function buildSuite(runner) {
  const anaplanConn = { authType: 'ANAPLAN_BASIC', creds: { username: 'ada@example.com', accessToken: 'anaplan_invented', region: 'us' } };
  const boxConn = { authType: 'API_KEY', creds: { authMode: 'developerToken', accessToken: 'box_invented' } };
  const coupaConn = { authType: 'COUPA_OAUTH2', creds: { instanceName: 'acme', clientId: 'coupa_cid', accessToken: 'coupa_invented' } };
  const cventConn = { authType: 'CVENT_OAUTH2', creds: { clientId: 'cvent_cid', accessToken: 'cvent_invented', region: 'na' } };
  const domoConn = { authType: 'DOMO_OAUTH2', creds: { clientId: 'domo_cid', accessToken: 'domo_invented' } };
  const marketoConn = { authType: 'MARKETO_OAUTH2', creds: { munchkinId: '123-ABC-456', clientId: 'mkto_cid', accessToken: 'mkto_invented' } };
  const oneloginConn = { authType: 'ONELOGIN_OAUTH2', creds: { subdomain: 'acme', clientId: 'ol_cid', accessToken: 'ol_invented' } };
  const paylocityConn = { authType: 'PAYLOCITY_OAUTH2', creds: { companyId: '12345', clientId: 'pl_cid', accessToken: 'pl_invented' } };
  const paypalConn = { authType: 'PAYPAL_OAUTH2', creds: { environment: 'sandbox', clientId: 'pp_cid', accessToken: 'pp_invented' } };
  const sfPassConn = {
    authType: 'SALESFORCE_CLIENT_CREDENTIALS',
    creds: {
      myDomainUrl: 'https://acme.my.salesforce.com',
      consumerKey: 'sf_key_invented',
      instanceUrl: 'https://acme.my.salesforce.com',
      accessToken: 'sf_tok_invented',
    },
  };
  const sfConn = {
    authType: 'SALESFORCE_CLIENT_CREDENTIALS',
    creds: {
      myDomainUrl: 'https://acme.my.salesforce.com',
      consumerKey: 'sf_key_invented',
      consumerSecret: 'sf_sec_invented',
    },
  };
  const sfmcConn = {
    authType: 'SFMC_OAUTH2',
    creds: {
      subdomain: 'mcabc123',
      clientId: 'sfmc_cid',
      accessToken: 'sfmc_invented',
      restInstanceUrl: 'https://mcabc123.rest.marketingcloudapis.com',
    },
  };
  const sugarConn = {
    authType: 'SUGARCRM_OAUTH2',
    creds: {
      instanceUrl: 'https://acme.sugarondemand.com',
      username: 'ada',
      clientId: 'sugar_cid',
      accessToken: 'sugar_invented',
    },
  };
  const tableauConn = {
    authType: 'API_KEY',
    creds: {
      serverUrl: 'https://prod-useast-b.online.tableau.com',
      personalAccessTokenName: 'kf-pat',
      personalAccessTokenSecret: 'tab_pat_invented',
      siteContentUrl: 'acme',
    },
  };
  const zoominfoConn = {
    authType: 'ZOOMINFO_PKI',
    creds: {
      username: 'ada@example.com',
      clientId: 'zi_cid',
      accessToken: 'zi_invented',
    },
  };

  const sfTokenAns = jsonAns(200, {
    access_token: 'sf_tok_invented',
    instance_url: 'https://acme.my.salesforce.com',
    token_type: 'Bearer',
  });
  const tabSignInAns = jsonAns(200, {
    credentials: {
      token: 'tab_tok_invented',
      site: { id: 'site_1', contentUrl: 'acme' },
    },
  });

  const raw = [
    // --- anaplan (5) ---
    makePassthroughEntry('anaplan.anaplan_api_request', anaplanConn),
    makeActionCases({
      component: 'anaplan.anaplan-list-models',
      connection: anaplanConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { models: [{ id: 'mod_1', name: 'Model 1' }] })],
      }],
    }),
    makeActionCases({
      component: 'anaplan.anaplan-list-workspaces',
      connection: anaplanConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { workspaces: [{ id: 'ws_1', name: 'Workspace 1' }] })],
      }],
    }),
    makeActionCases({
      component: 'anaplan.anaplan-run-export-action',
      connection: anaplanConn,
      ordinary: [{
        name: 'ordinary_run',
        inputs: { workspaceId: 'ws_1', modelId: 'mod_1', exportId: '116000000001' },
        answers: [jsonAns(200, { status: { code: 200, message: 'Success' }, task: { taskId: 'F362B99442C54425970E200037D48A91' } })],
      }],
    }),
    makeActionCases({
      component: 'anaplan.anaplan-run-process',
      connection: anaplanConn,
      ordinary: [{
        name: 'ordinary_run',
        inputs: { workspaceId: 'ws_1', modelId: 'mod_1', processId: 'proc_1' },
        answers: [jsonAns(200, { status: { code: 200, message: 'Success' }, task: { taskId: 'F362B99442C54425970E200037D48A91' } })],
      }],
    }),

    // --- box (5) ---
    makePassthroughEntry('box.box_api_request', boxConn),
    makeActionCases({
      component: 'box.box_delete_file',
      connection: boxConn,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { fileId: '12345' },
        answers: [emptyAns(204)],
      }],
    }),
    makeActionCases({
      component: 'box.box_download_file',
      connection: boxConn,
      ordinary: [{
        name: 'ordinary_download',
        inputs: { fileId: '12345' },
        answers: [binAns(200, Buffer.from('hello box'), 'text/plain')],
      }],
    }),
    makeActionCases({
      component: 'box.box_list_folder',
      connection: boxConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { folderId: '0' },
        answers: [jsonAns(200, { total_count: 1, entries: [{ id: '12345', type: 'file', name: 'a.txt' }] })],
      }],
    }),
    makeActionCases({
      component: 'box.box_upload_file',
      connection: boxConn,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { folderId: '0', file: SAMPLE_FILE },
        answers: [jsonAns(201, { total_count: 1, entries: [{ id: '12345', type: 'file', name: 'hello.txt' }] })],
      }],
    }),

    // --- coupa (5) ---
    makePassthroughEntry('coupa.coupa_api_request', coupaConn),
    makeActionCases({
      component: 'coupa.coupa-get-purchase-order',
      connection: coupaConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { id: 1 },
        answers: [jsonAns(200, { id: 1, 'po-number': 'PO-1', status: 'issued' })],
      }],
    }),
    makeActionCases({
      component: 'coupa.coupa-list-invoices',
      connection: coupaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, 'invoice-number': 'INV-1' }])],
      }],
    }),
    makeActionCases({
      component: 'coupa.coupa-list-purchase-orders',
      connection: coupaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, 'po-number': 'PO-1' }])],
      }],
    }),
    makeActionCases({
      component: 'coupa.coupa-list-suppliers',
      connection: coupaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'Acme Supply' }])],
      }],
    }),

    // --- cvent (5) ---
    makePassthroughEntry('cvent.cvent_api_request', cventConn),
    makeActionCases({
      component: 'cvent.cvent-get-event',
      connection: cventConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { eventId: '04ca6ae2-0dc3-487b-953e-86d6abbdf7d3' },
        answers: [jsonAns(200, { id: 'ev_1', title: 'Summit' })],
      }],
    }),
    makeActionCases({
      component: 'cvent.cvent-list-attendees',
      connection: cventConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { eventId: '04ca6ae2-0dc3-487b-953e-86d6abbdf7d3' },
        answers: [jsonAns(200, { data: [{ id: 'att_1' }], paging: { totalCount: 1 } })],
      }],
    }),
    makeActionCases({
      component: 'cvent.cvent-list-events',
      connection: cventConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'ev_1', title: 'Summit' }], paging: { totalCount: 1 } })],
      }],
    }),
    makeActionCases({
      component: 'cvent.cvent-list-registrations',
      connection: cventConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { eventId: '04ca6ae2-0dc3-487b-953e-86d6abbdf7d3' },
        answers: [jsonAns(200, { data: [{ id: 'reg_1' }], paging: { totalCount: 1 } })],
      }],
    }),

    // --- domo (5) ---
    makePassthroughEntry('domo.domo_api_request', domoConn),
    makeActionCases({
      component: 'domo.domo-get-dataset',
      connection: domoConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { datasetId: 'ds_1' },
        answers: [jsonAns(200, { id: 'ds_1', name: 'Sales' })],
      }],
    }),
    makeActionCases({
      component: 'domo.domo-list-datasets',
      connection: domoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'ds_1', name: 'Sales' }])],
      }],
    }),
    makeActionCases({
      component: 'domo.domo-list-users',
      connection: domoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'Ada' }])],
      }],
    }),
    makeActionCases({
      component: 'domo.domo-query-dataset',
      connection: domoConn,
      ordinary: [{
        name: 'ordinary_query',
        inputs: { datasetId: 'ds_1', sql: 'SELECT * FROM table' },
        answers: [jsonAns(200, { columns: ['id'], rows: [[1]], numRows: 1 })],
      }],
    }),

    // --- marketo (5) ---
    makePassthroughEntry('marketo.marketo_api_request', marketoConn),
    makeActionCases({
      component: 'marketo.marketo-create-lead',
      connection: marketoConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(200, { requestId: 'e42b#14272d07d78', success: true, result: [{ id: 50, status: 'created' }] })],
      }],
    }),
    makeActionCases({
      component: 'marketo.marketo-list-campaigns',
      connection: marketoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { requestId: 'e42b#1', success: true, result: [{ id: 1, name: 'Welcome' }] })],
      }],
    }),
    makeActionCases({
      component: 'marketo.marketo-list-leads',
      connection: marketoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { emails: 'a@example.com' },
        answers: [jsonAns(200, { requestId: 'e42b#2', success: true, result: [{ id: 50, email: 'a@example.com' }] })],
      }],
    }),
    makeActionCases({
      component: 'marketo.marketo-trigger-campaign',
      connection: marketoConn,
      ordinary: [{
        name: 'ordinary_trigger',
        inputs: { campaignId: 1, leadIds: '1' },
        answers: [jsonAns(200, { requestId: 'e42b#14272d07d78', success: true, result: [{ id: 50 }] })],
      }],
    }),

    // --- onelogin (5) ---
    makePassthroughEntry('onelogin.onelogin_api_request', oneloginConn),
    makeActionCases({
      component: 'onelogin.onelogin-create-user',
      connection: oneloginConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(201, { id: 77709043, email: 'a@example.com', username: 'u', status: 1 })],
      }],
    }),
    makeActionCases({
      component: 'onelogin.onelogin-get-user',
      connection: oneloginConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { userId: 77709043 },
        answers: [jsonAns(200, { id: 77709043, email: 'a@example.com', username: 'u', status: 1 })],
      }],
    }),
    makeActionCases({
      component: 'onelogin.onelogin-list-roles',
      connection: oneloginConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'Admin' }])],
      }],
    }),
    makeActionCases({
      component: 'onelogin.onelogin-list-users',
      connection: oneloginConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 77709043, email: 'a@example.com' }])],
      }],
    }),

    // --- paylocity (4) ---
    makePassthroughEntry('paylocity.paylocity_api_request', paylocityConn),
    makeActionCases({
      component: 'paylocity.paylocity-add-employee',
      connection: paylocityConn,
      ordinary: [{
        name: 'ordinary_add',
        inputs: { employeeData: { firstName: 'Ada', lastName: 'Lovelace' } },
        answers: [jsonAns(201, [{ employeeId: '123' }])],
      }],
    }),
    makeActionCases({
      component: 'paylocity.paylocity-get-employee',
      connection: paylocityConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { employeeId: '123' },
        answers: [jsonAns(200, { employeeId: '123', firstName: 'Ada' })],
      }],
    }),
    makeActionCases({
      component: 'paylocity.paylocity-list-employees',
      connection: paylocityConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [
          jsonAns(200, [{ employeeId: '123', firstName: 'Ada' }], [['x-pcty-total-count', '1']]),
          jsonAns(200, []),
        ],
      }],
    }),

    // --- paypal (5) ---
    makePassthroughEntry('paypal.paypal_api_request', paypalConn),
    makeActionCases({
      component: 'paypal.paypal-capture-order',
      connection: paypalConn,
      ordinary: [{
        name: 'ordinary_capture',
        inputs: { orderId: '5O190127TN364715T' },
        answers: [jsonAns(201, { id: '5O190127TN364715T', status: 'COMPLETED', links: [] })],
      }],
    }),
    makeActionCases({
      component: 'paypal.paypal-create-order',
      connection: paypalConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { amount: '10.00', currencyCode: 'USD' },
        answers: [jsonAns(201, { id: '5O190127TN364715T', status: 'CREATED', links: [] })],
      }],
    }),
    makeActionCases({
      component: 'paypal.paypal-get-order',
      connection: paypalConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { orderId: '5O190127TN364715T' },
        answers: [jsonAns(200, { id: '5O190127TN364715T', status: 'CREATED', links: [] })],
      }],
    }),
    makeActionCases({
      component: 'paypal.paypal-list-captures',
      connection: paypalConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { captureId: 'CAP1' },
        answers: [jsonAns(200, { id: 'CAP1', status: 'COMPLETED' })],
      }],
    }),

    // --- salesforce (6) ---
    makeActionCases({
      component: 'salesforce.salesforce_api_request',
      connection: sfPassConn,
      ordinary: [
        { name: 'ordinary_get_json', inputs: { method: 'GET', path: '/services/data/v60.0/sobjects/Account', queryParams: { q: 'Café 🚀 "a&b/c%20"\nline2' }, headers: { 'x-trace': '1' }, timeoutSeconds: 15 }, answers: [jsonAns(200, { id: '1' })] },
        { name: 'ordinary_post_json', inputs: { method: 'POST', path: '/services/data/v60.0/sobjects/Account', body: { Name: 'Acme' } }, answers: [jsonAns(201, { id: '2', success: true })] },
        { name: 'ordinary_put_json', inputs: { method: 'PUT', path: '/services/data/v60.0/sobjects/Account/1', body: { Name: 'Acme' } }, answers: [jsonAns(200, { id: '1' })] },
        { name: 'ordinary_patch_json', inputs: { method: 'PATCH', path: '/services/data/v60.0/sobjects/Account/1', body: { Name: 'Acme' } }, answers: [jsonAns(200, { id: '1' })] },
        { name: 'ordinary_delete', inputs: { method: 'DELETE', path: '/services/data/v60.0/sobjects/Account/1', raiseOnStatus: false }, answers: [emptyAns(204)] },
      ],
      odd: [{ name: 'odd_missing_path', inputs: { method: 'GET' } }],
      skipUnreadable: true,
    }),
    makeActionCases({
      component: 'salesforce.salesforce_create_record',
      connection: sfConn,
      preAnswers: [sfTokenAns],
      ordinary: [{
        name: 'ordinary_create',
        inputs: { sobject: 'Account', fields: { Name: 'Acme' } },
        answers: [sfTokenAns, jsonAns(201, { id: '001D000000IqhSLIAZ', errors: [], success: true })],
      }],
    }),
    makeActionCases({
      component: 'salesforce.salesforce_delete_record',
      connection: sfConn,
      preAnswers: [sfTokenAns],
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { sobject: 'Account', recordId: '001D000000IqhSLIAZ' },
        answers: [sfTokenAns, emptyAns(204)],
      }],
    }),
    makeActionCases({
      component: 'salesforce.salesforce_query',
      connection: sfConn,
      preAnswers: [sfTokenAns],
      ordinary: [{
        name: 'ordinary_query',
        inputs: { soql: 'SELECT Id, Name FROM Account' },
        answers: [sfTokenAns, jsonAns(200, { totalSize: 1, done: true, records: [{ Id: '001D000000IqhSLIAZ', Name: 'Acme' }] })],
      }],
    }),
    makeActionCases({
      component: 'salesforce.salesforce_update_record',
      connection: sfConn,
      preAnswers: [sfTokenAns],
      ordinary: [{
        name: 'ordinary_update',
        inputs: { sobject: 'Account', recordId: '001D000000IqhSLIAZ', fields: { Name: 'Acme2' } },
        answers: [sfTokenAns, emptyAns(204)],
      }],
    }),
    makeActionCases({
      component: 'salesforce.salesforce_upsert_record',
      connection: sfConn,
      preAnswers: [sfTokenAns],
      ordinary: [{
        name: 'ordinary_upsert',
        inputs: { sobject: 'Account', externalIdField: 'Ext__c', fields: { Ext__c: '1', Name: 'Acme' } },
        answers: [sfTokenAns, jsonAns(201, { id: '001D000000IqhSLIAZ', errors: [], success: true, created: true })],
      }],
    }),

    // --- sfmc (5) ---
    makePassthroughEntry('sfmc.sfmc_api_request', sfmcConn),
    makeActionCases({
      component: 'sfmc.sfmc-list-data-extensions',
      connection: sfmcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { items: [{ key: 'DE_1', name: 'Contacts' }], count: 1 })],
      }],
    }),
    makeActionCases({
      component: 'sfmc.sfmc-send-triggered-email',
      connection: sfmcConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { externalKey: 'k', toAddress: 'a@example.com' },
        answers: [jsonAns(202, { requestId: 'r', responses: [{ recipientSendId: 's', hasErrors: false, messages: ['Queued'] }] })],
      }],
    }),
    makeActionCases({
      component: 'sfmc.sfmc-trigger-journey',
      connection: sfmcConn,
      ordinary: [{
        name: 'ordinary_trigger',
        inputs: { eventDefinitionKey: 'evk_1', contactKey: 'ck_1' },
        answers: [jsonAns(201, { eventInstanceId: 'd8875e00-7968-44d1-863f-ad7bb10667bb' })],
      }],
    }),
    makeActionCases({
      component: 'sfmc.sfmc-upsert-data-extension-rows',
      connection: sfmcConn,
      ordinary: [{
        name: 'ordinary_upsert',
        inputs: { externalKey: 'k', rows: [{ keys: { id: '1' }, values: { name: 'a' } }] },
        answers: [jsonAns(202, { requestId: 'r', resultMessages: [] })],
      }],
    }),

    // --- sugarcrm (5) ---
    makePassthroughEntry('sugarcrm.sugarcrm_api_request', sugarConn),
    makeActionCases({
      component: 'sugarcrm.sugarcrm-create-record',
      connection: sugarConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { module: 'Leads', fields: { last_name: 'Lovelace' } },
        answers: [jsonAns(200, { id: 'ab2222df-73da-0e92-6887-5705428f4d68', name: 'Lovelace' })],
      }],
    }),
    makeActionCases({
      component: 'sugarcrm.sugarcrm-get-record',
      connection: sugarConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { module: 'Leads', id: 'ab2222df-73da-0e92-6887-5705428f4d68' },
        answers: [jsonAns(200, { id: 'ab2222df-73da-0e92-6887-5705428f4d68', name: 'Lovelace' })],
      }],
    }),
    makeActionCases({
      component: 'sugarcrm.sugarcrm-list-records',
      connection: sugarConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { module: 'Leads' },
        answers: [
          jsonAns(200, { records: [{ id: 'ab2222df-73da-0e92-6887-5705428f4d68', name: 'Lovelace' }] }),
          jsonAns(200, { record_count: 1 }),
        ],
      }],
    }),
    makeActionCases({
      component: 'sugarcrm.sugarcrm-search-records',
      connection: sugarConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { module: 'Leads', query: 'Lovelace' },
        answers: [jsonAns(200, { records: [{ id: 'ab2222df-73da-0e92-6887-5705428f4d68', name: 'Lovelace' }] })],
      }],
    }),

    // --- tableau (3) ---
    makeActionCases({
      component: 'tableau.tableau_get_workbook',
      connection: tableauConn,
      preAnswers: [tabSignInAns],
      ordinary: [{
        name: 'ordinary_get',
        inputs: { workbookId: 'wb_1' },
        answers: [tabSignInAns, jsonAns(200, { workbook: { id: 'wb_1', name: 'Sales' } })],
      }],
    }),
    makeActionCases({
      component: 'tableau.tableau_list_views',
      connection: tableauConn,
      preAnswers: [tabSignInAns],
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [tabSignInAns, jsonAns(200, { pagination: { totalAvailable: '1' }, views: { view: [{ id: 'v_1', name: 'Overview' }] } })],
      }],
    }),
    makeActionCases({
      component: 'tableau.tableau_list_workbooks',
      connection: tableauConn,
      preAnswers: [tabSignInAns],
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [tabSignInAns, jsonAns(200, { pagination: { totalAvailable: '1' }, workbooks: { workbook: [{ id: 'wb_1', name: 'Sales' }] } })],
      }],
    }),

    // --- zoominfo (5) ---
    makePassthroughEntry('zoominfo.zoominfo_api_request', zoominfoConn),
    makeActionCases({
      component: 'zoominfo.zoominfo-enrich-company',
      connection: zoominfoConn,
      ordinary: [{
        name: 'ordinary_enrich',
        inputs: { companyName: 'Acme' },
        answers: [jsonAns(200, { success: true, data: { result: [{ data: [{ id: 1, name: 'Acme' }] }] } })],
      }],
    }),
    makeActionCases({
      component: 'zoominfo.zoominfo-enrich-contact',
      connection: zoominfoConn,
      ordinary: [{
        name: 'ordinary_enrich',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(200, { success: true, data: { result: [{ data: [{ id: 1, email: 'a@example.com' }] }] } })],
      }],
    }),
    makeActionCases({
      component: 'zoominfo.zoominfo-search-companies',
      connection: zoominfoConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: {},
        answers: [jsonAns(200, { maxResults: 1, totalResults: 1, data: [{ id: 1, name: 'Acme' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoominfo.zoominfo-search-contacts',
      connection: zoominfoConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: {},
        answers: [jsonAns(200, { maxResults: 1, totalResults: 1, data: [{ id: 1, firstName: 'Ada' }] })],
      }],
    }),
  ];

  return raw.map((spec) => {
    const ov = G12_COVERAGE_OVERRIDES[spec.component];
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
    if (ov?.useAllEnumOptions) {
      const Step = runner.byId.get(spec.component);
      const manifest = runner.manifestOf(Step);
      const def = (manifest?.inputs ?? Step.inputDefinitions ?? []).find((d) => d.name === ov.useAllEnumOptions);
      const zf = Step.inputSchema?.shape?.[ov.useAllEnumOptions];
      const firstOrd = spec.cases.find((c) => c.kind === 'ordinary');
      const allOpts = enumOptionsOf(def, zf);
      spec.cases.splice(1, 0, {
        name: `ordinary_all_${ov.useAllEnumOptions}`,
        kind: 'ordinary',
        inputs: JSON.stringify({ ...JSON.parse(firstOrd.inputs), [ov.useAllEnumOptions]: allOpts }),
        connection: firstOrd.connection,
        preparedAnswers: firstOrd.preparedAnswers,
      });
    }
    const res = withAutoCoverage(spec, runner, ov);
    if (ov?.useAllEnumOptions) {
      const prefix = `ordinary_enum_${ov.useAllEnumOptions}_`;
      res.cases = res.cases.filter((c) => !c.name.startsWith(prefix));
    }
    if (spec.component.startsWith('salesforce.') && spec.component !== 'salesforce.salesforce_api_request') {
      const v401 = res.cases.find((c) => c.name === 'vendor_err_401');
      if (v401) {
        v401.preparedAnswers = [
          sfTokenAns,
          jsonAns(401, { error: 'unauthorized' }),
          sfTokenAns,
          jsonAns(401, { error: 'unauthorized' }),
        ];
      }
      if (spec.component === 'salesforce.salesforce_query' || spec.component === 'salesforce.salesforce_delete_record') {
        for (const errName of ['vendor_err_429_numeric', 'vendor_err_429_date', 'vendor_err_500']) {
          const ec = res.cases.find((c) => c.name === errName);
          if (ec && ec.preparedAnswers.length >= 2) {
            ec.preparedAnswers = [sfTokenAns, ...Array(6).fill(ec.preparedAnswers[1])];
          }
        }
      }
    }
    if (spec.component.startsWith('tableau.')) {
      const v401 = res.cases.find((c) => c.name === 'vendor_err_401');
      if (v401) {
        v401.preparedAnswers = [
          tabSignInAns,
          jsonAns(401, { error: 'unauthorized' }),
          tabSignInAns,
          jsonAns(401, { error: 'unauthorized' }),
          tabSignInAns,
          jsonAns(401, { error: 'unauthorized' }),
        ];
      }
    }
    return res;
  });
}
