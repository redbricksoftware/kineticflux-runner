/**
 * Group G8 recording suite: 15 svc-managed OAuth2 / Meta / region-host / streaming Bearer vendors, 71 actions.
 *   dropbox (5), facebook (4), gusto (5), instagram (4), ironclad (4), linkedin (5),
 *   pinterest (5), quickbooks (5), ringcentral (5), smartsheet (5), square (5),
 *   whatsapp (5), xero (5), zoom (5), zuora (4).
 */
import { binAns, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const COMPANY_UUID = 'a0a1b2c3-d4e5-4f60-8718-9a0b1c2d3e4f';
const SAMPLE_FILE = {
  handleType: 'file',
  bytes: Buffer.from('abc', 'utf8').toString('base64'),
  filename: 'a.txt',
  mimeType: 'text/plain',
  sizeBytes: 3,
};

const WHATSAPP_OK = {
  messaging_product: 'whatsapp',
  contacts: [{ input: '15550100', wa_id: '15550100' }],
  messages: [{ id: 'wamid.HBgL' }],
};

const G8_COVERAGE_OVERRIDES = {
  'dropbox.dropbox_upload_file': { values: { path: '/a' } },
  'gusto.gusto-list-employees': { values: { companyUuid: COMPANY_UUID }, coverageOpts: { skipSpecialText: true } },
  'gusto.gusto-list-payrolls': { values: { companyUuid: COMPANY_UUID }, coverageOpts: { skipSpecialText: true } },
  'gusto.gusto-get-employee': { coverageOpts: { skipSpecialText: true } },
  'gusto.gusto-create-employee': { values: { companyUuid: COMPANY_UUID } },
  'quickbooks.quickbooks-create-invoice': {
    values: {
      lineItems: [
        { amount: 100, description: 'Work' },
        { amount: 50, description: 'Extra' },
      ],
    },
  },
  'smartsheet.smartsheet_add_rows': {
    values: {
      rows: [
        { cells: [{ columnId: '1', value: 'a' }] },
        { cells: [{ columnId: '1', value: 'b' }] },
      ],
    },
  },
  'square.square-create-customer': { values: { givenName: 'Ada' } },
  'square.square-create-payment-link': { values: { locationId: 'loc_1' } },
  'whatsapp.whatsapp_mark_read': { values: { phoneNumberId: '123456' } },
  'whatsapp.whatsapp_send_media': {
    values: { mediaId: '123', mediaType: 'image', to: '15550100', phoneNumberId: '123456' },
    extraOrdinary: [{
      name: 'ordinary_media_url',
      inputs: { to: '15550100', mediaType: 'image', mediaUrl: 'https://example.com/a.png', phoneNumberId: '123456' },
      answers: [jsonAns(200, WHATSAPP_OK)],
    }],
    skipAutoOptionals: true,
    allOptExtra: { mediaUrl: undefined },
  },
  'whatsapp.whatsapp_send_message': { values: { to: '15550100', text: 'Hi', phoneNumberId: '123456' } },
  'whatsapp.whatsapp_send_template': {
    values: { to: '15550100', templateName: 'hello', languageCode: 'en', phoneNumberId: '123456' },
    coverageOpts: { skipSpecialText: true },
  },
  'xero.xero-create-invoice': {
    values: {
      lineItems: [
        { description: 'Work', quantity: 1, unitAmount: 100 },
        { description: 'Extra', quantity: 2, unitAmount: 50 },
      ],
    },
  },
};

export function buildSuite(runner) {
  const dropboxConn = { authType: 'API_KEY', creds: { apiKey: 'dbx_invented' } };
  const fbConn = { authType: 'API_KEY', creds: { accessToken: 'fb_invented' } };
  const gustoConn = { authType: 'GUSTO_OAUTH2', creds: { accessToken: 'gusto_invented', environment: 'production' } };
  const igConn = { authType: 'API_KEY', creds: { accessToken: 'ig_invented' } };
  const ironcladConn = { authType: 'API_KEY', creds: { apiKey: 'ic_invented' } };
  const liConn = { authType: 'LINKEDIN_OAUTH2', creds: { accessToken: 'li_invented', personId: 'person_invented' } };
  const pinConn = { authType: 'PINTEREST_OAUTH2', creds: { accessToken: 'pin_invented' } };
  const qbConn = { authType: 'QUICKBOOKS_OAUTH2', creds: { accessToken: 'qb_invented', realmId: '1234567' } };
  const rcConn = { authType: 'RINGCENTRAL_OAUTH2', creds: { accessToken: 'rc_invented', environment: 'production' } };
  const ssConn = { authType: 'API_KEY', creds: { accessToken: 'ss_invented' } };
  const sqConn = { authType: 'SQUARE_OAUTH2', creds: { accessToken: 'sq_invented', environment: 'production' } };
  const waConn = { authType: 'API_KEY', creds: { accessToken: 'wa_invented', phoneNumberId: '123' } };
  const xeroConn = { authType: 'XERO_OAUTH2', creds: { accessToken: 'xero_invented', tenantId: '11111111-1111-4111-8111-111111111111' } };
  const zoomConn = { authType: 'ZOOM_OAUTH2', creds: { accessToken: 'zoom_invented' } };
  const zuoraConn = { authType: 'API_KEY', creds: { accessToken: 'zuora_invented', baseUrl: 'https://rest.zuora.com' } };

  const raw = [
    // --- dropbox (5) ---
    makePassthroughEntry('dropbox.dropbox_api_request', dropboxConn),
    makeActionCases({
      component: 'dropbox.dropbox_delete',
      connection: dropboxConn,
      ordinary: [{ name: 'ordinary_delete', inputs: { path: '/a.txt' }, answers: [jsonAns(200, { metadata: { '.tag': 'file', name: 'a.txt', id: 'id:a4ayc' } })] }],
    }),
    makeActionCases({
      component: 'dropbox.dropbox_download_file',
      connection: dropboxConn,
      ordinary: [{ name: 'ordinary_download', inputs: { path: '/a.txt' }, answers: [binAns(200, Buffer.from('hello', 'utf8'), 'application/octet-stream', [['dropbox-api-result', JSON.stringify({ name: 'a.txt', size: 5, id: 'id:1' })]])] }],
    }),
    makeActionCases({
      component: 'dropbox.dropbox_list_folder',
      connection: dropboxConn,
      ordinary: [{ name: 'ordinary_list', inputs: { path: '' }, answers: [jsonAns(200, { entries: [{ '.tag': 'file', name: 'a.txt', id: 'id:1', path_display: '/a.txt' }], cursor: 'c1', has_more: false })] }],
    }),
    makeActionCases({
      component: 'dropbox.dropbox_upload_file',
      connection: dropboxConn,
      ordinary: [{ name: 'ordinary_upload', inputs: { path: '/a.txt', file: SAMPLE_FILE }, answers: [jsonAns(200, { name: 'a.txt', id: 'id:a4ayc', size: 3, rev: 'a1' })] }],
    }),

    // --- facebook (4) ---
    makePassthroughEntry('facebook.facebook_api_request', fbConn),
    makeActionCases({
      component: 'facebook.facebook_get_page',
      connection: fbConn,
      ordinary: [{ name: 'ordinary_get', inputs: { pageId: '100' }, answers: [jsonAns(200, { id: '100', name: 'Acme' })] }],
    }),
    makeActionCases({
      component: 'facebook.facebook_list_posts',
      connection: fbConn,
      ordinary: [{ name: 'ordinary_list', inputs: { pageId: '100' }, answers: [jsonAns(200, { data: [{ id: '100_1', message: 'Hi' }] })] }],
    }),
    makeActionCases({
      component: 'facebook.facebook_post_message',
      connection: fbConn,
      ordinary: [{ name: 'ordinary_post', inputs: { pageId: '100', message: 'Hello FB' }, answers: [jsonAns(200, { id: '1_2' })] }],
    }),

    // --- gusto (5) ---
    makePassthroughEntry('gusto.gusto_api_request', gustoConn),
    makeActionCases({
      component: 'gusto.gusto-create-employee',
      connection: gustoConn,
      ordinary: [{ name: 'ordinary_create', inputs: { companyUuid: COMPANY_UUID, firstName: 'Ada', lastName: 'Lovelace' }, answers: [jsonAns(201, { uuid: 'd7282d99-ab6b-42f5-ba45-f4a670e886a8', onboarding_status: 'admin_onboarding_incomplete' })] }],
    }),
    makeActionCases({
      component: 'gusto.gusto-get-employee',
      connection: gustoConn,
      ordinary: [{ name: 'ordinary_get', inputs: { employeeUuid: 'd7282d99-ab6b-42f5-ba45-f4a670e886a8' }, answers: [jsonAns(200, { uuid: 'd7282d99-ab6b-42f5-ba45-f4a670e886a8', first_name: 'Ada', last_name: 'Lovelace' })] }],
    }),
    makeActionCases({
      component: 'gusto.gusto-list-employees',
      connection: gustoConn,
      ordinary: [{ name: 'ordinary_list', inputs: { companyUuid: COMPANY_UUID }, answers: [jsonAns(200, [{ uuid: 'd7282d99-ab6b-42f5-ba45-f4a670e886a8', first_name: 'Ada', last_name: 'Lovelace' }])] }],
    }),
    makeActionCases({
      component: 'gusto.gusto-list-payrolls',
      connection: gustoConn,
      ordinary: [{ name: 'ordinary_list', inputs: { companyUuid: COMPANY_UUID }, answers: [jsonAns(200, [{ payroll_uuid: 'p1', processed: true }])] }],
    }),

    // --- instagram (4) ---
    makePassthroughEntry('instagram.instagram_api_request', igConn),
    makeActionCases({
      component: 'instagram.instagram_get_account',
      connection: igConn,
      ordinary: [{ name: 'ordinary_get', inputs: { igUserId: '100' }, answers: [jsonAns(200, { id: '100', username: 'acme' })] }],
    }),
    makeActionCases({
      component: 'instagram.instagram_get_media',
      connection: igConn,
      ordinary: [{ name: 'ordinary_get', inputs: { mediaId: '200' }, answers: [jsonAns(200, { id: '200', media_type: 'IMAGE', caption: 'Hi' })] }],
    }),
    makeActionCases({
      component: 'instagram.instagram_list_media',
      connection: igConn,
      ordinary: [{ name: 'ordinary_list', inputs: { igUserId: '100' }, answers: [jsonAns(200, { data: [{ id: '200', media_type: 'IMAGE' }] })] }],
    }),

    // --- ironclad (4) ---
    makePassthroughEntry('ironclad.ironclad_api_request', ironcladConn),
    makeActionCases({
      component: 'ironclad.ironclad_get_workflow',
      connection: ironcladConn,
      ordinary: [{ name: 'ordinary_get', inputs: { workflowId: 'wf1' }, answers: [jsonAns(200, { id: 'wf1', title: 'NDA', status: 'active' })] }],
    }),
    makeActionCases({
      component: 'ironclad.ironclad_list_records',
      connection: ironcladConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { list: [{ id: 'rec1', name: 'NDA' }], count: 1 })] }],
    }),
    makeActionCases({
      component: 'ironclad.ironclad_list_workflows',
      connection: ironcladConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { list: [{ id: 'wf1', title: 'NDA' }], count: 1 })] }],
    }),

    // --- linkedin (5) ---
    makePassthroughEntry('linkedin.linkedin_api_request', liConn),
    makeActionCases({
      component: 'linkedin.linkedin-create-post',
      connection: liConn,
      ordinary: [{ name: 'ordinary_create', inputs: { commentary: 'Hello LinkedIn' }, answers: [{ status: 201, headers: [['x-restli-id', 'urn:li:share:6844785523593134080']], bodyBase64: '' }] }],
    }),
    makeActionCases({
      component: 'linkedin.linkedin-get-post',
      connection: liConn,
      ordinary: [{ name: 'ordinary_get', inputs: { postUrn: 'urn:li:share:6844785523593134080' }, answers: [jsonAns(200, { id: 'urn:li:share:6844785523593134080', commentary: 'Hello' })] }],
    }),
    makeActionCases({
      component: 'linkedin.linkedin-get-profile',
      connection: liConn,
      ordinary: [{ name: 'ordinary_get', inputs: {}, answers: [jsonAns(200, { sub: 'abc123', name: 'Ada Lovelace', email: 'ada@example.com' })] }],
    }),
    makeActionCases({
      component: 'linkedin.linkedin-list-posts',
      connection: liConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { elements: [{ id: 'urn:li:share:1', commentary: 'Hello' }] })] }],
    }),

    // --- pinterest (5) ---
    makePassthroughEntry('pinterest.pinterest_api_request', pinConn),
    makeActionCases({
      component: 'pinterest.pinterest-create-pin',
      connection: pinConn,
      ordinary: [{ name: 'ordinary_create', inputs: { boardId: 'b1', imageUrl: 'https://example.com/a.png' }, answers: [jsonAns(201, { id: '813744226420795884', board_id: 'b1' })] }],
    }),
    makeActionCases({
      component: 'pinterest.pinterest-get-board',
      connection: pinConn,
      ordinary: [{ name: 'ordinary_get', inputs: { boardId: 'b1' }, answers: [jsonAns(200, { id: 'b1', name: 'Ideas' })] }],
    }),
    makeActionCases({
      component: 'pinterest.pinterest-list-boards',
      connection: pinConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { items: [{ id: 'b1', name: 'Ideas' }] })] }],
    }),
    makeActionCases({
      component: 'pinterest.pinterest-list-pins-on-board',
      connection: pinConn,
      ordinary: [{ name: 'ordinary_list', inputs: { boardId: 'b1' }, answers: [jsonAns(200, { items: [{ id: 'p1', board_id: 'b1' }] })] }],
    }),

    // --- quickbooks (5) ---
    makePassthroughEntry('quickbooks.quickbooks_api_request', qbConn),
    makeActionCases({
      component: 'quickbooks.quickbooks-create-invoice',
      connection: qbConn,
      ordinary: [{ name: 'ordinary_create', inputs: { customerId: '1', lineItems: [{ amount: 100, description: 'Work' }] }, answers: [jsonAns(200, { Invoice: { Id: '239', SyncToken: '0', DocNumber: '1070' }, time: '2026-01-01T00:00:00Z' })] }],
    }),
    makeActionCases({
      component: 'quickbooks.quickbooks-get-customer',
      connection: qbConn,
      ordinary: [{ name: 'ordinary_get', inputs: { customerId: '1' }, answers: [jsonAns(200, { Customer: { Id: '1', DisplayName: 'Acme' } })] }],
    }),
    makeActionCases({
      component: 'quickbooks.quickbooks-list-customers',
      connection: qbConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { QueryResponse: { Customer: [{ Id: '1', DisplayName: 'Acme' }] } })] }],
    }),
    makeActionCases({
      component: 'quickbooks.quickbooks-list-invoices',
      connection: qbConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { QueryResponse: { Invoice: [{ Id: '239', DocNumber: '1070' }] } })] }],
    }),

    // --- ringcentral (5) ---
    makePassthroughEntry('ringcentral.ringcentral_api_request', rcConn),
    makeActionCases({
      component: 'ringcentral.ringcentral-get-extension',
      connection: rcConn,
      ordinary: [{ name: 'ordinary_get', inputs: {}, answers: [jsonAns(200, { id: 1, extensionNumber: '101', name: 'Ada' })] }],
    }),
    makeActionCases({
      component: 'ringcentral.ringcentral-list-call-log',
      connection: rcConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { records: [{ id: 'cl1', direction: 'Inbound' }] })] }],
    }),
    makeActionCases({
      component: 'ringcentral.ringcentral-list-messages',
      connection: rcConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { records: [{ id: 1, subject: 'Hi' }] })] }],
    }),
    makeActionCases({
      component: 'ringcentral.ringcentral-send-sms',
      connection: rcConn,
      ordinary: [{ name: 'ordinary_send', inputs: { fromPhoneNumber: '+15550101', toPhoneNumber: '+15550100', text: 'Hello' }, answers: [jsonAns(200, { id: 315458412010, messageStatus: 'Queued' })] }],
    }),

    // --- smartsheet (5) ---
    makePassthroughEntry('smartsheet.smartsheet_api_request', ssConn),
    makeActionCases({
      component: 'smartsheet.smartsheet_add_rows',
      connection: ssConn,
      ordinary: [{ name: 'ordinary_add', inputs: { sheetId: '1', rows: [{ cells: [{ columnId: '1', value: 'a' }] }] }, answers: [jsonAns(200, { message: 'SUCCESS', resultCode: 0, version: 1, result: [{ id: 7670198317672324, sheetId: 1, rowNumber: 1, cells: [] }] })] }],
    }),
    makeActionCases({
      component: 'smartsheet.smartsheet_get_sheet',
      connection: ssConn,
      ordinary: [{ name: 'ordinary_get', inputs: { sheetId: '1' }, answers: [jsonAns(200, { id: 1, name: 'Tasks', columns: [], rows: [] })] }],
    }),
    makeActionCases({
      component: 'smartsheet.smartsheet_list_columns',
      connection: ssConn,
      ordinary: [{ name: 'ordinary_list', inputs: { sheetId: '1' }, answers: [jsonAns(200, { data: [{ id: 1, title: 'Name', type: 'TEXT_NUMBER' }] })] }],
    }),
    makeActionCases({
      component: 'smartsheet.smartsheet_list_sheets',
      connection: ssConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, name: 'Tasks' }] })] }],
    }),

    // --- square (5) ---
    makePassthroughEntry('square.square_api_request', sqConn),
    makeActionCases({
      component: 'square.square-create-customer',
      connection: sqConn,
      ordinary: [{ name: 'ordinary_create', inputs: { givenName: 'Ada' }, answers: [jsonAns(200, { customer: { id: 'JDKYHBWT1D4F8MFH63DBMEN8Y4', created_at: '2026-01-01T00:00:00Z' } })] }],
    }),
    makeActionCases({
      component: 'square.square-create-payment-link',
      connection: sqConn,
      ordinary: [{ name: 'ordinary_create', inputs: { name: 'Item', amount: 1000, locationId: 'loc_1' }, answers: [jsonAns(200, { payment_link: { id: 'PKVT6XGJZXYUP3NZ', version: 1, url: 'https://square.link/u/a', order_id: 'o' } })] }],
    }),
    makeActionCases({
      component: 'square.square-list-customers',
      connection: sqConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { customers: [{ id: 'c1', given_name: 'Ada' }] })] }],
    }),
    makeActionCases({
      component: 'square.square-list-payments',
      connection: sqConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { payments: [{ id: 'pay1', status: 'COMPLETED' }] })] }],
    }),

    // --- whatsapp (5) ---
    makePassthroughEntry('whatsapp.whatsapp_api_request', waConn),
    makeActionCases({
      component: 'whatsapp.whatsapp_mark_read',
      connection: waConn,
      ordinary: [{ name: 'ordinary_read', inputs: { messageId: 'wamid.1' }, answers: [jsonAns(200, { success: true })] }],
    }),
    makeActionCases({
      component: 'whatsapp.whatsapp_send_media',
      connection: waConn,
      ordinary: [{ name: 'ordinary_media', inputs: { to: '15550100', mediaType: 'image', mediaId: '123' }, answers: [jsonAns(200, WHATSAPP_OK)] }],
    }),
    makeActionCases({
      component: 'whatsapp.whatsapp_send_message',
      connection: waConn,
      ordinary: [{ name: 'ordinary_send', inputs: { to: '15550100', message: 'Hi' }, answers: [jsonAns(200, WHATSAPP_OK)] }],
    }),
    makeActionCases({
      component: 'whatsapp.whatsapp_send_template',
      connection: waConn,
      ordinary: [{ name: 'ordinary_template', inputs: { to: '15550100', templateName: 'hello', languageCode: 'en' }, answers: [jsonAns(200, WHATSAPP_OK)] }],
    }),

    // --- xero (5) ---
    makePassthroughEntry('xero.xero_api_request', xeroConn),
    makeActionCases({
      component: 'xero.xero-create-invoice',
      connection: xeroConn,
      ordinary: [{ name: 'ordinary_create', inputs: { contactId: '11111111-1111-4111-8111-111111111111', lineItems: [{ description: 'Work', quantity: 1, unitAmount: 100 }] }, answers: [jsonAns(200, { Id: 'i', Status: 'OK', Invoices: [{ InvoiceID: 'ae6f39f6-2ea5-4b3c-9b6e-6c9f9a0f1e7e', HasErrors: false }] })] }],
    }),
    makeActionCases({
      component: 'xero.xero-get-contact',
      connection: xeroConn,
      ordinary: [{ name: 'ordinary_get', inputs: { contactId: '11111111-1111-4111-8111-111111111111' }, answers: [jsonAns(200, { Contacts: [{ ContactID: '11111111-1111-4111-8111-111111111111', Name: 'Acme' }] })] }],
    }),
    makeActionCases({
      component: 'xero.xero-list-contacts',
      connection: xeroConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { Contacts: [{ ContactID: '11111111-1111-4111-8111-111111111111', Name: 'Acme' }] })] }],
    }),
    makeActionCases({
      component: 'xero.xero-list-invoices',
      connection: xeroConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { Invoices: [{ InvoiceID: 'ae6f39f6-2ea5-4b3c-9b6e-6c9f9a0f1e7e', Status: 'AUTHORISED' }] })] }],
    }),

    // --- zoom (5) ---
    makePassthroughEntry('zoom.zoom_api_request', zoomConn),
    makeActionCases({
      component: 'zoom.zoom-create-meeting',
      connection: zoomConn,
      ordinary: [{ name: 'ordinary_create', inputs: { topic: 'Sync', startTime: '2026-01-02T10:00:00Z' }, answers: [jsonAns(201, { id: 92674392836, uuid: 'u1', join_url: 'https://example.com/j/1' })] }],
    }),
    makeActionCases({
      component: 'zoom.zoom-get-meeting',
      connection: zoomConn,
      ordinary: [{ name: 'ordinary_get', inputs: { meetingId: '92674392836' }, answers: [jsonAns(200, { id: 92674392836, topic: 'Sync', status: 'waiting' })] }],
    }),
    makeActionCases({
      component: 'zoom.zoom-list-meetings',
      connection: zoomConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { meetings: [{ id: 92674392836, topic: 'Sync' }] })] }],
    }),
    makeActionCases({
      component: 'zoom.zoom-list-recordings',
      connection: zoomConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { meetings: [{ id: 92674392836, topic: 'Sync', recording_files: [] }] })] }],
    }),

    // --- zuora (4) ---
    makePassthroughEntry('zuora.zuora_api_request', zuoraConn),
    makeActionCases({
      component: 'zuora.zuora_get_account',
      connection: zuoraConn,
      ordinary: [{ name: 'ordinary_get', inputs: { accountId: 'acc1' }, answers: [jsonAns(200, { success: true, basicInfo: { id: 'acc1', name: 'Acme' } })] }],
    }),
    makeActionCases({
      component: 'zuora.zuora_list_invoices',
      connection: zuoraConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { success: true, data: [{ id: 'inv1', invoiceNumber: 'INV001' }] })] }],
    }),
    makeActionCases({
      component: 'zuora.zuora_list_subscriptions',
      connection: zuoraConn,
      ordinary: [{ name: 'ordinary_list', inputs: { accountId: 'acc1' }, answers: [jsonAns(200, { success: true, subscriptions: [{ id: 'sub1', subscriptionNumber: 'A-S0001' }] })] }],
    }),
  ];

  return raw.map((spec) => {
    const ov = G8_COVERAGE_OVERRIDES[spec.component];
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
    if (spec.component === 'whatsapp.whatsapp_send_media') {
      return withAutoCoverage(spec, runner, {
        values: { filename: 'photo.png', phoneNumberId: '123456', mediaUrl: undefined },
      });
    }
    return withAutoCoverage(spec, runner, ov);
  });
}
