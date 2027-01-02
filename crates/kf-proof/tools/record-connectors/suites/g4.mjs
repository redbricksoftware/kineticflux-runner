/**
 * Group G4 recording suite: 3 Microsoft OAuth2 vendors, 28 actions.
 *   m365 (18), power-bi (5), dynamics365 (5).
 */
import { binAns, emptyAns, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const G4_COVERAGE_OVERRIDES = {
  'm365.m365-create-onedrive-folder': {
    // Rejects `/` and `\` as parts of a path; test the 5 path-safe special markers.
    coverageOpts: { pathOnlyNoSlashNewline: true },
  },
  'm365.m365-upload-onedrive-file': {
    // Rejects `/` and `\` as parts of a path in fileName; test the 5 path-safe special markers.
    coverageOpts: { pathOnlyNoSlashNewline: true },
  },
  'm365.m365-upload-sharepoint-file': {
    // Rejects `/` and `\` as parts of a path in fileName; test the 5 path-safe special markers.
    coverageOpts: { pathOnlyNoSlashNewline: true },
  },
};

export function buildSuite(runner) {
  const msConn = { authType: 'MICROSOFT_OAUTH2', creds: { accessToken: 'ms_invented_token' } };
  const d365Conn = {
    authType: 'MICROSOFT_OAUTH2',
    creds: { tenantId: 'tenant-1', clientId: 'client-1', accessToken: 'ms_invented_token', dataverseUrl: 'https://acme.crm.dynamics.com' },
  };
  const sampleFile = {
    handleType: 'file',
    bytes: Buffer.from('abc', 'utf8').toString('base64'),
    filename: 'a.txt',
    mimeType: 'text/plain',
    sizeBytes: 3,
  };

  const raw = [
    // --- m365 (18) ---
    makePassthroughEntry('m365.m365_api_request', msConn),
    makeActionCases({
      component: 'm365.m365-create-channel',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { teamId: 'tm1', displayName: 'Engineering' },
        answers: [jsonAns(201, { id: '19:a@thread.tacv2', displayName: 'Engineering', membershipType: 'standard', webUrl: 'https://teams.microsoft.com/c/1' })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-create-onedrive-folder',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { folderName: 'Reports' },
        answers: [jsonAns(201, { id: 'f1', name: 'Reports', folder: { childCount: 0 }, webUrl: 'https://contoso-my.sharepoint.com/f1' })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-create-sharepoint-list-item',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { siteId: 'site1', listId: 'list1', fields: { Title: 'Row 1' } },
        answers: [jsonAns(201, { id: '20', fields: { Title: 'Row 1' }, webUrl: 'https://contoso.sharepoint.com/item/20' })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-download-onedrive-file',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_download',
        inputs: { itemId: 'item1' },
        answers: [
          jsonAns(200, { id: 'item1', name: 'a.txt', size: 3, file: { mimeType: 'text/plain' }, '@microsoft.graph.downloadUrl': 'https://contoso-my.sharepoint.com/dl/a.txt' }),
          binAns(200, Buffer.from('abc', 'utf8'), 'text/plain'),
        ],
      }],
      preAnswers: [jsonAns(200, { id: 'item1', name: 'a.txt', size: 3, file: { mimeType: 'text/plain' }, '@microsoft.graph.downloadUrl': 'https://contoso-my.sharepoint.com/dl/a.txt' })],
    }),
    makeActionCases({
      component: 'm365.m365-get-email',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { messageId: 'msg1' },
        answers: [jsonAns(200, { id: 'msg1', subject: 'Hello', from: { emailAddress: { address: 'a@example.com', name: 'Ada' } }, toRecipients: [], body: { contentType: 'text', content: 'Hi' }, receivedDateTime: '2026-01-01T00:00:00Z', isRead: false, hasAttachments: false })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-get-sharepoint-file',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { siteId: 'site1', driveId: 'drv1', itemId: 'item1' },
        answers: [
          jsonAns(200, { id: 'item1', name: 'a.txt', size: 3, file: { mimeType: 'text/plain' }, webUrl: 'https://contoso.sharepoint.com/a.txt', '@microsoft.graph.downloadUrl': 'https://contoso.sharepoint.com/dl/a.txt' }),
          binAns(200, Buffer.from('abc', 'utf8'), 'text/plain'),
        ],
      }],
      preAnswers: [jsonAns(200, { id: 'item1', name: 'a.txt', size: 3, file: { mimeType: 'text/plain' }, webUrl: 'https://contoso.sharepoint.com/a.txt', '@microsoft.graph.downloadUrl': 'https://contoso.sharepoint.com/dl/a.txt' })],
    }),
    makeActionCases({
      component: 'm365.m365-list-channels',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { teamId: 'tm1' },
        answers: [jsonAns(200, { value: [{ id: 'ch1', displayName: 'General', membershipType: 'standard' }] })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-list-onedrive-items',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { top: 10 },
        answers: [jsonAns(200, { value: [{ id: 'f1', name: 'a.txt', size: 3, webUrl: 'https://contoso-my.sharepoint.com/a.txt', lastModifiedDateTime: '2026-01-01T00:00:00Z' }] })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-list-sharepoint-files',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { siteId: 'site1', driveId: 'drv1' },
        answers: [jsonAns(200, { value: [{ id: 'f1', name: 'a.txt', size: 3, webUrl: 'https://contoso.sharepoint.com/a.txt' }] })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-list-teams',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { value: [{ id: 'tm1', displayName: 'Engineering', description: 'Eng' }] })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-move-email',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_move',
        inputs: { messageId: 'msg1', destinationFolderId: 'archive' },
        answers: [jsonAns(201, { id: 'msg1', subject: 'Hello' })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-read-emails',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { top: 5 },
        answers: [jsonAns(200, { value: [{ id: 'msg1', subject: 'Hello', from: { emailAddress: { address: 'a@example.com' } }, receivedDateTime: '2026-01-01T00:00:00Z', bodyPreview: 'Hi', isRead: false }] })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-reply-to-email',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_reply_202',
        inputs: { messageId: 'msg1', body: 'Thanks!' },
        answers: [emptyAns(202)],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-send-email',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_send_202',
        inputs: { to: 'a@example.com', subject: 'Hi', body: 'Hello' },
        answers: [emptyAns(202)],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-send-teams-message',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { teamId: 'tm1', channelId: 'ch1', body: 'Hello Teams' },
        answers: [jsonAns(201, { id: '1616990032035', messageType: 'message', createdDateTime: '2026-01-01T00:00:00Z' })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-upload-onedrive-file',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { folderPath: '/docs', file: sampleFile, fileName: 'a.txt' },
        answers: [jsonAns(201, { id: 'f1', name: 'a.txt', size: 3, webUrl: 'https://contoso-my.sharepoint.com/a.txt' })],
      }],
    }),
    makeActionCases({
      component: 'm365.m365-upload-sharepoint-file',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { siteId: 'site1', driveId: 'drv1', folderPath: '/docs', file: sampleFile, fileName: 'a.txt' },
        answers: [jsonAns(201, { id: 'f1', name: 'a.txt', size: 3, webUrl: 'https://contoso.sharepoint.com/a.txt' })],
      }],
    }),

    // --- power-bi (5) ---
    makePassthroughEntry('power-bi.power_bi_api_request', msConn),
    makeActionCases({
      component: 'power-bi.power-bi-list-datasets',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { value: [{ id: 'ds1', name: 'Sales', configuredBy: 'ada@example.com', isRefreshable: true }] })],
      }],
    }),
    makeActionCases({
      component: 'power-bi.power-bi-list-reports',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { value: [{ id: 'rep1', name: 'Q1', webUrl: 'https://app.powerbi.com/reports/rep1', datasetId: 'ds1' }] })],
      }],
    }),
    makeActionCases({
      component: 'power-bi.power-bi-list-workspaces',
      connection: msConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { value: [{ id: 'ws1', name: 'Analytics', isReadOnly: false, type: 'Workspace' }] })],
      }],
    }),
    makeActionCases({
      component: 'power-bi.power-bi-refresh-dataset',
      connection: msConn,
      ordinary: [
        { name: 'ordinary_refresh_202', inputs: { datasetId: 'ds1' }, answers: [emptyAns(202)] },
        { name: 'ordinary_refresh_200_req_id', inputs: { datasetId: 'ds1' }, answers: [emptyAns(200, [['x-ms-request-id', 'req-1']])] },
      ],
    }),

    // --- dynamics365 (5) ---
    makePassthroughEntry('dynamics365.dynamics365_api_request', d365Conn),
    makeActionCases({
      component: 'dynamics365.dynamics365-create-account',
      connection: d365Conn,
      ordinary: [
        {
          name: 'ordinary_create_representation',
          inputs: { fields: { name: 'Contoso' } },
          answers: [jsonAns(201, { accountid: '7d577253-3ef0-4a0a-bb7f-8335c2596e70', name: 'Contoso' })],
        },
        {
          name: 'ordinary_create_204_entityid',
          inputs: { fields: { name: 'Contoso' } },
          answers: [emptyAns(204, [['odata-entityid', 'https://acme.crm.dynamics.com/api/data/v9.2/accounts(7d577253-3ef0-4a0a-bb7f-8335c2596e70)']])],
        },
      ],
    }),
    makeActionCases({
      component: 'dynamics365.dynamics365-get-account',
      connection: d365Conn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { accountId: '7d577253-3ef0-4a0a-bb7f-8335c2596e70' },
        answers: [jsonAns(200, { accountid: '7d577253-3ef0-4a0a-bb7f-8335c2596e70', name: 'Contoso', emailaddress1: null, telephone1: null })],
      }],
    }),
    makeActionCases({
      component: 'dynamics365.dynamics365-list-accounts',
      connection: d365Conn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { top: 2 },
        answers: [jsonAns(200, { value: [{ accountid: 'a1', name: 'Contoso', emailaddress1: null, revenue: null, numberofemployees: 5 }], '@odata.nextLink': 'https://acme.crm.dynamics.com/api/data/v9.2/accounts?$skiptoken=2' })],
      }],
    }),
    makeActionCases({
      component: 'dynamics365.dynamics365-list-contacts',
      connection: d365Conn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { top: 2 },
        answers: [jsonAns(200, { value: [{ contactid: 'c1', fullname: 'Ada Lovelace', emailaddress1: 'ada@example.com' }] })],
      }],
    }),
  ];

  return raw.map((spec) => withAutoCoverage(spec, runner, G4_COVERAGE_OVERRIDES[spec.component]));
}
