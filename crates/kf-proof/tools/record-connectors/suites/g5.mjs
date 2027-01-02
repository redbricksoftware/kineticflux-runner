/**
 * Group G5 recording suite: 11 Google vendors, 52 actions.
 *   gmail (6), gdrive (6), gsheets (7), gcal (6), gdocs (4), gslides (4),
 *   gchat (4), gcontacts (4), gads (4), ganalytics (3), youtube (4).
 *
 * Uses BYO accessToken (no refresh token exchange required), full grantedScopes,
 * deterministic GOOGLE_ADS_DEVELOPER_TOKEN default, and API_KEY for youtube.
 */
import { binAns, emptyAns, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const G5_COVERAGE_OVERRIDES = {
  'google.gchat_list_messages': {
    values: { threadName: 'spaces/AAA/threads/BBB' },
  },
  'google.gdrive_share_file': {
    enumOverrides: { type: { user: { emailAddress: 'bob@example.com' } } },
  },
  'google.gmail_send_email': {
    values: {
      attachments: [
        { filename: 'a.txt', data: Buffer.from('hi', 'utf8').toString('base64'), mimeType: 'text/plain' },
        { filename: 'b.txt', data: Buffer.from('ok', 'utf8').toString('base64'), mimeType: 'text/plain' },
      ],
      file: {
        handleType: 'file',
        bytes: Buffer.from('abc', 'utf8').toString('base64'),
        filename: 'a.txt',
        mimeType: 'text/plain',
        sizeBytes: 3,
      },
    },
    specialTextField: 'body',
  },
  'google.gslides_add_slide': {
    // presentationId is a path segment rejecting spaces, /, \, ?, #, %.
    coverageOpts: { skipSpecialText: true },
  },
  'google.gslides_get_presentation': {
    // presentationId is a path segment rejecting spaces, /, \, ?, #, %.
    coverageOpts: { skipSpecialText: true },
  },
};

const GOOGLE_SCOPES = [
  'adwords',
  'analytics.readonly',
  'calendar',
  'calendar.events',
  'calendar.events.readonly',
  'chat.messages',
  'chat.messages.create',
  'chat.messages.readonly',
  'chat.spaces',
  'chat.spaces.readonly',
  'contacts',
  'contacts.readonly',
  'documents',
  'documents.readonly',
  'drive',
  'drive.file',
  'drive.readonly',
  'gmail.labels',
  'gmail.modify',
  'gmail.readonly',
  'gmail.send',
  'presentations',
  'presentations.readonly',
  'spreadsheets',
  'spreadsheets.readonly',
].map((s) => `https://www.googleapis.com/auth/${s}`);

const G_LIMIT_403 = {
  name: 'vendor_403_usage_limit',
  answers: [jsonAns(403, { error: { code: 403, message: 'Rate Limit Exceeded', errors: [{ reason: 'userRateLimitExceeded', message: 'Rate Limit Exceeded' }] } })],
};

export function buildSuite(runner) {
  process.env.GOOGLE_ADS_DEVELOPER_TOKEN ||= 'invented-dev-token';

  const gConn = {
    authType: 'GOOGLE_OAUTH2',
    creds: {
      accessToken: 'ya29.invented_access_token',
      grantedScopes: GOOGLE_SCOPES,
    },
  };
  const ytConn = {
    authType: 'API_KEY',
    creds: { apiKey: 'AIzaSyInventedKey000' },
  };

  const sampleFile = {
    handleType: 'file',
    bytes: Buffer.from('abc', 'utf8').toString('base64'),
    filename: 'a.txt',
    mimeType: 'text/plain',
    sizeBytes: 3,
  };

  const raw = [
    // --- gads (4 actions: 1 passthrough + 3 typed) ---
    makePassthroughEntry('gads.gads_api_request', gConn),
    makeActionCases({
      component: 'google.gads_list_accessible_customers',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { resourceNames: ['customers/1234567890'] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gads_list_campaigns',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { customerId: '1234567890' },
        answers: [jsonAns(200, { results: [{ campaign: { id: '1', name: 'Brand', status: 'ENABLED' } }], totalResultsCount: 1 })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gads_search',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { customerId: '1234567890', query: 'SELECT campaign.id FROM campaign' },
        answers: [jsonAns(200, { results: [{ campaign: { id: '1' } }], totalResultsCount: 1 })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- ganalytics (3 actions: 1 passthrough + 2 typed) ---
    makePassthroughEntry('ganalytics.ganalytics_api_request', gConn),
    makeActionCases({
      component: 'google.ganalytics_get_metadata',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_metadata',
        inputs: { propertyId: '123456' },
        answers: [jsonAns(200, {
          name: 'properties/123456/metadata',
          dimensions: [{ apiName: 'city', uiName: 'City', description: 'City name' }],
          metrics: [{ apiName: 'activeUsers', uiName: 'Active users', description: 'Active users' }],
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.ganalytics_run_report',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_report',
        inputs: { propertyId: '123456', startDate: '2026-01-01', endDate: '2026-01-07', metrics: 'activeUsers', dimensions: 'city' },
        answers: [jsonAns(200, {
          kind: 'analyticsData#runReport',
          dimensionHeaders: [{ name: 'city' }],
          metricHeaders: [{ name: 'activeUsers' }],
          rows: [{ dimensionValues: [{ value: 'Zurich' }], metricValues: [{ value: '42' }] }],
          rowCount: 1,
          metadata: { currencyCode: 'USD', timeZone: 'UTC' },
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gcal (6 actions: 1 passthrough + 5 typed) ---
    makePassthroughEntry('gcal.gcal_api_request', gConn),
    makeActionCases({
      component: 'google.gcal_create_event',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { summary: 'Sync', startDateTime: '2026-01-02T10:00:00Z', endDateTime: '2026-01-02T10:30:00Z' },
        answers: [jsonAns(200, {
          kind: 'calendar#event',
          id: 'evt1',
          htmlLink: 'https://www.google.com/calendar/event?eid=1',
          status: 'confirmed',
          summary: 'Sync',
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gcal_delete_event',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { eventId: 'evt1' },
        answers: [emptyAns(204)],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gcal_get_event',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { eventId: 'evt1' },
        answers: [jsonAns(200, {
          kind: 'calendar#event',
          id: 'evt1',
          summary: 'Sync',
          status: 'confirmed',
          start: { dateTime: '2026-01-02T10:00:00Z' },
          end: { dateTime: '2026-01-02T10:30:00Z' },
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gcal_list_events',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { maxResults: 10 },
        answers: [jsonAns(200, {
          kind: 'calendar#events',
          items: [{ id: 'evt1', summary: 'Sync', status: 'confirmed', start: { dateTime: '2026-01-02T10:00:00Z' }, end: { dateTime: '2026-01-02T10:30:00Z' } }],
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gcal_update_event',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { eventId: 'evt1', summary: 'Sync v2' },
        answers: [jsonAns(200, {
          kind: 'calendar#event',
          id: 'evt1',
          htmlLink: 'https://www.google.com/calendar/event?eid=1',
          status: 'confirmed',
          summary: 'Sync v2',
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gchat (4 actions: 1 passthrough + 3 typed) ---
    makePassthroughEntry('gchat.gchat_api_request', gConn),
    makeActionCases({
      component: 'google.gchat_create_message',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { spaceName: 'spaces/AAA', text: 'Hello Chat' },
        answers: [jsonAns(200, { name: 'spaces/AAA/messages/m1', text: 'Hello Chat', createTime: '2026-01-01T00:00:00Z' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gchat_list_messages',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { spaceName: 'spaces/AAA', pageSize: 10 },
        answers: [jsonAns(200, { messages: [{ name: 'spaces/AAA/messages/m1', text: 'Hello Chat', createTime: '2026-01-01T00:00:00Z' }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gchat_list_spaces',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { spaces: [{ name: 'spaces/AAA', displayName: 'General', type: 'ROOM' }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gcontacts (4 actions: 1 passthrough + 3 typed) ---
    makePassthroughEntry('gcontacts.gcontacts_api_request', gConn),
    makeActionCases({
      component: 'google.gcontacts_create_contact',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { givenName: 'Ada', familyName: 'Lovelace', email: 'ada@example.com' },
        answers: [jsonAns(200, { resourceName: 'people/c1', etag: 'e1' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gcontacts_get_contact',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { resourceName: 'people/c1' },
        answers: [jsonAns(200, { resourceName: 'people/c1', etag: 'e1', names: [{ displayName: 'Ada Lovelace' }], emailAddresses: [{ value: 'ada@example.com' }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gcontacts_list_contacts',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { connections: [{ resourceName: 'people/c1', etag: 'e1', names: [{ displayName: 'Ada Lovelace' }] }], totalPeople: 1 })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gdocs (4 actions: 1 passthrough + 3 typed) ---
    makePassthroughEntry('gdocs.gdocs_api_request', gConn),
    makeActionCases({
      component: 'google.gdocs_append_text',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_append',
        inputs: { documentId: 'doc1', text: 'Hello Docs' },
        answers: [jsonAns(200, { documentId: 'doc1', replies: [{}], writeControl: { requiredRevisionId: 'r2' } })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gdocs_create_document',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { title: 'Spec' },
        answers: [jsonAns(200, { documentId: 'doc1', title: 'Spec', revisionId: 'r1' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gdocs_get_document',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { documentId: 'doc1' },
        answers: [jsonAns(200, { documentId: 'doc1', title: 'Spec', revisionId: 'r1', body: { content: [{ paragraph: { elements: [{ textRun: { content: 'Hello' } }] } }] } })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gdrive (6 actions: 1 passthrough + 5 typed) ---
    makePassthroughEntry('gdrive.gdrive_api_request', gConn),
    makeActionCases({
      component: 'google.gdrive_create_folder',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { name: 'Reports' },
        answers: [jsonAns(200, { id: 'fld1', name: 'Reports', webViewLink: 'https://drive.google.com/fld1' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gdrive_download_file',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      preAnswers: [jsonAns(200, { id: 'file1', name: 'hello.txt', mimeType: 'text/plain', size: '5' })],
      ordinary: [{
        name: 'ordinary_download',
        inputs: { fileId: 'file1' },
        answers: [
          jsonAns(200, { id: 'file1', name: 'hello.txt', mimeType: 'text/plain', size: '5' }),
          binAns(200, Buffer.from('hello', 'utf8'), 'text/plain'),
        ],
      }],
      extraErrors: [{
        name: 'vendor_403_usage_limit',
        answers: [
          jsonAns(200, { id: 'file1', name: 'hello.txt', mimeType: 'text/plain', size: '5' }),
          jsonAns(403, { error: { code: 403, message: 'Rate Limit Exceeded', errors: [{ reason: 'userRateLimitExceeded', message: 'Rate Limit Exceeded' }] } }),
        ],
      }],
    }),
    makeActionCases({
      component: 'google.gdrive_list_files',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { kind: 'drive#fileList', files: [{ id: 'file1', name: 'hello.txt', mimeType: 'text/plain', size: '5' }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gdrive_share_file',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_share',
        inputs: { fileId: 'file1', role: 'reader', type: 'anyone' },
        answers: [jsonAns(200, { id: 'anyoneWithLink', type: 'anyone', role: 'reader' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gdrive_upload_file',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { file: sampleFile, name: 'a.txt' },
        answers: [jsonAns(200, { id: 'file2', name: 'a.txt', webViewLink: 'https://drive.google.com/file2' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gmail (6 actions: 1 passthrough + 5 typed) ---
    makePassthroughEntry('gmail.gmail_api_request', gConn),
    makeActionCases({
      component: 'google.gmail_add_label',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_label',
        inputs: { messageId: 'm1', addLabelIds: 'STARRED' },
        answers: [jsonAns(200, { id: 'm1', threadId: 't1', labelIds: ['INBOX', 'STARRED'] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gmail_get_message',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { messageId: 'm1' },
        answers: [jsonAns(200, {
          id: 'm1',
          threadId: 't1',
          snippet: 'Hello',
          labelIds: ['INBOX'],
          internalDate: '1767225600000',
          payload: {
            mimeType: 'text/plain',
            headers: [
              { name: 'From', value: 'ada@example.com' },
              { name: 'To', value: 'bob@example.com' },
              { name: 'Subject', value: 'Hi' },
              { name: 'Date', value: 'Thu, 01 Jan 2026 00:00:00 +0000' },
            ],
            body: { data: Buffer.from('Hello', 'utf8').toString('base64url') },
          },
        })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gmail_list_messages',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { maxResults: 10 },
        answers: [jsonAns(200, { messages: [{ id: 'm1', threadId: 't1' }], resultSizeEstimate: 1 })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gmail_search_messages',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { q: 'from:ada@example.com', maxResults: 10 },
        answers: [jsonAns(200, { messages: [{ id: 'm1', threadId: 't1' }], resultSizeEstimate: 1 })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gmail_send_email',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { to: 'bob@example.com', subject: 'Hi', body: 'Hello from Gmail' },
        answers: [jsonAns(200, { id: 'm2', threadId: 't2', labelIds: ['SENT'] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gsheets (7 actions: 1 passthrough + 6 typed) ---
    makePassthroughEntry('gsheets.gsheets_api_request', gConn),
    makeActionCases({
      component: 'google.gsheets_append_values',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_append',
        inputs: { spreadsheetId: 'ss1', range: 'Sheet1!A1:B1', values: [['a', 1]] },
        answers: [jsonAns(200, { spreadsheetId: 'ss1', tableRange: 'Sheet1!A1:B1', updates: { spreadsheetId: 'ss1', updatedRange: 'Sheet1!A2:B2', updatedRows: 1, updatedColumns: 2, updatedCells: 2 } })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gsheets_clear_values',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_clear',
        inputs: { spreadsheetId: 'ss1', range: 'Sheet1!A1:B2' },
        answers: [jsonAns(200, { spreadsheetId: 'ss1', clearedRange: 'Sheet1!A1:B2' })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gsheets_create_spreadsheet',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { title: 'Budget' },
        answers: [jsonAns(200, { spreadsheetId: 'ss1', spreadsheetUrl: 'https://docs.google.com/spreadsheets/d/ss1', properties: { title: 'Budget' }, sheets: [{ properties: { sheetId: 0, title: 'Sheet1', index: 0, sheetType: 'GRID', gridProperties: { rowCount: 1000, columnCount: 26 } } }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gsheets_get_values',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { spreadsheetId: 'ss1', range: 'Sheet1!A1:B2' },
        answers: [jsonAns(200, { range: 'Sheet1!A1:B2', majorDimension: 'ROWS', values: [['a', '1']] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gsheets_list_sheets',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { spreadsheetId: 'ss1' },
        answers: [jsonAns(200, { spreadsheetId: 'ss1', sheets: [{ properties: { sheetId: 0, title: 'Sheet1', index: 0, sheetType: 'GRID', gridProperties: { rowCount: 1000, columnCount: 26 } } }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gsheets_update_values',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { spreadsheetId: 'ss1', range: 'Sheet1!A1:B1', values: [['b', 2]] },
        answers: [jsonAns(200, { spreadsheetId: 'ss1', updatedRange: 'Sheet1!A1:B1', updatedRows: 1, updatedColumns: 2, updatedCells: 2 })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- gslides (4 actions: 1 passthrough + 3 typed) ---
    makePassthroughEntry('gslides.gslides_api_request', gConn),
    makeActionCases({
      component: 'google.gslides_add_slide',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_add',
        inputs: { presentationId: 'p1' },
        answers: [jsonAns(200, { presentationId: 'p1', replies: [{ createSlide: { objectId: 's2' } }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gslides_create_presentation',
      connection: gConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { title: 'Deck' },
        answers: [jsonAns(200, { presentationId: 'p1', title: 'Deck', slides: [{ objectId: 's1' }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),
    makeActionCases({
      component: 'google.gslides_get_presentation',
      connection: gConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { presentationId: 'p1' },
        answers: [jsonAns(200, { presentationId: 'p1', title: 'Deck', locale: 'en', slides: [{ objectId: 's1', pageType: 'SLIDE' }] })],
      }],
      extraErrors: [G_LIMIT_403],
    }),

    // --- youtube (4 actions: 1 passthrough + 3 typed) ---
    makePassthroughEntry('youtube.youtube_api_request', ytConn),
    makeActionCases({
      component: 'youtube.youtube_get_video',
      connection: ytConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { videoId: 'dQw4w9WgXcQ' },
        answers: [jsonAns(200, {
          kind: 'youtube#videoListResponse',
          items: [{
            id: 'dQw4w9WgXcQ',
            snippet: { title: 'Demo', description: 'Demo video', channelId: 'UC1', channelTitle: 'Acme', publishedAt: '2026-01-01T00:00:00Z', thumbnails: { default: { url: 'https://i.ytimg.com/vi/x/default.jpg' } } },
            statistics: { viewCount: '10', likeCount: '2', commentCount: '1' },
            contentDetails: { duration: 'PT1M', dimension: '2d', definition: 'hd' },
          }],
          pageInfo: { totalResults: 1, resultsPerPage: 1 },
        })],
      }],
    }),
    makeActionCases({
      component: 'youtube.youtube_list_channel_videos',
      connection: ytConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { channelId: 'UC1', maxResults: 5 },
        answers: [jsonAns(200, {
          kind: 'youtube#searchListResponse',
          items: [{
            id: { kind: 'youtube#video', videoId: 'dQw4w9WgXcQ' },
            snippet: { title: 'Demo', description: 'Demo video', channelId: 'UC1', channelTitle: 'Acme', publishedAt: '2026-01-01T00:00:00Z', thumbnails: { default: { url: 'https://i.ytimg.com/vi/x/default.jpg' } } },
          }],
          pageInfo: { totalResults: 1, resultsPerPage: 5 },
        })],
      }],
    }),
    makeActionCases({
      component: 'youtube.youtube_search_videos',
      connection: ytConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { query: 'rust', maxResults: 5 },
        answers: [jsonAns(200, {
          kind: 'youtube#searchListResponse',
          items: [{
            id: { kind: 'youtube#video', videoId: 'dQw4w9WgXcQ' },
            snippet: { title: 'Rust', description: 'Rust video', channelId: 'UC1', channelTitle: 'Acme', publishedAt: '2026-01-01T00:00:00Z', thumbnails: { default: { url: 'https://i.ytimg.com/vi/x/default.jpg' } } },
          }],
          pageInfo: { totalResults: 1, resultsPerPage: 5 },
        })],
      }],
    }),
  ];

  return raw.map((spec) => withAutoCoverage(spec, runner, G5_COVERAGE_OVERRIDES[spec.component]));
}
