/**
 * Group G3 recording suite: 9 flagship everyday SaaS vendors, 62 actions.
 * Exercises the SDK HTTP capture hook across all 8 Node SDKs:
 *   @slack/web-api, @octokit/rest, @hubspot/api-client, stripe,
 *   @notionhq/client, jira.js, @linear/sdk, intercom-client (+ HTTP confluence).
 */
import { emptyAns, jsonAns, makeActionCases, makePassthroughEntry, textAns, withAutoCoverage } from '../suite-helpers.mjs';

const G3_COVERAGE_OVERRIDES = {
  'github.github-update-issue': {
    // clearBody and body are mutually exclusive — test clearBody in its own ordinary case.
    extraOrdinary: [{
      name: 'ordinary_clear_body',
      inputs: { owner: 'acme', repo: 'app', issueNumber: 1347, clearBody: true },
      answers: [jsonAns(200, { id: 1, number: 1347, html_url: 'https://github.com/acme/app/issues/1347', title: 'Bug', state: 'closed' })],
    }],
    values: { clearBody: false },
  },
  'notion.notion-create-database': {
    values: { properties: { Name: { title: {} }, Status: { select: { options: [] } } } },
    specialTextField: 'title',
  },
  'jira.jira-get-issue': {
    // Only input is issueKey (path segment); Node's assertPathSegment rejects spaces, /, \, ?, #, %.
    coverageOpts: { skipSpecialText: true },
  },
  'jira.jira-update-issue': {
    // Providing `status` triggers GET /transitions + POST /transitions + PUT /issue.
    answersFor: (inputs, _caseName, baseAnswers) =>
      inputs.status
        ? [
            jsonAns(200, { transitions: [{ id: '31', name: inputs.status }] }),
            emptyAns(204),
            emptyAns(204),
          ]
        : baseAnswers,
  },
};

const HS_OBJ = (id = '512', props = { email: 'ada@example.com' }) => ({
  id,
  properties: props,
  createdAt: '2019-10-30T03:30:17.883Z',
  updatedAt: '2019-12-07T16:50:06.678Z',
  archived: false,
});

const LINEAR_ISSUE = {
  id: 'iss-1',
  identifier: 'ENG-1',
  title: 'Ship Rust runner',
  description: 'Fast and safe',
  priority: 2,
  url: 'https://linear.app/acme/issue/ENG-1',
  createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z',
  state: { id: 'st-1', name: 'In Progress', type: 'started' },
  assignee: null,
  team: { id: 'tm-1', name: 'Engineering', key: 'ENG' },
  reactions: [],
  sharedAccess: { isShared: false, sharedWithUsers: [] },
};

const NOTION_PAGE = {
  object: 'page',
  id: '248104cd-477e-80fd-b757-e945d38000bd',
  created_time: '2026-01-01T00:00:00.000Z',
  last_edited_time: '2026-01-01T00:00:00.000Z',
  archived: false,
  url: 'https://www.notion.so/248104cd477e80fdb757e945d38000bd',
  parent: { type: 'page_id', page_id: 'p0' },
  properties: { title: { id: 'title', type: 'title', title: [{ plain_text: 'Doc' }] } },
};

const SLACK_ERR_200 = { name: 'vendor_slack_ok_false', answers: [jsonAns(200, { ok: false, error: 'channel_not_found' })] };
const LINEAR_ERR_200 = { name: 'vendor_graphql_errors_in_200', answers: [jsonAns(200, { errors: [{ message: 'Entity not found' }] })] };

export function buildSuite(runner) {
  const slackConn = { authType: 'BOT_TOKEN', creds: { botToken: 'xoxb-invented-token' } };
  const githubConn = { authType: 'GITHUB_PAT', creds: { token: 'ghp_invented_token' } };
  const hubspotConn = { authType: 'API_KEY', creds: { apiKey: 'pat-na1-invented' } };
  const stripeConn = { authType: 'API_KEY', creds: { apiKey: 'sk_test_invented' } };
  const notionConn = { authType: 'NOTION_INTERNAL', creds: { token: 'ntn_invented_token' } };
  const jiraConn = { authType: 'JIRA_API_TOKEN', creds: { domain: 'acme.atlassian.net', email: 'ada@example.com', apiToken: 'jira_invented_token' } };
  const jiraOAuthConn = { authType: 'JIRA_OAUTH2', creds: { cloudId: '11111111-1111-4111-8111-111111111111', accessToken: 'jira_oauth_invented' } };
  const linearConn = { authType: 'LINEAR_API_KEY', creds: { apiKey: 'lin_api_invented' } };
  const intercomConn = { authType: 'INTERCOM_ACCESS_TOKEN', creds: { accessToken: 'intercom_invented' } };
  const intercomOAuthConn = { authType: 'INTERCOM_OAUTH2', creds: { accessToken: 'intercom_oauth_invented' } };

  const sampleFile = {
    handleType: 'file',
    bytes: Buffer.from('abc', 'utf8').toString('base64'),
    filename: 'a.txt',
    mimeType: 'text/plain',
    sizeBytes: 3,
  };

  const raw = [
    // --- slack (6 actions) ---
    makePassthroughEntry('slack.slack_api_request', slackConn),
    makeActionCases({
      component: 'slack.slack_add_reaction',
      connection: slackConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_react',
        inputs: { channel: 'C123ABC456', timestamp: '1503435956.000247', name: 'thumbsup' },
        answers: [jsonAns(200, { ok: true })],
      }],
      extraErrors: [SLACK_ERR_200],
    }),
    makeActionCases({
      component: 'slack.slack_get_user_info',
      connection: slackConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_get_user',
        inputs: { user: 'U123' },
        answers: [jsonAns(200, { ok: true, user: { id: 'U123', name: 'ada', real_name: 'Ada Lovelace', profile: { email: 'ada@example.com', display_name: 'Ada' }, is_bot: false } })],
      }],
      extraErrors: [SLACK_ERR_200],
    }),
    makeActionCases({
      component: 'slack.slack_list_channels',
      connection: slackConn,
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { ok: true, channels: [{ id: 'C123', name: 'general', is_private: false, num_members: 5 }], response_metadata: { next_cursor: '' } })],
      }],
      extraErrors: [SLACK_ERR_200],
    }),
    makeActionCases({
      component: 'slack.slack_post_message',
      connection: slackConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_post',
        inputs: { channel: 'C123ABC456', text: 'Hello from Rust recorder' },
        answers: [jsonAns(200, { ok: true, channel: 'C123ABC456', ts: '1503435956.000247', message: { text: 'Hello from Rust recorder' } })],
      }],
      extraErrors: [SLACK_ERR_200],
    }),
    makeActionCases({
      component: 'slack.slack_upload_file',
      connection: slackConn,
      rateLimitRetries: 3,
      ordinary: [
        {
          name: 'ordinary_upload_three_steps',
          inputs: { file: sampleFile, channels: 'C123ABC456', filename: 'a.txt' },
          answers: [
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/ABC', file_id: 'F123ABC456' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F123ABC456', title: 'a.txt' }] }),
          ],
        },
        {
          name: 'ordinary_upload_multi_channel',
          inputs: { file: sampleFile, channels: 'C111, C222, C333', filename: 'a.txt' },
          answers: [
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/1', file_id: 'F1' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F1', title: 'a.txt', permalink: 'https://acme.slack.com/files/F1' }] }),
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/2', file_id: 'F2' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F2', title: 'a.txt', permalink: 'https://acme.slack.com/files/F2' }] }),
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/3', file_id: 'F3' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F3', title: 'a.txt', permalink: 'https://acme.slack.com/files/F3' }] }),
          ],
        },
      ],
      extraErrors: [
        SLACK_ERR_200,
        {
          name: 'err_partial_1_of_3',
          inputs: { file: sampleFile, channels: 'C111, C222, C333', filename: 'a.txt' },
          answers: [
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/1', file_id: 'F1' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F1', title: 'a.txt' }] }),
            jsonAns(200, { ok: false, error: 'channel_not_found' }),
          ],
        },
        {
          name: 'err_partial_1_of_4',
          inputs: { file: sampleFile, channels: 'C111, C222, C333, C444', filename: 'a.txt' },
          answers: [
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/1', file_id: 'F1' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F1', title: 'a.txt' }] }),
            jsonAns(200, { ok: false, error: 'channel_not_found' }),
          ],
        },
        {
          name: 'err_partial_2_of_2',
          inputs: { file: sampleFile, channels: 'C111, C222', filename: 'a.txt' },
          answers: [
            jsonAns(200, { ok: true, upload_url: 'https://files.slack.com/upload/v1/1', file_id: 'F1' }),
            textAns(200, 'OK - 3', 'text/plain'),
            jsonAns(200, { ok: true, files: [{ id: 'F1', title: 'a.txt' }] }),
            jsonAns(200, { ok: false, error: 'channel_not_found' }),
          ],
        },
      ],
    }),

    // --- github (9 actions) ---
    makePassthroughEntry('github.github_api_request', githubConn),
    makeActionCases({
      component: 'github.github-create-comment',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { owner: 'acme', repo: 'app', issueNumber: 1, body: 'Looks good' },
        answers: [jsonAns(201, { id: 1, html_url: 'https://github.com/acme/app/issues/1#issuecomment-1', body: 'Looks good' })],
      }],
    }),
    makeActionCases({
      component: 'github.github-create-issue',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { owner: 'acme', repo: 'app', title: 'Bug' },
        answers: [jsonAns(201, { id: 1, number: 1347, html_url: 'https://github.com/acme/app/issues/1347', title: 'Bug', state: 'open' })],
      }],
    }),
    makeActionCases({
      component: 'github.github-create-or-update-file',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_create_file',
        inputs: { owner: 'acme', repo: 'app', path: 'README.md', content: 'hi', message: 'docs' },
        answers: [jsonAns(201, { content: { name: 'README.md', path: 'README.md', sha: '95b966ae1c166bd92f8ae7d1c313e738c731dfc3', html_url: 'https://github.com/acme/app/blob/main/README.md' }, commit: { sha: '7638417db6d59f3c431d3e1f261cc637155684cd', html_url: 'https://github.com/acme/app/commit/7638' } })],
      }],
    }),
    makeActionCases({
      component: 'github.github-create-pull-request',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_create_pr',
        inputs: { owner: 'acme', repo: 'app', title: 'PR', head: 'feat', base: 'main' },
        answers: [jsonAns(201, { id: 1, number: 1347, html_url: 'https://github.com/acme/app/pull/1347', title: 'PR', state: 'open' })],
      }],
    }),
    makeActionCases({
      component: 'github.github-get-file',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_get_file',
        inputs: { owner: 'acme', repo: 'app', path: 'README.md' },
        answers: [jsonAns(200, { type: 'file', encoding: 'base64', size: 2, name: 'README.md', path: 'README.md', content: 'aGk=\n', sha: 'abc', html_url: 'https://github.com/acme/app/blob/main/README.md' })],
      }],
    }),
    makeActionCases({
      component: 'github.github-list-repos',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { org: 'acme', perPage: 10, page: 1 },
        answers: [jsonAns(200, [{ id: 1, name: 'app', full_name: 'acme/app', description: 'App repo', private: false, html_url: 'https://github.com/acme/app', default_branch: 'main' }])],
      }],
    }),
    makeActionCases({
      component: 'github.github-search-issues',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { query: 'repo:acme/app is:open', perPage: 10, page: 1 },
        answers: [jsonAns(200, { total_count: 1, items: [{ id: 1, number: 1, title: 'Bug', state: 'open', html_url: 'https://github.com/acme/app/issues/1', repository_url: 'https://api.github.com/repos/acme/app' }] })],
      }],
    }),
    makeActionCases({
      component: 'github.github-update-issue',
      connection: githubConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { owner: 'acme', repo: 'app', issueNumber: 1347, state: 'closed' },
        answers: [jsonAns(200, { id: 1, number: 1347, html_url: 'https://github.com/acme/app/issues/1347', title: 'Bug', state: 'closed' })],
      }],
    }),

    // --- hubspot (7 actions) ---
    makePassthroughEntry('hubspot.hubspot_api_request', hubspotConn),
    makeActionCases({
      component: 'hubspot.hubspot_add_note',
      connection: hubspotConn,
      ordinary: [{
        name: 'ordinary_note',
        inputs: { body: 'Followed up' },
        answers: [jsonAns(201, HS_OBJ('512', { hs_note_body: 'Followed up' }))],
      }],
    }),
    makeActionCases({
      component: 'hubspot.hubspot_create_contact',
      connection: hubspotConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'ada@example.com', firstName: 'Ada' },
        answers: [jsonAns(201, HS_OBJ('512', { email: 'ada@example.com', firstname: 'Ada' }))],
      }],
    }),
    makeActionCases({
      component: 'hubspot.hubspot_create_deal',
      connection: hubspotConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { dealName: 'Acme Annual', amount: '1200.50' },
        answers: [jsonAns(201, HS_OBJ('513', { dealname: 'Acme Annual', amount: '1200.50' }))],
      }],
    }),
    makeActionCases({
      component: 'hubspot.hubspot_list_companies',
      connection: hubspotConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { results: [HS_OBJ('701', { name: 'Acme' })], paging: {} })],
      }],
    }),
    makeActionCases({
      component: 'hubspot.hubspot_search_contacts',
      connection: hubspotConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { query: 'ada', limit: 10 },
        answers: [jsonAns(200, { total: 1, results: [HS_OBJ('512')] })],
      }],
    }),
    makeActionCases({
      component: 'hubspot.hubspot_update_contact',
      connection: hubspotConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { contactId: '512', properties: { firstname: 'Augusta' } },
        answers: [jsonAns(200, HS_OBJ('512', { firstname: 'Augusta' }))],
      }],
    }),

    // --- stripe (7 actions) ---
    makePassthroughEntry('stripe.stripe_api_request', stripeConn),
    makeActionCases({
      component: 'stripe.stripe_create_charge',
      connection: stripeConn,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { amount: 1000, currency: 'usd' },
        answers: [jsonAns(200, { id: 'pi_1', object: 'payment_intent', status: 'succeeded', amount: 1000, currency: 'usd', client_secret: 'pi_1_secret_x' })],
      }],
    }),
    makeActionCases({
      component: 'stripe.stripe_create_customer',
      connection: stripeConn,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'ada@example.com', name: 'Ada' },
        answers: [jsonAns(200, { id: 'cus_1', object: 'customer', email: 'ada@example.com', name: 'Ada', created: 1680893993 })],
      }],
    }),
    makeActionCases({
      component: 'stripe.stripe_create_subscription',
      connection: stripeConn,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { customerId: 'cus_1', priceId: 'price_1' },
        answers: [jsonAns(200, { id: 'sub_1', object: 'subscription', status: 'active', customer: 'cus_1', created: 1767225600, items: { object: 'list', data: [{ id: 'si_1', current_period_end: 1769904000 }] } })],
      }],
    }),
    makeActionCases({
      component: 'stripe.stripe_get_customer',
      connection: stripeConn,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { customerId: 'cus_1' },
        answers: [jsonAns(200, { id: 'cus_1', object: 'customer', email: 'ada@example.com', name: 'Ada', created: 1680893993 })],
      }],
    }),
    makeActionCases({
      component: 'stripe.stripe_list_customers',
      connection: stripeConn,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { object: 'list', data: [{ id: 'cus_1', object: 'customer', email: 'ada@example.com', created: 1680893993 }], has_more: false })],
      }],
    }),
    makeActionCases({
      component: 'stripe.stripe_refund',
      connection: stripeConn,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_refund',
        inputs: { paymentIntentId: 'pi_1', amount: 500 },
        answers: [jsonAns(200, { id: 're_1', object: 'refund', status: 'succeeded', amount: 500, currency: 'usd', charge: 'ch_1', created: 1767225600 })],
      }],
    }),

    // --- notion (7 actions) ---
    makePassthroughEntry('notion.notion_api_request', notionConn),
    makeActionCases({
      component: 'notion.notion-create-database',
      connection: notionConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { parentPageId: '248104cd-477e-80fd-b757-e945d38000bd', title: 'Tasks' },
        answers: [jsonAns(200, { object: 'database', id: '248104cd-477e-80fd-b757-e945d38000bd', url: 'https://www.notion.so/db1', title: [{ plain_text: 'Tasks' }] })],
      }],
    }),
    makeActionCases({
      component: 'notion.notion-create-page',
      connection: notionConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { parentType: 'page', parentId: '248104cd-477e-80fd-b757-e945d38000bd', title: 'Doc' },
        answers: [jsonAns(200, NOTION_PAGE)],
      }],
    }),
    makeActionCases({
      component: 'notion.notion-get-page',
      connection: notionConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { pageId: '248104cd-477e-80fd-b757-e945d38000bd' },
        answers: [jsonAns(200, NOTION_PAGE)],
      }],
    }),
    makeActionCases({
      component: 'notion.notion-query-database',
      connection: notionConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_query',
        inputs: { databaseId: '248104cd-477e-80fd-b757-e945d38000bd' },
        answers: [
          jsonAns(200, { object: 'database', id: '248104cd-477e-80fd-b757-e945d38000bd', data_sources: [{ id: 'ds1', name: 'Main' }] }),
          jsonAns(200, { object: 'list', results: [NOTION_PAGE], has_more: false, next_cursor: null }),
        ],
      }],
    }),
    makeActionCases({
      component: 'notion.notion-search',
      connection: notionConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { query: 'Doc' },
        answers: [jsonAns(200, { object: 'list', results: [NOTION_PAGE], has_more: false, next_cursor: null })],
      }],
    }),
    makeActionCases({
      component: 'notion.notion-update-page',
      connection: notionConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { pageId: '248104cd-477e-80fd-b757-e945d38000bd', archived: true },
        answers: [jsonAns(200, { ...NOTION_PAGE, archived: true })],
      }],
    }),

    // --- jira (7 actions) ---
    makePassthroughEntry('jira.jira_api_request', jiraConn),
    makeActionCases({
      component: 'jira.jira-add-comment',
      connection: jiraConn,
      ordinary: [
        {
          name: 'ordinary_comment',
          inputs: { issueKey: 'ED-24', commentBody: 'Updated' },
          answers: [jsonAns(201, { id: '10000', self: 'https://acme.atlassian.net/rest/api/3/issue/ED-24/comment/10000' })],
        },
        {
          name: 'ordinary_oauth2',
          connection: jiraOAuthConn,
          inputs: { issueKey: 'ED-24', commentBody: 'Updated' },
          answers: [jsonAns(201, { id: '10000', self: 'https://api.atlassian.com/ex/jira/11111111-1111-4111-8111-111111111111/rest/api/3/issue/ED-24/comment/10000' })],
        },
      ],
    }),
    makeActionCases({
      component: 'jira.jira-create-issue',
      connection: jiraConn,
      ordinary: [
        {
          name: 'ordinary_create',
          inputs: { projectKey: 'ED', summary: 'Fix', issueType: 'Bug' },
          answers: [jsonAns(201, { id: '10000', key: 'ED-24', self: 'https://acme.atlassian.net/rest/api/3/issue/10000' })],
        },
        {
          name: 'ordinary_oauth2',
          connection: jiraOAuthConn,
          inputs: { projectKey: 'ED', summary: 'Fix', issueType: 'Bug' },
          answers: [jsonAns(201, { id: '10000', key: 'ED-24', self: 'https://api.atlassian.com/ex/jira/11111111-1111-4111-8111-111111111111/rest/api/3/issue/10000' })],
        },
      ],
    }),
    makeActionCases({
      component: 'jira.jira-get-issue',
      connection: jiraConn,
      ordinary: [
        {
          name: 'ordinary_get',
          inputs: { issueKey: 'ED-24' },
          answers: [jsonAns(200, { id: '10000', key: 'ED-24', self: 'https://acme.atlassian.net/rest/api/3/issue/10000', fields: { summary: 'Fix', status: { name: 'Open' }, issuetype: { name: 'Bug' } } })],
        },
        {
          name: 'ordinary_oauth2',
          connection: jiraOAuthConn,
          inputs: { issueKey: 'ED-24' },
          answers: [jsonAns(200, { id: '10000', key: 'ED-24', self: 'https://api.atlassian.com/ex/jira/11111111-1111-4111-8111-111111111111/rest/api/3/issue/10000', fields: { summary: 'Fix', status: { name: 'Open' }, issuetype: { name: 'Bug' } } })],
        },
      ],
    }),
    makeActionCases({
      component: 'jira.jira-list-projects',
      connection: jiraConn,
      ordinary: [
        {
          name: 'ordinary_list',
          inputs: { maxResults: 10 },
          answers: [jsonAns(200, { values: [{ id: '1', key: 'ED', name: 'Engineering', projectTypeKey: 'software' }], total: 1 })],
        },
        {
          name: 'ordinary_oauth2',
          connection: jiraOAuthConn,
          inputs: { maxResults: 10 },
          answers: [jsonAns(200, { values: [{ id: '1', key: 'ED', name: 'Engineering', projectTypeKey: 'software' }], total: 1 })],
        },
      ],
    }),
    makeActionCases({
      component: 'jira.jira-search-issues',
      connection: jiraConn,
      ordinary: [
        {
          name: 'ordinary_search',
          inputs: { jql: 'project = ED', maxResults: 10 },
          answers: [jsonAns(200, { issues: [{ id: '10000', key: 'ED-24', self: 's', fields: { summary: 'Fix', status: { name: 'Open' }, issuetype: { name: 'Bug' } } }], isLast: true })],
        },
        {
          name: 'ordinary_oauth2',
          connection: jiraOAuthConn,
          inputs: { jql: 'project = ED', maxResults: 10 },
          answers: [jsonAns(200, { issues: [{ id: '10000', key: 'ED-24', self: 's', fields: { summary: 'Fix', status: { name: 'Open' }, issuetype: { name: 'Bug' } } }], isLast: true })],
        },
      ],
    }),
    makeActionCases({
      component: 'jira.jira-update-issue',
      connection: jiraConn,
      ordinary: [
        {
          name: 'ordinary_update',
          inputs: { issueKey: 'ED-24', summary: 'Fixed' },
          answers: [emptyAns(204)],
        },
        {
          name: 'ordinary_oauth2',
          connection: jiraOAuthConn,
          inputs: { issueKey: 'ED-24', summary: 'Fixed' },
          answers: [emptyAns(204)],
        },
      ],
    }),

    // --- confluence (5 actions) ---
    makePassthroughEntry('confluence.confluence_api_request', jiraConn),
    makeActionCases({
      component: 'confluence.confluence_create_page',
      connection: jiraConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { spaceId: '1', title: 'Spec', body: '<p>Hi</p>' },
        answers: [jsonAns(200, { id: '123', title: 'Spec', status: 'current', spaceId: '1', _links: { webui: '/spaces/ED/pages/123' } })],
      }],
    }),
    makeActionCases({
      component: 'confluence.confluence_get_page',
      connection: jiraConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { pageId: '123' },
        answers: [jsonAns(200, { id: '123', title: 'Spec', status: 'current', spaceId: '1', body: { storage: { value: '<p>Hi</p>' } }, version: { number: 1 } })],
      }],
    }),
    makeActionCases({
      component: 'confluence.confluence_list_spaces',
      connection: jiraConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { results: [{ id: '1', key: 'ED', name: 'Engineering', type: 'global', status: 'current' }], _links: {} })],
      }],
    }),
    makeActionCases({
      component: 'confluence.confluence_search',
      connection: jiraConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { cql: 'type = page', limit: 10 },
        answers: [jsonAns(200, { results: [{ id: '123', title: 'Spec', status: 'current', spaceId: '1' }], _links: {} })],
      }],
    }),

    // --- linear (7 actions) ---
    makePassthroughEntry('linear.linear_api_request', linearConn),
    makeActionCases({
      component: 'linear.linear-add-comment',
      connection: linearConn,
      ordinary: [{
        name: 'ordinary_comment',
        inputs: { issueId: 'iss-1', body: 'Nice' },
        answers: [
          jsonAns(200, { data: { commentCreate: { success: true, lastSyncId: 1, comment: { id: 'c1' } } } }),
          jsonAns(200, { data: { comment: { id: 'c1', body: 'Nice', reactions: [], reactionData: {}, createdAt: '2026-01-01T00:00:00.000Z', url: 'https://linear.app/c/1' } } }),
        ],
      }],
      extraErrors: [LINEAR_ERR_200],
    }),
    makeActionCases({
      component: 'linear.linear-create-issue',
      connection: linearConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { teamId: 'tm-1', title: 'Ship Rust runner' },
        answers: [
          jsonAns(200, { data: { issueCreate: { success: true, lastSyncId: 1, issue: LINEAR_ISSUE } } }),
          jsonAns(200, { data: { issue: LINEAR_ISSUE } }),
        ],
      }],
      extraErrors: [LINEAR_ERR_200],
    }),
    makeActionCases({
      component: 'linear.linear-get-issue',
      connection: linearConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { issueId: 'iss-1' },
        answers: [jsonAns(200, { data: { issue: LINEAR_ISSUE } })],
      }],
      extraErrors: [LINEAR_ERR_200],
    }),
    makeActionCases({
      component: 'linear.linear-list-issues',
      connection: linearConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { first: 10 },
        answers: [jsonAns(200, { data: { issues: { nodes: [LINEAR_ISSUE], pageInfo: { hasNextPage: false, endCursor: null } } } })],
      }],
      extraErrors: [LINEAR_ERR_200],
    }),
    makeActionCases({
      component: 'linear.linear-list-teams',
      connection: linearConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: { teams: { nodes: [{ id: 'tm-1', name: 'Engineering', key: 'ENG', createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z', pinnedResources: [], resourceSections: [] }], pageInfo: { hasNextPage: false, endCursor: null } } } })],
      }],
      extraErrors: [LINEAR_ERR_200],
    }),
    makeActionCases({
      component: 'linear.linear-update-issue',
      connection: linearConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { issueId: 'iss-1', title: 'Updated' },
        answers: [
          jsonAns(200, { data: { issueUpdate: { success: true, lastSyncId: 1, issue: { ...LINEAR_ISSUE, title: 'Updated' } } } }),
          jsonAns(200, { data: { issue: { ...LINEAR_ISSUE, title: 'Updated' } } }),
        ],
      }],
      extraErrors: [LINEAR_ERR_200],
    }),

    // --- intercom (7 actions) ---
    makePassthroughEntry('intercom.intercom_api_request', intercomConn, [], [{
      name: 'ordinary_oauth2',
      connection: intercomOAuthConn,
      inputs: { method: 'GET', path: '/items' },
      answers: [jsonAns(200, { items: [{ id: '1' }] })],
    }]),
    makeActionCases({
      component: 'intercom.intercom-create-contact',
      connection: intercomConn,
      rateLimitRetries: 3,
      ordinary: [
        {
          name: 'ordinary_create',
          inputs: { role: 'user', email: 'ada@example.com', name: 'Ada' },
          answers: [jsonAns(200, { type: 'contact', id: '6762f0dd1bb69f9f2193bb83', email: 'ada@example.com', name: 'Ada', role: 'user' })],
        },
        {
          name: 'ordinary_oauth2',
          connection: intercomOAuthConn,
          inputs: { role: 'user', email: 'ada@example.com', name: 'Ada' },
          answers: [jsonAns(200, { type: 'contact', id: '6762f0dd1bb69f9f2193bb83', email: 'ada@example.com', name: 'Ada', role: 'user' })],
        },
      ],
    }),
    makeActionCases({
      component: 'intercom.intercom-find-contact',
      connection: intercomConn,
      rateLimitRetries: 2,
      serverErrorRetries: 2,
      ordinary: [
        {
          name: 'ordinary_find',
          inputs: { contactId: '6762f0dd1bb69f9f2193bb83' },
          answers: [jsonAns(200, { type: 'contact', id: '6762f0dd1bb69f9f2193bb83', email: 'ada@example.com', name: 'Ada', role: 'user' })],
        },
        {
          name: 'ordinary_oauth2',
          connection: intercomOAuthConn,
          inputs: { contactId: '6762f0dd1bb69f9f2193bb83' },
          answers: [jsonAns(200, { type: 'contact', id: '6762f0dd1bb69f9f2193bb83', email: 'ada@example.com', name: 'Ada', role: 'user' })],
        },
      ],
    }),
    makeActionCases({
      component: 'intercom.intercom-list-conversations',
      connection: intercomConn,
      rateLimitRetries: 2,
      serverErrorRetries: 2,
      ordinary: [
        {
          name: 'ordinary_list',
          inputs: { perPage: 10 },
          answers: [jsonAns(200, { type: 'conversation.list', conversations: [{ type: 'conversation', id: '524', state: 'open', created_at: 1767225600, updated_at: 1767225600 }], total_count: 1 })],
        },
        {
          name: 'ordinary_oauth2',
          connection: intercomOAuthConn,
          inputs: { perPage: 10 },
          answers: [jsonAns(200, { type: 'conversation.list', conversations: [{ type: 'conversation', id: '524', state: 'open', created_at: 1767225600, updated_at: 1767225600 }], total_count: 1 })],
        },
      ],
    }),
    makeActionCases({
      component: 'intercom.intercom-reply-conversation',
      connection: intercomConn,
      rateLimitRetries: 3,
      ordinary: [
        {
          name: 'ordinary_reply',
          inputs: { conversationId: '524', adminId: 'adm1', body: 'On it!' },
          answers: [jsonAns(200, { type: 'conversation', id: '524' })],
        },
        {
          name: 'ordinary_oauth2',
          connection: intercomOAuthConn,
          inputs: { conversationId: '524', adminId: 'adm1', body: 'On it!' },
          answers: [jsonAns(200, { type: 'conversation', id: '524' })],
        },
      ],
    }),
    makeActionCases({
      component: 'intercom.intercom-search-contacts',
      connection: intercomConn,
      rateLimitRetries: 2,
      serverErrorRetries: 2,
      ordinary: [
        {
          name: 'ordinary_search',
          inputs: { field: 'email', operator: '=', value: 'ada@example.com', perPage: 10 },
          answers: [jsonAns(200, { type: 'list', data: [{ type: 'contact', id: '6762f0dd1bb69f9f2193bb83', email: 'ada@example.com' }], total_count: 1 })],
        },
        {
          name: 'ordinary_oauth2',
          connection: intercomOAuthConn,
          inputs: { field: 'email', operator: '=', value: 'ada@example.com', perPage: 10 },
          answers: [jsonAns(200, { type: 'list', data: [{ type: 'contact', id: '6762f0dd1bb69f9f2193bb83', email: 'ada@example.com' }], total_count: 1 })],
        },
      ],
    }),
    makeActionCases({
      component: 'intercom.intercom-update-contact',
      connection: intercomConn,
      rateLimitRetries: 2,
      serverErrorRetries: 2,
      ordinary: [
        {
          name: 'ordinary_update',
          inputs: { contactId: '6762f0dd1bb69f9f2193bb83', name: 'Augusta' },
          answers: [jsonAns(200, { type: 'contact', id: '6762f0dd1bb69f9f2193bb83', name: 'Augusta' })],
        },
        {
          name: 'ordinary_oauth2',
          connection: intercomOAuthConn,
          inputs: { contactId: '6762f0dd1bb69f9f2193bb83', name: 'Augusta' },
          answers: [jsonAns(200, { type: 'contact', id: '6762f0dd1bb69f9f2193bb83', name: 'Augusta' })],
        },
      ],
    }),
  ];

  return raw.map((spec) => {
    const ov = G3_COVERAGE_OVERRIDES[spec.component];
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
  });
}
