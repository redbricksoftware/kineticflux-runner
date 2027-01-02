/**
 * Group G2 recording suite: 18 static-host REST vendors, 85 actions.
 *
 * Covers the full chapter 5.2 matrix per step:
 *   - ordinary (1+ realistic documented cases, MUST succeed in Node)
 *   - odd input (schema validation -> zodFirstPath)
 *   - vendor error (401, 429 numeric, 429 HTTP-Date, 500 + cloudflare errors-in-200)
 *   - unreadable answer (nothing, html, {}, other, no content)
 *   - sign-in (missing connection + wrong authType)
 */
import { jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const G2_COVERAGE_OVERRIDES = {
  'airtable.airtable-list-records': {
    values: { sort: [{ field: 'Name', direction: 'asc' }, { field: 'Id', direction: 'desc' }] },
  },
  'cloudflare.cloudflare_create_dns_record': {
    values: { data: { priority: 10, weight: 5, port: 5060, target: 'sip.example.com' } },
  },
};

const CF_OK = (result, extra = {}) => jsonAns(200, { success: true, errors: [], messages: [], result, ...extra });
const CF_ERR_200 = {
  name: 'vendor_errors_in_200',
  answers: [jsonAns(200, { success: false, errors: [{ code: 10000, message: 'Authentication error' }], messages: [] })],
};

export function buildSuite(runner) {
  const airtableConn = { authType: 'AIRTABLE_PAT', creds: { token: 'pat_invented' } };
  const asanaConn = { authType: 'API_KEY', creds: { apiKey: 'asana_invented' } };
  const calendlyConn = { authType: 'API_KEY', creds: { apiKey: 'calendly_invented' } };
  const clickupConn = { authType: 'API_KEY', creds: { apiKey: 'pk_invented' } };
  const cloudflareConn = { authType: 'API_KEY', creds: { apiKey: 'cf_invented' } };
  const codaConn = { authType: 'API_KEY', creds: { apiKey: 'coda_invented' } };
  const doConn = { authType: 'API_KEY', creds: { apiKey: 'do_invented' } };
  const klaviyoConn = { authType: 'API_KEY', creds: { apiKey: 'pk_klaviyo_invented' } };
  const pdConn = { authType: 'API_KEY', creds: { apiKey: 'pd_invented' } };
  const pandadocConn = { authType: 'API_KEY', creds: { apiKey: 'pandadoc_invented' } };
  const postmarkConn = { authType: 'API_KEY', creds: { serverToken: 'pm_invented' } };
  const renderConn = { authType: 'API_KEY', creds: { apiKey: 'rnd_invented' } };
  const sentryConn = { authType: 'API_KEY', creds: { authToken: 'sntryu_invented', organization: 'acme' } };
  const todoistConn = { authType: 'API_KEY', creds: { apiKey: 'todoist_invented' } };
  const typeformConn = { authType: 'API_KEY', creds: { apiKey: 'tf_invented' } };
  const vercelConn = { authType: 'API_KEY', creds: { apiKey: 'vercel_invented' } };
  const webflowConn = { authType: 'API_KEY', creds: { apiKey: 'wf_invented' } };
  const wrikeConn = { authType: 'API_KEY', creds: { accessToken: 'wrike_invented' } };

  const raw = [
    // --- airtable (6) ---
    makePassthroughEntry('airtable.airtable_api_request', airtableConn),
    makeActionCases({
      component: 'airtable.airtable-create-record',
      connection: airtableConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { baseId: 'app00000000000000', tableIdOrName: 'Tasks', fields: { Name: 'Buy milk' } },
        answers: [jsonAns(200, { id: 'rec560UJdUtocSouk', createdTime: '2022-09-12T21:03:48.000Z', fields: { Name: 'Buy milk' } })],
      }],
    }),
    makeActionCases({
      component: 'airtable.airtable-delete-record',
      connection: airtableConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { baseId: 'app00000000000000', tableIdOrName: 'Tasks', recordId: 'rec560UJdUtocSouk' },
        answers: [jsonAns(200, { id: 'rec560UJdUtocSouk', deleted: true })],
      }],
    }),
    makeActionCases({
      component: 'airtable.airtable-get-record',
      connection: airtableConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { baseId: 'app00000000000000', tableIdOrName: 'Tasks', recordId: 'rec560UJdUtocSouk' },
        answers: [jsonAns(200, { id: 'rec560UJdUtocSouk', createdTime: '2022-09-12T21:03:48.000Z', fields: { Name: 'Buy milk' } })],
      }],
    }),
    makeActionCases({
      component: 'airtable.airtable-list-records',
      connection: airtableConn,
      rateLimitRetries: 3,
      ordinary: [
        {
          name: 'ordinary_list_single_page',
          inputs: { baseId: 'app00000000000000', tableIdOrName: 'Tasks', maxRecords: 10 },
          answers: [jsonAns(200, { records: [{ id: 'rec1', createdTime: '2022-09-12T21:03:48.000Z', fields: { Name: 'A' } }] })],
        },
        {
          name: 'ordinary_list_two_pages',
          inputs: { baseId: 'app00000000000000', tableIdOrName: 'Tasks' },
          answers: [
            jsonAns(200, { records: [{ id: 'rec1', createdTime: '2022-09-12T21:03:48.000Z', fields: {} }], offset: 'itrNextPage' }),
            jsonAns(200, { records: [{ id: 'rec2', createdTime: '2022-09-12T21:03:49.000Z', fields: {} }] }),
          ],
        },
      ],
    }),
    makeActionCases({
      component: 'airtable.airtable-update-record',
      connection: airtableConn,
      rateLimitRetries: 3,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { baseId: 'app00000000000000', tableIdOrName: 'Tasks', recordId: 'rec560UJdUtocSouk', fields: { Name: 'Updated' } },
        answers: [jsonAns(200, { id: 'rec560UJdUtocSouk', createdTime: '2022-09-12T21:03:48.000Z', fields: { Name: 'Updated' } })],
      }],
    }),

    // --- asana (5) ---
    makePassthroughEntry('asana.asana_api_request', asanaConn),
    makeActionCases({
      component: 'asana.asana_create_task',
      connection: asanaConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { projectId: '123456', name: 'Ship release' },
        answers: [jsonAns(201, { data: { gid: '12345', name: 'Ship release', permalink_url: 'https://app.asana.com/0/1/12345', created_at: '2026-01-01T00:00:00.000Z' } })],
      }],
    }),
    makeActionCases({
      component: 'asana.asana_get_task',
      connection: asanaConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { taskId: '12345' },
        answers: [jsonAns(200, { data: { gid: '12345', name: 'Ship release', notes: 'n', assignee: null, due_on: null, completed: false, permalink_url: 'https://app.asana.com/0/1/12345' } })],
      }],
    }),
    makeActionCases({
      component: 'asana.asana_list_projects',
      connection: asanaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { workspace: 'ws1', limit: 10 },
        answers: [jsonAns(200, { data: [{ gid: 'p1', name: 'Alpha', archived: false }] })],
      }],
    }),
    makeActionCases({
      component: 'asana.asana_update_task',
      connection: asanaConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { taskId: '12345', completed: true },
        answers: [jsonAns(200, { data: { gid: '12345', name: 'Ship release', completed: true, permalink_url: 'https://app.asana.com/0/1/12345' } })],
      }],
    }),

    // --- calendly (5) ---
    makePassthroughEntry('calendly.calendly_api_request', calendlyConn),
    makeActionCases({
      component: 'calendly.calendly_cancel_event',
      connection: calendlyConn,
      ordinary: [{
        name: 'ordinary_cancel',
        inputs: { eventUuid: 'evt-1', reason: 'Rescheduled' },
        answers: [jsonAns(201, { resource: { canceled_by: 'Ada', reason: 'Rescheduled', canceler_type: 'host', created_at: '2020-01-02T03:04:05Z' } })],
      }],
    }),
    makeActionCases({
      component: 'calendly.calendly_create_single_use_link',
      connection: calendlyConn,
      ordinary: [{
        name: 'ordinary_create_link',
        inputs: { eventTypeUri: 'https://api.calendly.com/event_types/ET1', maxEventCount: 1 },
        answers: [jsonAns(201, { resource: { booking_url: 'https://calendly.com/s/FOO', owner: 'https://api.calendly.com/event_types/ET1', owner_type: 'EventType' } })],
      }],
    }),
    makeActionCases({
      component: 'calendly.calendly_list_event_types',
      connection: calendlyConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { userUri: 'https://api.calendly.com/users/U1', active: true, count: 10 },
        answers: [jsonAns(200, { collection: [{ uri: 'https://api.calendly.com/event_types/ET1', name: 'Intro', slug: 'intro', duration: 30, active: true, scheduling_url: 'https://calendly.com/ada/intro' }], pagination: { count: 1, next_page_token: null } })],
      }],
    }),
    makeActionCases({
      component: 'calendly.calendly_list_scheduled_events',
      connection: calendlyConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { userUri: 'https://api.calendly.com/users/U1', count: 10 },
        answers: [jsonAns(200, { collection: [{ uri: 'https://api.calendly.com/scheduled_events/E1', name: 'Intro', status: 'active', start_time: '2026-01-02T10:00:00Z', end_time: '2026-01-02T10:30:00Z' }], pagination: { count: 1, next_page_token: 'tok2' } })],
      }],
    }),

    // --- clickup (5) ---
    makePassthroughEntry('clickup.clickup_api_request', clickupConn),
    makeActionCases({
      component: 'clickup.clickup_create_task',
      connection: clickupConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { listId: 'list1', name: 'Fix bug' },
        answers: [jsonAns(200, { id: '9hx', custom_id: null, name: 'Fix bug', status: { status: 'to do' }, url: 'https://app.clickup.com/t/9hx' })],
      }],
    }),
    makeActionCases({
      component: 'clickup.clickup_get_task',
      connection: clickupConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { taskId: '9hx' },
        answers: [jsonAns(200, { id: '9hx', name: 'Fix bug', description: 'd', status: { status: 'open' }, url: 'https://app.clickup.com/t/9hx' })],
      }],
    }),
    makeActionCases({
      component: 'clickup.clickup_list_spaces',
      connection: clickupConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { teamId: 'team1' },
        answers: [jsonAns(200, { spaces: [{ id: 's1', name: 'Engineering', private: false }] })],
      }],
    }),
    makeActionCases({
      component: 'clickup.clickup_list_tasks',
      connection: clickupConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { listId: 'list1', page: 0 },
        answers: [jsonAns(200, { tasks: [{ id: 't1', name: 'One', status: { status: 'open' }, url: 'https://app.clickup.com/t/t1' }] })],
      }],
    }),

    // --- cloudflare (5) ---
    makePassthroughEntry('cloudflare.cloudflare_api_request', cloudflareConn),
    makeActionCases({
      component: 'cloudflare.cloudflare_create_dns_record',
      connection: cloudflareConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { zoneId: 'z1', type: 'A', name: 'app.example.com', content: '192.0.2.1' },
        answers: [CF_OK({ id: '023e105f4ecef8ad9ca31a8372d0c353', name: 'app.example.com', type: 'A', content: '192.0.2.1', proxied: false, ttl: 1 })],
      }],
      extraErrors: [CF_ERR_200],
    }),
    makeActionCases({
      component: 'cloudflare.cloudflare_get_zone',
      connection: cloudflareConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { zoneId: 'z1' },
        answers: [CF_OK({ id: 'z1', name: 'example.com', status: 'active', name_servers: ['ns1.example.com'] })],
      }],
      extraErrors: [CF_ERR_200],
    }),
    makeActionCases({
      component: 'cloudflare.cloudflare_list_dns_records',
      connection: cloudflareConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { zoneId: 'z1', perPage: 20, page: 1 },
        answers: [CF_OK([{ id: 'r1', type: 'A', name: 'example.com', content: '192.0.2.1', proxied: true, ttl: 1 }], { result_info: { total_count: 1 } })],
      }],
      extraErrors: [CF_ERR_200],
    }),
    makeActionCases({
      component: 'cloudflare.cloudflare_list_zones',
      connection: cloudflareConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 25, page: 1 },
        answers: [CF_OK([{ id: 'z1', name: 'example.com', status: 'active', plan: { name: 'Free' }, name_servers: ['ns1.example.com'] }], { result_info: { total_count: 1 } })],
      }],
      extraErrors: [CF_ERR_200],
    }),

    // --- coda (5) ---
    makePassthroughEntry('coda.coda_api_request', codaConn),
    makeActionCases({
      component: 'coda.coda_get_doc',
      connection: codaConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { docId: 'doc1' },
        answers: [jsonAns(200, { id: 'doc1', name: 'Roadmap', owner: 'ada@example.com', browserLink: 'https://coda.io/d/doc1' })],
      }],
    }),
    makeActionCases({
      component: 'coda.coda_list_docs',
      connection: codaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { items: [{ id: 'doc1', name: 'Roadmap', browserLink: 'https://coda.io/d/doc1' }], nextPageToken: 'tok2' })],
      }],
    }),
    makeActionCases({
      component: 'coda.coda_list_rows',
      connection: codaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { docId: 'doc1', tableIdOrName: 'tbl1', limit: 10 },
        answers: [jsonAns(200, { items: [{ id: 'row1', name: 'R1', values: { Status: 'Done' }, browserLink: 'https://coda.io/d/doc1/r1' }] })],
      }],
    }),
    makeActionCases({
      component: 'coda.coda_list_tables',
      connection: codaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { docId: 'doc1', limit: 10 },
        answers: [jsonAns(200, { items: [{ id: 'tbl1', name: 'Tasks', tableType: 'table', rowCount: 3 }] })],
      }],
    }),

    // --- digitalocean (5) ---
    makePassthroughEntry('digitalocean.digitalocean_api_request', doConn),
    makeActionCases({
      component: 'digitalocean.digitalocean_get_droplet',
      connection: doConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { dropletId: '1001' },
        answers: [jsonAns(200, { droplet: { id: 1001, name: 'web-1', status: 'active', memory: 2048, vcpus: 2, disk: 50, region: { slug: 'nyc3', name: 'New York 3' }, image: { name: 'Ubuntu' }, networks: { v4: [] }, created_at: '2026-01-01T00:00:00Z' } })],
      }],
    }),
    makeActionCases({
      component: 'digitalocean.digitalocean_list_databases',
      connection: doConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 20 },
        answers: [jsonAns(200, { databases: [{ id: 'db1', name: 'pg-prod', engine: 'pg', version: '18', status: 'online', region: 'nyc3' }] })],
      }],
    }),
    makeActionCases({
      component: 'digitalocean.digitalocean_list_domains',
      connection: doConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 20 },
        answers: [jsonAns(200, { domains: [{ name: 'example.com', ttl: 1800 }] })],
      }],
    }),
    makeActionCases({
      component: 'digitalocean.digitalocean_list_droplets',
      connection: doConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { perPage: 20, page: 1 },
        answers: [jsonAns(200, { droplets: [{ id: 1001, name: 'web-1', status: 'active', region: { slug: 'nyc3' }, memory: 2048, vcpus: 2, disk: 50 }], meta: { total: 1 } })],
      }],
    }),

    // --- klaviyo (5) ---
    makePassthroughEntry('klaviyo.klaviyo_api_request', klaviyoConn),
    makeActionCases({
      component: 'klaviyo.klaviyo_create_profile',
      connection: klaviyoConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'ada@example.com', firstName: 'Ada', lastName: 'Lovelace' },
        answers: [jsonAns(201, { data: { type: 'profile', id: '01GDDKASAP8TKDDA2GRZDSVP4H', attributes: { email: 'ada@example.com', first_name: 'Ada', last_name: 'Lovelace' }, links: { self: 's' } } })],
      }],
    }),
    makeActionCases({
      component: 'klaviyo.klaviyo_list_profiles',
      connection: klaviyoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { data: [{ type: 'profile', id: 'p1', attributes: { email: 'ada@example.com', first_name: 'Ada' } }], links: { next: null } })],
      }],
    }),
    makeActionCases({
      component: 'klaviyo.klaviyo_list_segments',
      connection: klaviyoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { data: [{ type: 'segment', id: 's1', attributes: { name: 'VIP', is_active: true } }] })],
      }],
    }),
    makeActionCases({
      component: 'klaviyo.klaviyo_update_profile',
      connection: klaviyoConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { profileId: '01GDDKASAP8TKDDA2GRZDSVP4H', firstName: 'Augusta' },
        answers: [jsonAns(200, { data: { type: 'profile', id: '01GDDKASAP8TKDDA2GRZDSVP4H', attributes: { first_name: 'Augusta' }, links: { self: 's' } } })],
      }],
    }),

    // --- pagerduty (5) ---
    makePassthroughEntry('pagerduty.pagerduty_api_request', pdConn),
    makeActionCases({
      component: 'pagerduty.pagerduty_create_incident',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { title: 'DB down', serviceId: 'PSVC1', fromEmail: 'ops@example.com', urgency: 'high' },
        answers: [jsonAns(201, { incident: { id: 'PT4KHLK', type: 'incident', title: 'DB down', status: 'triggered', urgency: 'high', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', html_url: 'https://acme.pagerduty.com/incidents/PT4KHLK', service: { id: 'PSVC1', summary: 'API' } } })],
      }],
    }),
    makeActionCases({
      component: 'pagerduty.pagerduty_get_incident',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { incidentId: 'PT4KHLK' },
        answers: [jsonAns(200, { incident: { id: 'PT4KHLK', title: 'DB down', status: 'triggered', urgency: 'high', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', html_url: 'https://acme.pagerduty.com/incidents/PT4KHLK', service: { id: 'PSVC1', summary: 'API' } } })],
      }],
    }),
    makeActionCases({
      component: 'pagerduty.pagerduty_list_incidents',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10, offset: 0 },
        answers: [jsonAns(200, { incidents: [{ id: 'PT4KHLK', title: 'DB down', status: 'triggered', urgency: 'high', created_at: '2026-01-01T00:00:00Z', service: { id: 'PSVC1', summary: 'API' } }], total: 1, more: false })],
      }],
    }),
    makeActionCases({
      component: 'pagerduty.pagerduty_list_services',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10, offset: 0 },
        answers: [jsonAns(200, { services: [{ id: 'PSVC1', name: 'API', status: 'active', description: 'Main API', created_at: '2026-01-01T00:00:00Z', html_url: 'https://acme.pagerduty.com/services/PSVC1' }], total: 1, more: false })],
      }],
    }),

    // --- pandadoc (4) ---
    makePassthroughEntry('pandadoc.pandadoc_api_request', pandadocConn),
    makeActionCases({
      component: 'pandadoc.pandadoc_get_document',
      connection: pandadocConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { documentId: 'doc1' },
        answers: [jsonAns(200, { id: 'doc1', name: 'NDA', status: 'document.draft', date_created: '2026-01-01T00:00:00Z', date_modified: '2026-01-01T00:00:00Z', expiration_date: null, version: '2' })],
      }],
    }),
    makeActionCases({
      component: 'pandadoc.pandadoc_list_documents',
      connection: pandadocConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { count: 10 },
        answers: [jsonAns(200, { results: [{ id: 'doc1', name: 'NDA', status: 'document.draft', date_created: '2026-01-01T00:00:00Z', date_modified: '2026-01-01T00:00:00Z', version: '2' }] })],
      }],
    }),
    makeActionCases({
      component: 'pandadoc.pandadoc_list_templates',
      connection: pandadocConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { count: 10 },
        answers: [jsonAns(200, { results: [{ id: 'tpl1', name: 'MSA', date_created: '2026-01-01T00:00:00Z', date_modified: '2026-01-01T00:00:00Z' }] })],
      }],
    }),

    // --- postmark (4) ---
    makePassthroughEntry('postmark.postmark_api_request', postmarkConn),
    makeActionCases({
      component: 'postmark.postmark_get_delivery_stats',
      connection: postmarkConn,
      ordinary: [{
        name: 'ordinary_stats',
        inputs: {},
        answers: [jsonAns(200, { InactiveMails: 2, Bounces: [{ Type: null, Name: 'All', Count: 5 }, { Type: 'HardBounce', Name: 'Hard bounce', Count: 5 }] })],
      }],
    }),
    makeActionCases({
      component: 'postmark.postmark_list_templates',
      connection: postmarkConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { count: 10, offset: 0 },
        answers: [jsonAns(200, { TotalCount: 1, Templates: [{ TemplateId: 1, Name: 'Welcome', Alias: 'welcome', Active: true, LayoutTemplate: null, TemplateType: 'Standard' }] })],
      }],
    }),
    makeActionCases({
      component: 'postmark.postmark_send_email',
      connection: postmarkConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { from: 'sender@example.com', to: 'a@example.com', subject: 'Hi', textBody: 'Hello!' },
        answers: [jsonAns(200, { To: 'a@example.com', SubmittedAt: '2026-01-01T00:00:00Z', MessageID: '0a129aee-e1cd-480d-b08d-4f48548ff48d', ErrorCode: 0, Message: 'OK' })],
      }],
    }),

    // --- render (4) ---
    makePassthroughEntry('render.render_api_request', renderConn),
    makeActionCases({
      component: 'render.render_get_service',
      connection: renderConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { serviceId: 'srv-1' },
        answers: [jsonAns(200, { id: 'srv-1', name: 'api', type: 'web_service', slug: 'api', suspended: 'not_suspended', createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' })],
      }],
    }),
    makeActionCases({
      component: 'render.render_list_deploys',
      connection: renderConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { serviceId: 'srv-1', limit: 10 },
        answers: [jsonAns(200, [{ deploy: { id: 'dep-1', status: 'live', createdAt: '2026-01-01T00:00:00Z' } }])],
      }],
    }),
    makeActionCases({
      component: 'render.render_list_services',
      connection: renderConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, [{ service: { id: 'srv-1', name: 'api', type: 'web_service', slug: 'api', suspended: 'not_suspended', createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' } }])],
      }],
    }),

    // --- sentry (4) ---
    makePassthroughEntry('sentry.sentry_api_request', sentryConn),
    makeActionCases({
      component: 'sentry.sentry_get_issue',
      connection: sentryConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { issueId: '12345' },
        answers: [jsonAns(200, { id: '12345', shortId: 'ACME-1', title: 'TypeError', level: 'error', status: 'unresolved', count: '4', userCount: 2, firstSeen: '2026-01-01T00:00:00Z', lastSeen: '2026-01-01T00:00:00Z', permalink: 'https://sentry.io/issues/12345/' })],
      }],
    }),
    makeActionCases({
      component: 'sentry.sentry_list_issues',
      connection: sentryConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { project: 'web', query: 'is:unresolved' },
        answers: [jsonAns(200, [{ id: '12345', shortId: 'ACME-1', title: 'TypeError', level: 'error', status: 'unresolved', count: '4', userCount: 2, permalink: 'https://sentry.io/issues/12345/' }], [['link', '<https://sentry.io/api/0/projects/acme/web/issues/?cursor=0:100:0>; rel="next"; results="true"; cursor="0:100:0"']])],
      }],
    }),
    makeActionCases({
      component: 'sentry.sentry_list_projects',
      connection: sentryConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: '1', slug: 'web', name: 'Web', platform: 'javascript' }], [['link', '<https://sentry.io/api/0/organizations/acme/projects/>; rel="next"; results="false"; cursor="0:0:0"']])],
      }],
    }),

    // --- todoist (5) ---
    makePassthroughEntry('todoist.todoist_api_request', todoistConn),
    makeActionCases({
      component: 'todoist.todoist_create_task',
      connection: todoistConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { content: 'Write docs', priority: 2 },
        answers: [jsonAns(200, { id: '6X7rM8997g3RQmvh', content: 'Write docs', description: '', project_id: 'p1', priority: 2, url: 'https://todoist.com/showTask?id=6X7rM8997g3RQmvh' })],
      }],
    }),
    makeActionCases({
      component: 'todoist.todoist_get_task',
      connection: todoistConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { taskId: '6X7rM8997g3RQmvh' },
        answers: [jsonAns(200, { id: '6X7rM8997g3RQmvh', content: 'Write docs', description: '', project_id: 'p1', priority: 2, due: null, is_completed: false, url: 'https://todoist.com/showTask?id=6X7rM8997g3RQmvh' })],
      }],
    }),
    makeActionCases({
      component: 'todoist.todoist_list_projects',
      connection: todoistConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { results: [{ id: 'p1', name: 'Inbox', color: 'charcoal', is_favorite: false }] })],
      }],
    }),
    makeActionCases({
      component: 'todoist.todoist_list_tasks',
      connection: todoistConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { projectId: 'p1' },
        answers: [jsonAns(200, { results: [{ id: 't1', content: 'Write docs', project_id: 'p1', priority: 1 }] })],
      }],
    }),

    // --- typeform (4) ---
    makePassthroughEntry('typeform.typeform_api_request', typeformConn),
    makeActionCases({
      component: 'typeform.typeform_get_form',
      connection: typeformConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { formId: 'f1' },
        answers: [jsonAns(200, { id: 'f1', title: 'NPS', fields: [], created_at: '2026-01-01T00:00:00Z', last_updated_at: '2026-01-01T00:00:00Z' })],
      }],
    }),
    makeActionCases({
      component: 'typeform.typeform_list_forms',
      connection: typeformConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10, page: 1 },
        answers: [jsonAns(200, { total_items: 1, page_count: 1, items: [{ id: 'f1', title: 'NPS', last_updated_at: '2026-01-01T00:00:00Z' }] })],
      }],
    }),
    makeActionCases({
      component: 'typeform.typeform_list_responses',
      connection: typeformConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { formId: 'f1', pageSize: 10 },
        answers: [jsonAns(200, { total_items: 1, page_count: 1, items: [{ response_id: 'r1', token: 'tok1', submitted_at: '2026-01-01T00:00:00Z', answers: [] }] })],
      }],
    }),

    // --- vercel (4) ---
    makePassthroughEntry('vercel.vercel_api_request', vercelConn),
    makeActionCases({
      component: 'vercel.vercel_get_deployment',
      connection: vercelConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { deploymentId: 'dpl_1' },
        answers: [jsonAns(200, { id: 'dpl_1', name: 'web', url: 'web.vercel.app', state: 'READY', createdAt: 1767225600000, ready: 1767225605000, target: 'production', meta: {} })],
      }],
    }),
    makeActionCases({
      component: 'vercel.vercel_list_deployments',
      connection: vercelConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { projectId: 'prj_1', limit: 10 },
        answers: [jsonAns(200, { deployments: [{ uid: 'dpl_1', name: 'web', url: 'web.vercel.app', state: 'READY', created: 1767225600000 }] })],
      }],
    }),
    makeActionCases({
      component: 'vercel.vercel_list_projects',
      connection: vercelConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { limit: 10 },
        answers: [jsonAns(200, { projects: [{ id: 'prj_1', name: 'web', framework: 'nextjs' }] })],
      }],
    }),

    // --- webflow (5) ---
    makePassthroughEntry('webflow.webflow_api_request', webflowConn),
    makeActionCases({
      component: 'webflow.webflow_get_site',
      connection: webflowConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { siteId: 'site1' },
        answers: [jsonAns(200, { id: 'site1', displayName: 'Acme', shortName: 'acme', previewUrl: 'https://acme.webflow.io', createdOn: '2026-01-01T00:00:00Z', lastPublished: null })],
      }],
    }),
    makeActionCases({
      component: 'webflow.webflow_list_collection_items',
      connection: webflowConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { collectionId: 'col1', limit: 10, offset: 0 },
        answers: [jsonAns(200, { items: [{ id: 'item1', fieldData: { name: 'Post 1' } }], pagination: { total: 1 } })],
      }],
    }),
    makeActionCases({
      component: 'webflow.webflow_list_collections',
      connection: webflowConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { siteId: 'site1' },
        answers: [jsonAns(200, { collections: [{ id: 'col1', displayName: 'Blog', slug: 'blog' }] })],
      }],
    }),
    makeActionCases({
      component: 'webflow.webflow_list_sites',
      connection: webflowConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { sites: [{ id: 'site1', displayName: 'Acme', shortName: 'acme' }] })],
      }],
    }),

    // --- wrike (5) ---
    makePassthroughEntry('wrike.wrike_api_request', wrikeConn),
    makeActionCases({
      component: 'wrike.wrike_create_task',
      connection: wrikeConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { folderId: 'IEAAAAAQKQAAAAB', title: 'Launch' },
        answers: [jsonAns(200, { kind: 'tasks', data: [{ id: 'IEAAAAAQKQAAAAB', title: 'Launch', status: 'Active', importance: 'Normal', createdDate: '2026-01-01T00:00:00Z', updatedDate: '2026-01-01T00:00:00Z' }] })],
      }],
    }),
    makeActionCases({
      component: 'wrike.wrike_list_folders',
      connection: wrikeConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { kind: 'folders', data: [{ id: 'f1', title: 'Root', childIds: [], scope: 'WsFolder' }] })],
      }],
    }),
    makeActionCases({
      component: 'wrike.wrike_list_projects',
      connection: wrikeConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { kind: 'folders', data: [{ id: 'p1', title: 'Proj', project: { status: 'Green' } }] })],
      }],
    }),
    makeActionCases({
      component: 'wrike.wrike_list_tasks',
      connection: wrikeConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageSize: 10 },
        answers: [jsonAns(200, { kind: 'tasks', data: [{ id: 't1', title: 'Task 1', status: 'Active' }], nextPageToken: 'tok2' })],
      }],
    }),
  ];

  return raw.map((spec) => withAutoCoverage(spec, runner, G2_COVERAGE_OVERRIDES[spec.component]));
}
