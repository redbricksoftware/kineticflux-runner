/**
 * Group G9 recording suite: 18 Basic-auth REST vendors, 78 actions.
 *   aircall (5), amplitude (4), bamboohr (4), bitbucket (5),
 *   campaign-monitor (4), chartmogul (5), circleci (4), docparser (4),
 *   lever (5), mailgun (4), mixpanel (4), qualaroo (4), recurly (4),
 *   segment (4), shipstation (5), toggl (5), twilio (4), unbounce (4).
 */
import { jsonAns, makeActionCases, makePassthroughEntry, textAns, withAutoCoverage } from '../suite-helpers.mjs';

const G9_COVERAGE_OVERRIDES = {
  'amplitude.amplitude_get_user_activity': {
    coverageOpts: { skipSpecialText: true },
  },
  'amplitude.amplitude_track_event': {
    values: { eventProperties: '{"plan":"pro"}' },
  },
  'campaign-monitor.campaign_monitor_list_subscribers': {
    values: { cursor: '1' },
  },
  'mixpanel.mixpanel_engage_profile': {
    values: { properties: { $email: 'ada@example.com' } },
  },
  'segment.segment_group': {
    values: { traits: '{"plan":"pro"}' },
  },
  'segment.segment_identify_user': {
    values: { traits: '{"plan":"pro"}' },
  },
  'segment.segment_track_event': {
    values: { properties: '{"plan":"pro"}' },
  },
  'shipstation.shipstation_get_rates': {
    specialTextField: 'carrierCode',
  },
  'toggl.toggl_create_time_entry': {
    values: { workspaceId: '1', duration: 60, projectId: '10' },
  },
  'toggl.toggl_list_projects': {
    values: { workspaceId: '1' },
  },
};

export function buildSuite(runner) {
  const k = (apiKey) => ({ authType: 'API_KEY', creds: { apiKey } });
  const aircallConn = { authType: 'API_KEY', creds: { apiId: 'aircall_id_invented', apiToken: 'aircall_tok_invented' } };
  const amplitudeConn = { authType: 'API_KEY', creds: { apiKey: 'amp_key_invented', secretKey: 'amp_sec_invented', region: 'us' } };
  const bamboohrConn = { authType: 'API_KEY', creds: { subdomain: 'acme', apiKey: 'bhr_invented' } };
  const bitbucketConn = { authType: 'API_KEY', creds: { username: 'ada', appPassword: 'bb_app_invented' } };
  const cmConn = k('cm_invented');
  const chartmogulConn = k('chartmogul_invented');
  const circleciConn = { authType: 'API_KEY', creds: { apiToken: 'cci_invented' } };
  const docparserConn = k('dp_invented');
  const leverConn = k('lever_invented');
  const mailgunConn = { authType: 'API_KEY', creds: { apiKey: 'mg_invented', region: 'us' } };
  const mixpanelConn = { authType: 'API_KEY', creds: { username: 'mp_user_invented', secret: 'mp_sec_invented', projectId: '12345', projectToken: 'mp_proj_tok_invented', region: 'us' } };
  const qualarooConn = { authType: 'API_KEY', creds: { apiKey: 'qual_key_invented', userToken: 'qual_tok_invented' } };
  const recurlyConn = k('rec_invented');
  const segmentConn = { authType: 'API_KEY', creds: { writeKey: 'seg_write_invented', region: 'us' } };
  const shipstationConn = { authType: 'API_KEY', creds: { apiKey: 'ss_key_invented', apiSecret: 'ss_sec_invented' } };
  const togglConn = k('toggl_invented');
  const twilioConn = { authType: 'TWILIO', creds: { accountSid: 'AC' + '0'.repeat(32), authToken: 'tw_tok_invented' } };
  const unbounceConn = k('ub_invented');

  const raw = [
    // --- aircall (5) ---
    makePassthroughEntry('aircall.aircall_api_request', aircallConn),
    makeActionCases({
      component: 'aircall.aircall_create_contact',
      connection: aircallConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { firstName: 'Ada', lastName: 'Lovelace', phoneNumber: '+15551234567' },
        answers: [jsonAns(201, { contact: { id: 699, first_name: 'Ada', last_name: 'Lovelace' } })],
      }],
    }),
    makeActionCases({
      component: 'aircall.aircall_get_call',
      connection: aircallConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { callId: 101 },
        answers: [jsonAns(200, { call: { id: 101, direction: 'inbound' } })],
      }],
    }),
    makeActionCases({
      component: 'aircall.aircall_list_calls',
      connection: aircallConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { calls: [{ id: 101 }], meta: { total: 1 } })],
      }],
    }),
    makeActionCases({
      component: 'aircall.aircall_list_contacts',
      connection: aircallConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { contacts: [{ id: 699, first_name: 'Ada' }], meta: { total: 1 } })],
      }],
    }),

    // --- amplitude (4) ---
    makePassthroughEntry('amplitude.amplitude_api_request', amplitudeConn),
    makeActionCases({
      component: 'amplitude.amplitude_get_user_activity',
      connection: amplitudeConn,
      preAnswers: [jsonAns(200, { matches: [{ user_id: 'u_1', amplitude_id: '12345' }] })],
      ordinary: [{
        name: 'ordinary_get',
        inputs: { userId: 'u_1' },
        answers: [
          jsonAns(200, { matches: [{ user_id: 'u_1', amplitude_id: '12345' }] }),
          jsonAns(200, { events: [{ event_type: 'signup', event_time: '2026-01-01T00:00:00Z' }] }),
        ],
      }],
    }),
    makeActionCases({
      component: 'amplitude.amplitude_list_event_types',
      connection: amplitudeConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ event_type: 'signup', totals: 10 }] })],
      }],
    }),
    makeActionCases({
      component: 'amplitude.amplitude_track_event',
      connection: amplitudeConn,
      ordinary: [{
        name: 'ordinary_track',
        inputs: { userId: 'u_1', eventType: 'signup' },
        answers: [jsonAns(200, { code: 200, events_ingested: 1, payload_size_bytes: 50, server_upload_time: 1396381378123 })],
      }],
    }),

    // --- bamboohr (4) ---
    makePassthroughEntry('bamboohr.bamboohr_api_request', bamboohrConn),
    makeActionCases({
      component: 'bamboohr.bamboohr_get_employee',
      connection: bamboohrConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { employeeId: '42' },
        answers: [jsonAns(200, { id: '42', firstName: 'Ada', lastName: 'Lovelace' })],
      }],
    }),
    makeActionCases({
      component: 'bamboohr.bamboohr_list_employees',
      connection: bamboohrConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { employees: [{ id: '42', displayName: 'Ada Lovelace' }] })],
      }],
    }),
    makeActionCases({
      component: 'bamboohr.bamboohr_list_timeoff_requests',
      connection: bamboohrConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { start: '2026-01-01', end: '2026-01-31' },
        answers: [jsonAns(200, [{ id: '1', employeeId: '42', status: { status: 'approved' } }])],
      }],
    }),

    // --- bitbucket (5) ---
    makePassthroughEntry('bitbucket.bitbucket_api_request', bitbucketConn),
    makeActionCases({
      component: 'bitbucket.bitbucket_create_pull_request',
      connection: bitbucketConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { workspace: 'acme', repoSlug: 'web', title: 't', sourceBranch: 'feat' },
        answers: [jsonAns(201, { type: 'pullrequest', id: 108, title: 't' })],
      }],
    }),
    makeActionCases({
      component: 'bitbucket.bitbucket_get_repository',
      connection: bitbucketConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { workspace: 'acme', repoSlug: 'web' },
        answers: [jsonAns(200, { slug: 'web', full_name: 'acme/web' })],
      }],
    }),
    makeActionCases({
      component: 'bitbucket.bitbucket_list_pull_requests',
      connection: bitbucketConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { workspace: 'acme', repoSlug: 'web' },
        answers: [jsonAns(200, { values: [{ id: 108, title: 't' }] })],
      }],
    }),
    makeActionCases({
      component: 'bitbucket.bitbucket_list_repositories',
      connection: bitbucketConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { workspace: 'acme' },
        answers: [jsonAns(200, { values: [{ slug: 'web' }] })],
      }],
    }),

    // --- campaign-monitor (4) ---
    makePassthroughEntry('campaign-monitor.campaign_monitor_api_request', cmConn),
    makeActionCases({
      component: 'campaign-monitor.campaign_monitor_create_subscriber',
      connection: cmConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { listId: 'list_1', emailAddress: 'a@example.com', consentToTrack: 'Yes' },
        answers: [textAns(201, JSON.stringify('a@example.com'), 'application/json')],
      }],
    }),
    makeActionCases({
      component: 'campaign-monitor.campaign_monitor_list_campaigns',
      connection: cmConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { clientId: 'client_1' },
        answers: [jsonAns(200, { Results: [{ CampaignID: 'c1', Name: 'Welcome' }], TotalNumberOfRecords: 1, NumberOfPages: 1 })],
      }],
    }),
    makeActionCases({
      component: 'campaign-monitor.campaign_monitor_list_subscribers',
      connection: cmConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { listId: 'list_1' },
        answers: [jsonAns(200, { Results: [{ EmailAddress: 'a@example.com' }] })],
      }],
    }),

    // --- chartmogul (5) ---
    makePassthroughEntry('chartmogul.chartmogul_api_request', chartmogulConn),
    makeActionCases({
      component: 'chartmogul.chartmogul_get_customer',
      connection: chartmogulConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { customerUuid: 'cus_1' },
        answers: [jsonAns(200, { uuid: 'cus_1', name: 'Acme' })],
      }],
    }),
    makeActionCases({
      component: 'chartmogul.chartmogul_list_customers',
      connection: chartmogulConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { entries: [{ uuid: 'cus_1', name: 'Acme' }] })],
      }],
    }),
    makeActionCases({
      component: 'chartmogul.chartmogul_list_mrr',
      connection: chartmogulConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { startDate: '2026-01-01', endDate: '2026-01-31' },
        answers: [jsonAns(200, { entries: [{ date: '2026-01-01', mrr: 1000 }] })],
      }],
    }),
    makeActionCases({
      component: 'chartmogul.chartmogul_list_subscriptions',
      connection: chartmogulConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { customerUuid: 'cus_1' },
        answers: [jsonAns(200, { entries: [{ id: 'sub_1' }] })],
      }],
    }),

    // --- circleci (4) ---
    makePassthroughEntry('circleci.circleci_api_request', circleciConn),
    makeActionCases({
      component: 'circleci.circleci_get_pipeline',
      connection: circleciConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { pipelineId: 'pipe_1' },
        answers: [jsonAns(200, { id: 'pipe_1', state: 'created' })],
      }],
    }),
    makeActionCases({
      component: 'circleci.circleci_list_pipelines',
      connection: circleciConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { projectSlug: 'gh/acme/web' },
        answers: [jsonAns(200, { items: [{ id: 'pipe_1', state: 'created' }] })],
      }],
    }),
    makeActionCases({
      component: 'circleci.circleci_list_workflows',
      connection: circleciConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pipelineId: 'pipe_1' },
        answers: [jsonAns(200, { items: [{ id: 'wf_1', name: 'build', status: 'success' }] })],
      }],
    }),

    // --- docparser (4) ---
    makePassthroughEntry('docparser.docparser_api_request', docparserConn),
    makeActionCases({
      component: 'docparser.docparser_get_results',
      connection: docparserConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { parserId: 'parser_1' },
        answers: [jsonAns(200, [{ id: 'doc_1', file_name: 'a.pdf' }])],
      }],
    }),
    makeActionCases({
      component: 'docparser.docparser_list_parsers',
      connection: docparserConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'parser_1', label: 'Invoices' }])],
      }],
    }),
    makeActionCases({
      component: 'docparser.docparser_upload_document',
      connection: docparserConn,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { parserId: 'parser_1', documentUrl: 'https://example.com/a.pdf' },
        answers: [jsonAns(200, { id: '00000000000000000000000000000000', quota_used: 16, quota_left: 34, quota_refill: 't' })],
      }],
    }),

    // --- lever (5) ---
    makePassthroughEntry('lever.lever_api_request', leverConn),
    makeActionCases({
      component: 'lever.lever_create_note',
      connection: leverConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { opportunityId: 'opp_1', value: 'Good candidate' },
        answers: [jsonAns(201, { data: { noteId: '915a6cef-4f91-4f3d-b8ff-a49e1eae2c30' } })],
      }],
    }),
    makeActionCases({
      component: 'lever.lever_get_opportunity',
      connection: leverConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { opportunityId: 'opp_1' },
        answers: [jsonAns(200, { data: { id: 'opp_1', name: 'Ada' } })],
      }],
    }),
    makeActionCases({
      component: 'lever.lever_list_opportunities',
      connection: leverConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'opp_1', name: 'Ada' }], hasNext: false })],
      }],
    }),
    makeActionCases({
      component: 'lever.lever_list_postings',
      connection: leverConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'post_1', text: 'Engineer' }], hasNext: false })],
      }],
    }),

    // --- mailgun (4) ---
    makePassthroughEntry('mailgun.mailgun_api_request', mailgunConn),
    makeActionCases({
      component: 'mailgun.mailgun_list_domains',
      connection: mailgunConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { items: [{ name: 'mg.example.com' }] })],
      }],
    }),
    makeActionCases({
      component: 'mailgun.mailgun_list_events',
      connection: mailgunConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { domain: 'mg.example.com' },
        answers: [jsonAns(200, { items: [{ id: 'ev_1', event: 'delivered' }] })],
      }],
    }),
    makeActionCases({
      component: 'mailgun.mailgun_send_email',
      connection: mailgunConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { domain: 'mg.example.com', from: 'a@example.com', to: 'b@example.com', subject: 'Hi' },
        answers: [jsonAns(200, { id: '<20111114174239.25659.5817@samples.mailgun.org>', message: 'Queued. Thank you.' })],
      }],
    }),

    // --- mixpanel (4) ---
    makePassthroughEntry('mixpanel.mixpanel_api_request', mixpanelConn),
    makeActionCases({
      component: 'mixpanel.mixpanel_engage_profile',
      connection: mixpanelConn,
      ordinary: [{
        name: 'ordinary_engage',
        inputs: { distinctId: 'u_1', properties: { $email: 'ada@example.com' } },
        answers: [jsonAns(200, 1)],
      }],
    }),
    makeActionCases({
      component: 'mixpanel.mixpanel_export_events',
      connection: mixpanelConn,
      ordinary: [{
        name: 'ordinary_export',
        inputs: { fromDate: '2026-01-01', toDate: '2026-01-02' },
        answers: [textAns(200, '{"event":"signup","properties":{"distinct_id":"u_1"}}\n')],
      }],
    }),
    makeActionCases({
      component: 'mixpanel.mixpanel_track_event',
      connection: mixpanelConn,
      ordinary: [{
        name: 'ordinary_track',
        inputs: { event: 'signup', distinctId: 'u_1' },
        answers: [jsonAns(200, 1)],
      }],
    }),

    // --- qualaroo (4) ---
    makePassthroughEntry('qualaroo.qualaroo_api_request', qualarooConn),
    makeActionCases({
      component: 'qualaroo.qualaroo_get_survey',
      connection: qualarooConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { surveyId: '10' },
        answers: [jsonAns(200, { id: 10, name: 'NPS' })],
      }],
    }),
    makeActionCases({
      component: 'qualaroo.qualaroo_list_responses',
      connection: qualarooConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { surveyId: '10' },
        answers: [jsonAns(200, [{ id: 1, survey_id: 10 }])],
      }],
    }),
    makeActionCases({
      component: 'qualaroo.qualaroo_list_surveys',
      connection: qualarooConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 10, name: 'NPS' }])],
      }],
    }),

    // --- recurly (4) ---
    makePassthroughEntry('recurly.recurly_api_request', recurlyConn),
    makeActionCases({
      component: 'recurly.recurly_get_account',
      connection: recurlyConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { accountId: 'code-ada' },
        answers: [jsonAns(200, { id: 'acc_1', code: 'ada' })],
      }],
    }),
    makeActionCases({
      component: 'recurly.recurly_list_accounts',
      connection: recurlyConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'acc_1', code: 'ada' }] })],
      }],
    }),
    makeActionCases({
      component: 'recurly.recurly_list_subscriptions',
      connection: recurlyConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'sub_1', state: 'active' }] })],
      }],
    }),

    // --- segment (4) ---
    makePassthroughEntry('segment.segment_api_request', segmentConn),
    makeActionCases({
      component: 'segment.segment_group',
      connection: segmentConn,
      ordinary: [{
        name: 'ordinary_group',
        inputs: { userId: 'u_1', groupId: 'g_1' },
        answers: [jsonAns(200, { success: true })],
      }],
    }),
    makeActionCases({
      component: 'segment.segment_identify_user',
      connection: segmentConn,
      ordinary: [{
        name: 'ordinary_identify',
        inputs: { userId: 'u_1' },
        answers: [jsonAns(200, { success: true })],
      }],
    }),
    makeActionCases({
      component: 'segment.segment_track_event',
      connection: segmentConn,
      ordinary: [{
        name: 'ordinary_track',
        inputs: { userId: 'u_1', event: 'Signed Up' },
        answers: [jsonAns(200, { success: true })],
      }],
    }),

    // --- shipstation (5) ---
    makePassthroughEntry('shipstation.shipstation_api_request', shipstationConn),
    makeActionCases({
      component: 'shipstation.shipstation_get_order',
      connection: shipstationConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { orderId: '1001' },
        answers: [jsonAns(200, { orderId: 1001, orderNumber: 'ORD-1' })],
      }],
    }),
    makeActionCases({
      component: 'shipstation.shipstation_get_rates',
      connection: shipstationConn,
      ordinary: [{
        name: 'ordinary_rates',
        inputs: { carrierCode: 'stamps_com', fromPostalCode: '78701', toPostalCode: '94107', toCountry: 'US', weightValue: '16' },
        answers: [jsonAns(200, [{ serviceName: 'Priority', shipmentCost: 9.5 }])],
      }],
    }),
    makeActionCases({
      component: 'shipstation.shipstation_list_orders',
      connection: shipstationConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { orders: [{ orderId: 1001 }] })],
      }],
    }),
    makeActionCases({
      component: 'shipstation.shipstation_list_shipments',
      connection: shipstationConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { shipments: [{ shipmentId: 501 }] })],
      }],
    }),

    // --- toggl (5) ---
    makePassthroughEntry('toggl.toggl_api_request', togglConn),
    makeActionCases({
      component: 'toggl.toggl_create_time_entry',
      connection: togglConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { workspaceId: '1', description: 'Work', startTime: '2026-01-01T10:00:00Z', duration: 60 },
        answers: [jsonAns(200, { id: 436694100, workspace_id: 1, description: 'Work' })],
      }],
    }),
    makeActionCases({
      component: 'toggl.toggl_list_projects',
      connection: togglConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { workspaceId: '1' },
        answers: [jsonAns(200, [{ id: 10, name: 'Core' }])],
      }],
    }),
    makeActionCases({
      component: 'toggl.toggl_list_time_entries',
      connection: togglConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 436694100, description: 'Work' }])],
      }],
    }),
    makeActionCases({
      component: 'toggl.toggl_list_workspaces',
      connection: togglConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'Acme' }])],
      }],
    }),

    // --- twilio (4) ---
    makePassthroughEntry('twilio.twilio_api_request', twilioConn),
    makeActionCases({
      component: 'twilio.twilio_get_message',
      connection: twilioConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { messageSid: 'SM' + 'a'.repeat(32) },
        answers: [jsonAns(200, { sid: 'SM' + 'a'.repeat(32), status: 'delivered' })],
      }],
    }),
    makeActionCases({
      component: 'twilio.twilio_list_messages',
      connection: twilioConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { messages: [{ sid: 'SM' + 'a'.repeat(32) }] })],
      }],
    }),
    makeActionCases({
      component: 'twilio.twilio_send_sms',
      connection: twilioConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { to: '+15551234567', from: '+15557654321', body: 'Hello' },
        answers: [jsonAns(201, { sid: 'SM' + 'a'.repeat(32), status: 'queued', date_created: 't', error_code: null })],
      }],
    }),

    // --- unbounce (4) ---
    makePassthroughEntry('unbounce.unbounce_api_request', unbounceConn),
    makeActionCases({
      component: 'unbounce.unbounce_get_page',
      connection: unbounceConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { pageId: 'pg_1' },
        answers: [jsonAns(200, { id: 'pg_1', name: 'Landing' })],
      }],
    }),
    makeActionCases({
      component: 'unbounce.unbounce_list_leads',
      connection: unbounceConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { pageId: 'pg_1' },
        answers: [jsonAns(200, { leads: [{ id: 'lead_1' }] })],
      }],
    }),
    makeActionCases({
      component: 'unbounce.unbounce_list_pages',
      connection: unbounceConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { pages: [{ id: 'pg_1' }] })],
      }],
    }),
  ];

  return raw.map((spec) => withAutoCoverage(spec, runner, G9_COVERAGE_OVERRIDES[spec.component]));
}
