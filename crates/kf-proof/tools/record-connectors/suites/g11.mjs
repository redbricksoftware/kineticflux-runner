/**
 * Group G11 recording suite: 11 multi-header / query-param / path-token / OAuth1 REST vendors, 49 actions.
 *   algolia (4), copper (5), datadog (4), harvest (5), quickbase (5),
 *   adroll (5), jobvite (4), serpapi (4), zerobounce (4), telegram (4), trello (5).
 */
import { jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const G11_COVERAGE_OVERRIDES = {
  'algolia.algolia_save_objects': {
    values: { indexName: 'idx', objects: '[{"objectID":"1"}]' },
  },
  'copper.copper_create_person': {
    values: { companyId: '1' },
  },
  'copper.copper_list_companies': {
    values: { cursor: '1' },
    coverageOpts: { skipSpecialText: true },
  },
  'copper.copper_list_opportunities': {
    values: { cursor: '1' },
    coverageOpts: { skipSpecialText: true },
  },
  'copper.copper_list_people': {
    values: { cursor: '1' },
    coverageOpts: { skipSpecialText: true },
  },
  'datadog.datadog_post_metric': {
    values: { metric: 'app.hits', points: [{ timestamp: 1700000000, value: 1 }, { timestamp: 1700000060, value: 2 }] },
  },
  'harvest.harvest_create_time_entry': {
    values: { spentDate: '2026-01-01', projectId: 1, taskId: 1, hours: 1 },
  },
  'quickbase.quickbase_add_record': {
    values: { tableId: 'tbl_1', recordData: '[{"6":{"value":"a"}}]' },
  },
  'quickbase.quickbase_update_record': {
    values: { tableId: 'tbl_1', recordData: '[{"3":{"value":1},"6":{"value":"a"}}]' },
  },
  'telegram.telegram_send_photo': {
    values: { chatId: '42', photo: 'https://example.com/a.png' },
  },
};

export function buildSuite(runner) {
  process.env.ADROLL_CLIENT_ID = 'adroll_client_invented';
  const adrollConn = { authType: 'ADROLL_OAUTH2', creds: { advertisableEid: 'ADV1234567890ABCDEF', accessToken: 'adroll_invented' } };
  const algoliaConn = { authType: 'API_KEY', creds: { applicationId: 'B1G2H3K4J5', apiKey: 'alg_invented' } };
  const copperConn = { authType: 'API_KEY', creds: { apiKey: 'cop_invented', email: 'ada@example.com' } };
  const datadogConn = { authType: 'API_KEY', creds: { site: 'datadoghq.com', apiKey: 'dd_api_invented', appKey: 'dd_app_invented' } };
  const harvestConn = { authType: 'API_KEY', creds: { accessToken: 'hv_invented', accountId: '12345' } };
  const jobviteConn = { authType: 'API_KEY', creds: { apiKey: 'jv_key_invented', apiSecret: 'jv_sec_invented' } };
  const qbConn = { authType: 'API_KEY', creds: { userToken: 'qb_invented', realmHostname: 'acme.quickbase.com' } };
  const serpConn = { authType: 'API_KEY', creds: { apiKey: 'serp_invented' } };
  const tgConn = { authType: 'BOT_TOKEN', creds: { botToken: '123456:tg_invented' } };
  const trelloConn = { authType: 'API_KEY', creds: { apiKey: 'tr_key_invented', token: 'tr_tok_invented' } };
  const zbConn = { authType: 'API_KEY', creds: { apiKey: 'zb_invented' } };

  const raw = [
    // --- adroll (5) ---
    makePassthroughEntry('adroll.adroll_api_request', adrollConn),
    makeActionCases({
      component: 'adroll.adroll-get-advertisable',
      connection: adrollConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: {},
        answers: [jsonAns(200, { data: { results: [{ eid: 'ADV1234567890ABCDEF', name: 'Acme' }] } })],
      }],
    }),
    makeActionCases({
      component: 'adroll.adroll-list-advertisables',
      connection: adrollConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: { results: [{ eid: 'ADV1234567890ABCDEF', name: 'Acme' }] } })],
      }],
    }),
    makeActionCases({
      component: 'adroll.adroll-list-campaigns',
      connection: adrollConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: { results: [{ eid: 'CMP1', name: 'Launch' }] } })],
      }],
    }),
    makeActionCases({
      component: 'adroll.adroll-list-segments',
      connection: adrollConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: { items: [{ eid: 'SEG1', name: 'All Visitors' }] } })],
      }],
    }),

    // --- algolia (4) ---
    makePassthroughEntry('algolia.algolia_api_request', algoliaConn),
    makeActionCases({
      component: 'algolia.algolia_list_indices',
      connection: algoliaConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { items: [{ name: 'idx', entries: 10 }] })],
      }],
    }),
    makeActionCases({
      component: 'algolia.algolia_save_objects',
      connection: algoliaConn,
      ordinary: [{
        name: 'ordinary_save',
        inputs: { indexName: 'idx', objects: '[{"objectID":"1"}]' },
        answers: [jsonAns(200, { taskID: 1514562690001, objectIDs: ['1'] })],
      }],
    }),
    makeActionCases({
      component: 'algolia.algolia_search_index',
      connection: algoliaConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { indexName: 'idx', query: 'ada' },
        answers: [jsonAns(200, { hits: [{ objectID: '1', name: 'Ada' }], nbHits: 1 })],
      }],
    }),

    // --- copper (5) ---
    makePassthroughEntry('copper.copper_api_request', copperConn),
    makeActionCases({
      component: 'copper.copper_create_person',
      connection: copperConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { name: 'My Contact' },
        answers: [jsonAns(200, { id: 27140448, name: 'My Contact' })],
      }],
    }),
    makeActionCases({
      component: 'copper.copper_list_companies',
      connection: copperConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'Acme' }])],
      }],
    }),
    makeActionCases({
      component: 'copper.copper_list_opportunities',
      connection: copperConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'Deal' }])],
      }],
    }),
    makeActionCases({
      component: 'copper.copper_list_people',
      connection: copperConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 27140448, name: 'My Contact' }])],
      }],
    }),

    // --- datadog (4) ---
    makePassthroughEntry('datadog.datadog_api_request', datadogConn),
    makeActionCases({
      component: 'datadog.datadog_create_event',
      connection: datadogConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { title: 'Deploy', text: 'v1.0 deployed' },
        answers: [jsonAns(202, { event: { id: 1, id_str: '1', title: 'Deploy' }, status: 'ok' })],
      }],
    }),
    makeActionCases({
      component: 'datadog.datadog_list_monitors',
      connection: datadogConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, name: 'CPU High' }])],
      }],
    }),
    makeActionCases({
      component: 'datadog.datadog_post_metric',
      connection: datadogConn,
      ordinary: [{
        name: 'ordinary_post',
        inputs: { metric: 'app.hits', points: [{ timestamp: 1700000000, value: 1 }] },
        answers: [jsonAns(202, { errors: [] })],
      }],
    }),

    // --- harvest (5) ---
    makePassthroughEntry('harvest.harvest_api_request', harvestConn),
    makeActionCases({
      component: 'harvest.harvest_create_time_entry',
      connection: harvestConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { projectId: 1, taskId: 1, spentDate: '2026-01-01', hours: 1 },
        answers: [jsonAns(201, { id: 636718192, spent_date: '2026-01-01', hours: 1 })],
      }],
    }),
    makeActionCases({
      component: 'harvest.harvest_list_projects',
      connection: harvestConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { projects: [{ id: 1, name: 'Core' }], total_entries: 1 })],
      }],
    }),
    makeActionCases({
      component: 'harvest.harvest_list_tasks',
      connection: harvestConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { tasks: [{ id: 1, name: 'Dev' }], total_entries: 1 })],
      }],
    }),
    makeActionCases({
      component: 'harvest.harvest_list_time_entries',
      connection: harvestConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { time_entries: [{ id: 636718192 }], total_entries: 1 })],
      }],
    }),

    // --- jobvite (4) ---
    makePassthroughEntry('jobvite.jobvite_api_request', jobviteConn),
    makeActionCases({
      component: 'jobvite.jobvite_get_candidate',
      connection: jobviteConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { candidateId: 'cand_1' },
        answers: [jsonAns(200, { candidates: [{ eId: 'cand_1', firstName: 'Ada' }] })],
      }],
    }),
    makeActionCases({
      component: 'jobvite.jobvite_list_candidates',
      connection: jobviteConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { candidates: [{ eId: 'cand_1', firstName: 'Ada' }], total: 1 })],
      }],
    }),
    makeActionCases({
      component: 'jobvite.jobvite_list_requisitions',
      connection: jobviteConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { requisitions: [{ eId: 'req_1', title: 'Engineer' }], total: 1 })],
      }],
    }),

    // --- quickbase (5) ---
    makePassthroughEntry('quickbase.quickbase_api_request', qbConn),
    makeActionCases({
      component: 'quickbase.quickbase_add_record',
      connection: qbConn,
      ordinary: [{
        name: 'ordinary_add',
        inputs: { tableId: 'tbl_1', recordData: '[{"6":{"value":"a"}}]' },
        answers: [jsonAns(200, { data: [{ 3: { value: 1 } }], metadata: { createdRecordIds: [1], totalNumberOfRecordsProcessed: 1, unchangedRecordIds: [], updatedRecordIds: [] } })],
      }],
    }),
    makeActionCases({
      component: 'quickbase.quickbase_list_fields',
      connection: qbConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { tableId: 'tbl_1' },
        answers: [jsonAns(200, [{ id: 3, label: 'Record ID#' }])],
      }],
    }),
    makeActionCases({
      component: 'quickbase.quickbase_query_records',
      connection: qbConn,
      ordinary: [{
        name: 'ordinary_query',
        inputs: { tableId: 'tbl_1' },
        answers: [jsonAns(200, { data: [{ 3: { value: 1 } }], metadata: { totalRecords: 1, numRecords: 1 } })],
      }],
    }),
    makeActionCases({
      component: 'quickbase.quickbase_update_record',
      connection: qbConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { tableId: 'tbl_1', recordData: '[{"3":{"value":1},"6":{"value":"a"}}]' },
        answers: [jsonAns(200, { data: [{ 3: { value: 1 } }], metadata: { createdRecordIds: [], totalNumberOfRecordsProcessed: 1, unchangedRecordIds: [], updatedRecordIds: [1] } })],
      }],
    }),

    // --- serpapi (4) ---
    makePassthroughEntry('serpapi.serpapi_api_request', serpConn),
    makeActionCases({
      component: 'serpapi.serpapi_bing_search',
      connection: serpConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { q: 'kineticflux' },
        answers: [jsonAns(200, { search_metadata: { status: 'Success' }, organic_results: [{ title: 'Result', link: 'https://example.com' }] })],
      }],
    }),
    makeActionCases({
      component: 'serpapi.serpapi_google_maps',
      connection: serpConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { q: 'coffee' },
        answers: [jsonAns(200, { search_metadata: { status: 'Success' }, local_results: [{ title: 'Cafe' }] })],
      }],
    }),
    makeActionCases({
      component: 'serpapi.serpapi_google_search',
      connection: serpConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { q: 'kineticflux' },
        answers: [jsonAns(200, { search_metadata: { status: 'Success' }, organic_results: [{ title: 'Result', link: 'https://example.com' }] })],
      }],
    }),

    // --- telegram (4) ---
    makeActionCases({
      component: 'telegram.telegram_get_chat',
      connection: tgConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { chatId: '42' },
        answers: [jsonAns(200, { ok: true, result: { id: 42, type: 'private' } })],
      }],
    }),
    makeActionCases({
      component: 'telegram.telegram_get_updates',
      connection: tgConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: {},
        answers: [jsonAns(200, { ok: true, result: [{ update_id: 1 }] })],
      }],
    }),
    makeActionCases({
      component: 'telegram.telegram_send_message',
      connection: tgConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { chatId: '42', text: 'Hello' },
        answers: [jsonAns(200, { ok: true, result: { message_id: 0, date: 1, chat: { id: 42 } } })],
      }],
    }),
    makeActionCases({
      component: 'telegram.telegram_send_photo',
      connection: tgConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { chatId: '42', photo: 'https://example.com/a.png' },
        answers: [jsonAns(200, { ok: true, result: { message_id: 0, date: 1, chat: { id: 42 } } })],
      }],
    }),

    // --- trello (5) ---
    makePassthroughEntry('trello.trello_api_request', trelloConn),
    makeActionCases({
      component: 'trello.trello_create_card',
      connection: trelloConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { listId: 'list_1', name: 'Card 1' },
        answers: [jsonAns(200, { id: '5abbe4b7ddc1b351ef961414', name: 'Card 1', shortUrl: 'https://trello.com/c/1', dateLastActivity: 't' })],
      }],
    }),
    makeActionCases({
      component: 'trello.trello_get_card',
      connection: trelloConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { cardId: '5abbe4b7ddc1b351ef961414' },
        answers: [jsonAns(200, { id: '5abbe4b7ddc1b351ef961414', name: 'Card 1', desc: '', shortUrl: 'https://trello.com/c/1', idList: 'list_1', dateLastActivity: 't', due: '', closed: false })],
      }],
    }),
    makeActionCases({
      component: 'trello.trello_list_boards',
      connection: trelloConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'b1', name: 'Board 1', shortUrl: 'https://trello.com/b/1', closed: false }])],
      }],
    }),
    makeActionCases({
      component: 'trello.trello_list_lists',
      connection: trelloConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { boardId: 'b1' },
        answers: [jsonAns(200, [{ id: 'list_1', name: 'To Do', closed: false, pos: 1 }])],
      }],
    }),

    // --- zerobounce (4) ---
    makePassthroughEntry('zerobounce.zerobounce_api_request', zbConn),
    makeActionCases({
      component: 'zerobounce.zerobounce_get_api_usage',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { startDate: '2026-01-01', endDate: '2026-01-31' },
        answers: [jsonAns(200, { total: 10, start_date: '2026-01-01', end_date: '2026-01-31' })],
      }],
    }),
    makeActionCases({
      component: 'zerobounce.zerobounce_get_credits',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: {},
        answers: [jsonAns(200, { Credits: '100' })],
      }],
    }),
    makeActionCases({
      component: 'zerobounce.zerobounce_validate_email',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_validate',
        inputs: { email: 'ada@example.com' },
        answers: [jsonAns(200, { address: 'ada@example.com', status: 'valid' })],
      }],
    }),
  ];

  return raw.map((spec) => withAutoCoverage(spec, runner, G11_COVERAGE_OVERRIDES[spec.component]));
}
