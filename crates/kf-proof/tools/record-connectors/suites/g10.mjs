/**
 * Group G10 recording suite: 18 custom-header / custom-prefix / Zoho REST vendors, 81 actions.
 *   activecampaign (4), bigcommerce (5), deepgram (3), elevenlabs (3), iterable (5),
 *   jumpcloud (5), orderful (4), ortto (5), pendo (4), pinecone (4), pipedrive (7),
 *   qdrant (4), qualtrics (4), smartrecruiters (5), treasuredata (4),
 *   zoho-books (5), zoho-crm (5), zoho-desk (5).
 */
import { binAns, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const G10_COVERAGE_OVERRIDES = {
  'bigcommerce.create_product': {
    values: { name: 'n', weight: '1', price: '1.00', type: 'physical' },
  },
  'pinecone.pinecone_query_vectors': {
    values: { indexName: 'idx', vector: [0.1, 0.2] },
    coverageOpts: { skipSpecialText: true },
  },
  'pinecone.pinecone_upsert_vectors': {
    values: {
      indexName: 'idx',
      vectors: [
        { id: 'v1', values: [0.1, 0.2] },
        { id: 'v2', values: [0.3, 0.4] },
      ],
    },
    coverageOpts: { skipSpecialText: true },
  },
  'pinecone.pinecone_api_request': {
    values: { dataPlaneHost: 'idx-1.svc.pinecone.io' },
  },
  'pipedrive.pipedrive_create_deal': {
    values: { value: '19.99' },
  },
  'pipedrive.pipedrive_list_pipelines': {
    coverageOpts: { skipSpecialText: true },
  },
  'pipedrive.pipedrive_search_persons': {
    specialTextField: 'term',
  },
  'pipedrive.pipedrive_update_deal': {
    extraOrdinary: [{
      name: 'ordinary_special_text_updates',
      inputs: { dealId: 1, updates: { title: 'Café 🚀 "a&b/c%20"\nline2' } },
      answers: [jsonAns(200, { success: true, data: { id: 1, title: 'Updated' } })],
    }],
    coverageOpts: { skipSpecialText: true },
  },
  'qdrant.qdrant_delete_vectors': {
    values: { collectionName: 'col', ids: ['1', '2'], filter: { must: [{ key: 'tag', match: { value: 'a' } }] } },
    skipAutoLists: true,
    extraOrdinary: [{
      name: 'ordinary_empty_ids_with_filter',
      inputs: { collectionName: 'col', ids: [], filter: { must: [{ key: 'tag', match: { value: 'a' } }] } },
      answers: [jsonAns(200, { status: 'ok', time: 0.002, result: { operation_id: 1, status: 'acknowledged' } })],
    }],
  },
  'qdrant.qdrant_query_vectors': {
    values: { collectionName: 'col', vector: [0.1, 0.2] },
  },
  'qdrant.qdrant_upsert_vectors': {
    values: {
      collectionName: 'col',
      points: [
        { id: '1', vector: [0.1, 0.2] },
        { id: '2', vector: [0.3, 0.4] },
      ],
    },
  },
  'zoho-crm.zoho_crm_create_record': {
    values: { module: 'Leads', data: '{"Last_Name":"Lovelace"}' },
  },
};

export function buildSuite(runner) {
  const k = (apiKey) => ({ authType: 'API_KEY', creds: { apiKey } });
  const acConn = { authType: 'API_KEY', creds: { accountUrl: 'https://acme.api-us1.com', apiKey: 'ac_invented' } };
  const bcConn = { authType: 'API_KEY', creds: { accessToken: 'bc_invented', storeHash: 'abc123' } };
  const dgConn = k('dg_invented');
  const elConn = k('el_invented');
  const iterConn = { authType: 'API_KEY', creds: { apiKey: 'iter_invented', region: 'us' } };
  const jcConn = k('jc_invented');
  const ordConn = k('ord_invented');
  const orttoConn = { authType: 'API_KEY', creds: { apiKey: 'ort_invented', apiHost: 'https://api.ap3api.com' } };
  const pendoConn = { authType: 'API_KEY', creds: { integrationKey: 'pendo_invented' } };
  const pcConn = k('pc_invented');
  const pdConn = { authType: 'API_KEY', creds: { apiKey: 'pd_invented' } };
  const qdConn = { authType: 'API_KEY', creds: { baseUrl: 'https://qdrant.example.com:6333', apiKey: 'qd_invented' } };
  const qualConn = { authType: 'API_KEY', creds: { apiToken: 'qual_invented', datacenterId: 'iad1' } };
  const srConn = k('sr_invented');
  const tdConn = { authType: 'API_KEY', creds: { apiKey: 'td_invented', region: 'us' } };
  const zbConn = { authType: 'API_KEY', creds: { accessToken: 'zb_invented', organizationId: '100', baseUrl: 'https://www.zohoapis.com', apiDomain: 'https://www.zohoapis.com' } };
  const zcConn = { authType: 'API_KEY', creds: { accessToken: 'zc_invented', apiDomain: 'https://www.zohoapis.com' } };
  const zdConn = { authType: 'API_KEY', creds: { accessToken: 'zd_invented', orgId: '200', baseUrl: 'https://desk.zoho.com/api/v1' } };

  const pineconeIndexAns = jsonAns(200, { name: 'idx', dimension: 2, metric: 'cosine', host: 'idx-1.svc.pinecone.io', status: { ready: true } });

  const raw = [
    // --- activecampaign (4) ---
    makePassthroughEntry('activecampaign.activecampaign_api_request', acConn),
    makeActionCases({
      component: 'activecampaign.activecampaign_create_contact',
      connection: acConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(201, { fieldValues: [], contact: { email: 'a@example.com', id: '113' } })],
      }],
    }),
    makeActionCases({
      component: 'activecampaign.activecampaign_list_contacts',
      connection: acConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { contacts: [{ id: '113', email: 'a@example.com' }], meta: { total: '1' } })],
      }],
    }),
    makeActionCases({
      component: 'activecampaign.activecampaign_update_contact',
      connection: acConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { contactId: '113' },
        answers: [jsonAns(200, { fieldValues: [], contact: { email: 'a@example.com', id: '113' } })],
      }],
    }),

    // --- bigcommerce (5) ---
    makePassthroughEntry('bigcommerce.bigcommerce_api_request', bcConn),
    makeActionCases({
      component: 'bigcommerce.create_product',
      connection: bcConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { name: 'n', weight: '1', price: '1.00', type: 'physical' },
        answers: [jsonAns(200, { data: { id: 174, name: 'n' }, meta: {} })],
      }],
    }),
    makeActionCases({
      component: 'bigcommerce.get_product',
      connection: bcConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { productId: 174 },
        answers: [jsonAns(200, { data: { id: 174, name: 'n' }, meta: {} })],
      }],
    }),
    makeActionCases({
      component: 'bigcommerce.list_orders',
      connection: bcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 1, status: 'Pending' }])],
      }],
    }),
    makeActionCases({
      component: 'bigcommerce.list_products',
      connection: bcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 174, name: 'n' }], meta: {} })],
      }],
    }),

    // --- deepgram (3) ---
    makePassthroughEntry('deepgram.deepgram_api_request', dgConn),
    makeActionCases({
      component: 'deepgram.deepgram_list_models',
      connection: dgConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { stt: [{ name: 'nova-2' }], tts: [] })],
      }],
    }),
    makeActionCases({
      component: 'deepgram.deepgram_transcribe_url',
      connection: dgConn,
      ordinary: [{
        name: 'ordinary_transcribe',
        inputs: { url: 'https://example.com/a.wav' },
        answers: [jsonAns(200, { results: { channels: [{ alternatives: [{ transcript: 'hi', confidence: 0.99 }] }] } })],
      }],
    }),

    // --- elevenlabs (3) ---
    makePassthroughEntry('elevenlabs.elevenlabs_api_request', elConn),
    makeActionCases({
      component: 'elevenlabs.elevenlabs_list_voices',
      connection: elConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { voices: [{ voice_id: 'v1', name: 'Rachel' }] })],
      }],
    }),
    makeActionCases({
      component: 'elevenlabs.elevenlabs_text_to_speech',
      connection: elConn,
      ordinary: [{
        name: 'ordinary_tts',
        inputs: { voiceId: 'v1', text: 'Hello' },
        answers: [binAns(200, Buffer.from('ID3sound'), 'audio/mpeg')],
      }],
    }),

    // --- iterable (5) ---
    makePassthroughEntry('iterable.iterable_api_request', iterConn),
    makeActionCases({
      component: 'iterable.iterable_list_campaigns',
      connection: iterConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { campaigns: [{ id: 1, name: 'Welcome' }] })],
      }],
    }),
    makeActionCases({
      component: 'iterable.iterable_list_lists',
      connection: iterConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { lists: [{ id: 1, name: 'News' }] })],
      }],
    }),
    makeActionCases({
      component: 'iterable.iterable_send_email',
      connection: iterConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { campaignId: 1, recipientEmail: 'a@example.com' },
        answers: [jsonAns(200, { msg: '', code: 'Success', params: null })],
      }],
    }),
    makeActionCases({
      component: 'iterable.iterable_upsert_user',
      connection: iterConn,
      ordinary: [{
        name: 'ordinary_upsert',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(200, { msg: '', code: 'Success', params: null })],
      }],
    }),

    // --- jumpcloud (5) ---
    makePassthroughEntry('jumpcloud.jumpcloud_api_request', jcConn),
    makeActionCases({
      component: 'jumpcloud.jumpcloud_create_user',
      connection: jcConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { username: 'ada', email: 'a@example.com' },
        answers: [jsonAns(200, { _id: '5f', username: 'ada', email: 'a@example.com' })],
      }],
    }),
    makeActionCases({
      component: 'jumpcloud.jumpcloud_get_user',
      connection: jcConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { userId: '5f' },
        answers: [jsonAns(200, { _id: '5f', username: 'ada', email: 'a@example.com' })],
      }],
    }),
    makeActionCases({
      component: 'jumpcloud.jumpcloud_list_user_groups',
      connection: jcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'g1', name: 'Admins' }])],
      }],
    }),
    makeActionCases({
      component: 'jumpcloud.jumpcloud_list_users',
      connection: jcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { results: [{ _id: '5f', username: 'ada' }], totalCount: 1 })],
      }],
    }),

    // --- orderful (4) ---
    makePassthroughEntry('orderful.orderful_api_request', ordConn),
    makeActionCases({
      component: 'orderful.orderful_get_transaction',
      connection: ordConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { transactionId: 'tx_1' },
        answers: [jsonAns(200, { id: 'tx_1', status: 'RECEIVED' })],
      }],
    }),
    makeActionCases({
      component: 'orderful.orderful_list_connections',
      connection: ordConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'c1' }] })],
      }],
    }),
    makeActionCases({
      component: 'orderful.orderful_list_transactions',
      connection: ordConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'tx_1' }] })],
      }],
    }),

    // --- ortto (5) ---
    makePassthroughEntry('ortto.ortto_api_request', orttoConn),
    makeActionCases({
      component: 'ortto.ortto_create_contact',
      connection: orttoConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(200, { people: [{ person_id: 'p1', status: 'created' }] })],
      }],
    }),
    makeActionCases({
      component: 'ortto.ortto_get_contact',
      connection: orttoConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { email: 'a@example.com' },
        answers: [jsonAns(200, { contacts: [{ id: 'p1', fields: { 'str::email': 'a@example.com' } }] })],
      }],
    }),
    makeActionCases({
      component: 'ortto.ortto_list_activities',
      connection: orttoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { personId: 'p1' },
        answers: [jsonAns(200, { activities: [{ id: 'act_1' }] })],
      }],
    }),
    makeActionCases({
      component: 'ortto.ortto_list_contacts',
      connection: orttoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { contacts: [{ id: 'p1' }] })],
      }],
    }),

    // --- pendo (4) ---
    makePassthroughEntry('pendo.pendo_api_request', pendoConn),
    makeActionCases({
      component: 'pendo.pendo_list_features',
      connection: pendoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'f1', name: 'Feature 1' }])],
      }],
    }),
    makeActionCases({
      component: 'pendo.pendo_list_guides',
      connection: pendoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'g1', name: 'Guide 1' }])],
      }],
    }),
    makeActionCases({
      component: 'pendo.pendo_list_pages',
      connection: pendoConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, [{ id: 'p1', name: 'Page 1' }])],
      }],
    }),

    // --- pinecone (4) ---
    makePassthroughEntry('pinecone.pinecone_api_request', pcConn),
    makeActionCases({
      component: 'pinecone.pinecone_list_indexes',
      connection: pcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { indexes: [{ name: 'idx', dimension: 2, metric: 'cosine', host: 'idx-1.svc.pinecone.io', status: { ready: true } }] })],
      }],
    }),
    makeActionCases({
      component: 'pinecone.pinecone_query_vectors',
      connection: pcConn,
      preAnswers: [pineconeIndexAns],
      ordinary: [{
        name: 'ordinary_query',
        inputs: { indexName: 'idx', vector: [0.1, 0.2] },
        answers: [pineconeIndexAns, jsonAns(200, { matches: [{ id: 'v1', score: 0.9 }], namespace: '' })],
      }],
    }),
    makeActionCases({
      component: 'pinecone.pinecone_upsert_vectors',
      connection: pcConn,
      preAnswers: [pineconeIndexAns],
      ordinary: [{
        name: 'ordinary_upsert',
        inputs: { indexName: 'idx', vectors: [{ id: 'v1', values: [0.1, 0.2] }] },
        answers: [pineconeIndexAns, jsonAns(200, { upsertedCount: 1 })],
      }],
    }),

    // --- pipedrive (7) ---
    makeActionCases({
      component: 'pipedrive.pipedrive_api_request',
      connection: pdConn,
      ordinary: [
        { name: 'ordinary_get_v1', inputs: { apiHost: 'v1', method: 'GET', path: '/items', queryParams: { q: 'Café 🚀 "a&b/c%20"\nline2' }, headers: { 'x-trace': '1' }, timeoutSeconds: 15 }, answers: [jsonAns(200, { success: true, data: { id: '1' } })] },
        { name: 'ordinary_post_v2', inputs: { apiHost: 'v2', method: 'POST', path: '/items', body: { name: 'Ada' } }, answers: [jsonAns(201, { success: true, data: { id: '2' } })] },
        { name: 'ordinary_put', inputs: { apiHost: 'v1', method: 'PUT', path: '/items/1', body: { name: 'Ada' } }, answers: [jsonAns(200, { success: true, data: { id: '1' } })] },
        { name: 'ordinary_patch', inputs: { apiHost: 'v2', method: 'PATCH', path: '/items/1', body: { name: 'Ada' } }, answers: [jsonAns(200, { success: true, data: { id: '1' } })] },
        { name: 'ordinary_delete', inputs: { apiHost: 'v1', method: 'DELETE', path: '/items/1', raiseOnStatus: false }, answers: [jsonAns(200, { success: true, data: { deleted: true } })] },
      ],
      odd: [{ name: 'odd_missing_path', inputs: { apiHost: 'v1', method: 'GET' } }],
      skipUnreadable: true,
    }),
    makeActionCases({
      component: 'pipedrive.pipedrive_add_activity',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_add',
        inputs: { subject: 'Call Ada' },
        answers: [jsonAns(201, { success: true, data: { id: 1, subject: 'Call Ada' } })],
      }],
    }),
    makeActionCases({
      component: 'pipedrive.pipedrive_create_deal',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { title: 'New Deal' },
        answers: [jsonAns(201, { success: true, data: { id: 1, title: 'New Deal' } })],
      }],
    }),
    makeActionCases({
      component: 'pipedrive.pipedrive_create_person',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { name: 'Ada' },
        answers: [jsonAns(201, { success: true, data: { id: 1, name: 'Ada' } })],
      }],
    }),
    makeActionCases({
      component: 'pipedrive.pipedrive_list_pipelines',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { success: true, data: [{ id: 1, name: 'Main' }] })],
      }],
    }),
    makeActionCases({
      component: 'pipedrive.pipedrive_search_persons',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { term: 'Ada' },
        answers: [jsonAns(200, { success: true, data: { items: [{ item: { id: 1, name: 'Ada' } }] } })],
      }],
    }),
    makeActionCases({
      component: 'pipedrive.pipedrive_update_deal',
      connection: pdConn,
      ordinary: [{
        name: 'ordinary_update',
        inputs: { dealId: 1, updates: { title: 'Updated' } },
        answers: [jsonAns(200, { success: true, data: { id: 1, title: 'Updated' } })],
      }],
    }),

    // --- qdrant (4) ---
    makePassthroughEntry('qdrant.qdrant_api_request', qdConn),
    makeActionCases({
      component: 'qdrant.qdrant_delete_vectors',
      connection: qdConn,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { collectionName: 'col', ids: ['1'] },
        answers: [jsonAns(200, { status: 'ok', time: 0.002, result: { operation_id: 1, status: 'acknowledged' } })],
      }],
    }),
    makeActionCases({
      component: 'qdrant.qdrant_query_vectors',
      connection: qdConn,
      ordinary: [{
        name: 'ordinary_query',
        inputs: { collectionName: 'col', vector: [0.1, 0.2] },
        answers: [jsonAns(200, { status: 'ok', time: 0.002, result: { points: [{ id: '1', score: 0.9 }] } })],
      }],
    }),
    makeActionCases({
      component: 'qdrant.qdrant_upsert_vectors',
      connection: qdConn,
      ordinary: [{
        name: 'ordinary_upsert',
        inputs: { collectionName: 'col', points: [{ id: '1', vector: [0.1, 0.2] }] },
        answers: [jsonAns(200, { status: 'ok', time: 0.002, result: { operation_id: 0, status: 'acknowledged' } })],
      }],
    }),

    // --- qualtrics (4) ---
    makePassthroughEntry('qualtrics.qualtrics_api_request', qualConn),
    makeActionCases({
      component: 'qualtrics.qualtrics_get_survey',
      connection: qualConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { surveyId: 'SV_1' },
        answers: [jsonAns(200, { result: { id: 'SV_1', name: 'Survey' }, meta: { httpStatus: '200 - OK' } })],
      }],
    }),
    makeActionCases({
      component: 'qualtrics.qualtrics_list_questions',
      connection: qualConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { surveyId: 'SV_1' },
        answers: [jsonAns(200, { result: { elements: [{ QuestionID: 'QID1' }] }, meta: { httpStatus: '200 - OK' } })],
      }],
    }),
    makeActionCases({
      component: 'qualtrics.qualtrics_list_surveys',
      connection: qualConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { result: { elements: [{ id: 'SV_1', name: 'Survey' }] }, meta: { httpStatus: '200 - OK' } })],
      }],
    }),

    // --- smartrecruiters (5) ---
    makePassthroughEntry('smartrecruiters.smartrecruiters_api_request', srConn),
    makeActionCases({
      component: 'smartrecruiters.smartrecruiters_create_candidate',
      connection: srConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { jobId: 'job_1', firstName: 'Ada', lastName: 'Lovelace', email: 'a@example.com' },
        answers: [jsonAns(201, { id: 'c1', firstName: 'Ada', lastName: 'Lovelace' })],
      }],
    }),
    makeActionCases({
      component: 'smartrecruiters.smartrecruiters_get_job',
      connection: srConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { jobId: 'job_1' },
        answers: [jsonAns(200, { id: 'job_1', title: 'Engineer' })],
      }],
    }),
    makeActionCases({
      component: 'smartrecruiters.smartrecruiters_list_candidates',
      connection: srConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { content: [{ id: 'c1' }], totalFound: 1 })],
      }],
    }),
    makeActionCases({
      component: 'smartrecruiters.smartrecruiters_list_jobs',
      connection: srConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { content: [{ id: 'job_1' }], totalFound: 1 })],
      }],
    }),

    // --- treasuredata (4) ---
    makePassthroughEntry('treasuredata.treasuredata_api_request', tdConn),
    makeActionCases({
      component: 'treasuredata.treasuredata_list_databases',
      connection: tdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { databases: [{ name: 'sample_datasets' }] })],
      }],
    }),
    makeActionCases({
      component: 'treasuredata.treasuredata_list_tables',
      connection: tdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { databaseName: 'sample_datasets' },
        answers: [jsonAns(200, { tables: [{ name: 'events' }] })],
      }],
    }),
    makeActionCases({
      component: 'treasuredata.treasuredata_run_query',
      connection: tdConn,
      ordinary: [{
        name: 'ordinary_run',
        inputs: { databaseName: 'sample_datasets', query: 'SELECT 1' },
        answers: [jsonAns(200, { job: '19', job_id: '19', database: 'sample_datasets' })],
      }],
    }),

    // --- zoho-books (5) ---
    makePassthroughEntry('zoho-books.zoho_books_api_request', zbConn),
    makeActionCases({
      component: 'zoho-books.zoho_books_get_invoice',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { invoiceId: 'inv_1' },
        answers: [jsonAns(200, { code: 0, message: 'success', invoice: { invoice_id: 'inv_1', status: 'sent' } })],
      }],
    }),
    makeActionCases({
      component: 'zoho-books.zoho_books_list_contacts',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { code: 0, message: 'success', contacts: [{ contact_id: 'c1' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoho-books.zoho_books_list_invoices',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { code: 0, message: 'success', invoices: [{ invoice_id: 'inv_1' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoho-books.zoho_books_list_items',
      connection: zbConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { code: 0, message: 'success', items: [{ item_id: 'i1' }] })],
      }],
    }),

    // --- zoho-crm (5) ---
    makePassthroughEntry('zoho-crm.zoho_crm_api_request', zcConn),
    makeActionCases({
      component: 'zoho-crm.zoho_crm_create_record',
      connection: zcConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { module: 'Leads', data: '{"Last_Name":"Lovelace"}' },
        answers: [jsonAns(201, { data: [{ code: 'SUCCESS', details: { id: '4150868000003194003' }, message: 'record added', status: 'success' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoho-crm.zoho_crm_get_record',
      connection: zcConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { module: 'Leads', recordId: '4150868000003194003' },
        answers: [jsonAns(200, { data: [{ id: '4150868000003194003', Last_Name: 'Lovelace' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoho-crm.zoho_crm_list_records',
      connection: zcConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { module: 'Leads' },
        answers: [jsonAns(200, { data: [{ id: '4150868000003194003', Last_Name: 'Lovelace' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoho-crm.zoho_crm_search_records',
      connection: zcConn,
      ordinary: [{
        name: 'ordinary_search',
        inputs: { module: 'Leads', criteria: '(Last_Name:equals:Lovelace)' },
        answers: [jsonAns(200, { data: [{ id: '4150868000003194003', Last_Name: 'Lovelace' }] })],
      }],
    }),

    // --- zoho-desk (5) ---
    makePassthroughEntry('zoho-desk.zoho_desk_api_request', zdConn),
    makeActionCases({
      component: 'zoho-desk.zoho_desk_create_ticket',
      connection: zdConn,
      ordinary: [{
        name: 'ordinary_create',
        inputs: { subject: 'Help', departmentId: 'dep_1', contactId: 'con_1' },
        answers: [jsonAns(200, { id: '1892000000042034', ticketNumber: '101', subject: 'Help' })],
      }],
    }),
    makeActionCases({
      component: 'zoho-desk.zoho_desk_get_ticket',
      connection: zdConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { ticketId: '1892000000042034' },
        answers: [jsonAns(200, { id: '1892000000042034', ticketNumber: '101', subject: 'Help' })],
      }],
    }),
    makeActionCases({
      component: 'zoho-desk.zoho_desk_list_contacts',
      connection: zdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: 'con_1' }] })],
      }],
    }),
    makeActionCases({
      component: 'zoho-desk.zoho_desk_list_tickets',
      connection: zdConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { data: [{ id: '1892000000042034' }] })],
      }],
    }),
  ];

  return raw.map((spec) => {
    const ov = G10_COVERAGE_OVERRIDES[spec.component];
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
