/**
 * Group G7 recording suite: 18 static-host Bearer REST vendors, 78 actions.
 *   bitly (4), clearbit (4), cohere (4), constantcontact (5), contentful (5),
 *   drift (4), eventbrite (4), formstack (4), front (4), greenhouse (5),
 *   helpscout (5), huggingface (4), hunter (4), launchdarkly (5), outreach (4),
 *   salesloft (5), surveymonkey (4), yotpo (4).
 */
import { SPECIAL_TEXT, jsonAns, makeActionCases, makePassthroughEntry, withAutoCoverage } from '../suite-helpers.mjs';

const G7_COVERAGE_OVERRIDES = {
  'cohere.cohere_embed': {
    values: { texts: '["a"]' },
    extraOrdinary: [{
      name: 'ordinary_special_text_json',
      inputs: { texts: JSON.stringify([SPECIAL_TEXT]) },
      answers: [jsonAns(200, { id: 'e1', embeddings: { float: [[0.1, 0.2]] }, meta: { billed_units: { input_tokens: 1 } } })],
    }],
    coverageOpts: { skipSpecialText: true },
  },
  'cohere.cohere_generate': {
    values: { temperature: '0.5' },
  },
  'cohere.cohere_rerank': { values: { documents: '["a"]' } },
  'huggingface.huggingface_embed': {
    values: { texts: '["a"]' },
    extraOrdinary: [{
      name: 'ordinary_special_text_json',
      inputs: { texts: JSON.stringify([SPECIAL_TEXT]), model: 'BAAI/bge-small-en' },
      answers: [jsonAns(200, [[0.1, 0.2]])],
    }],
    coverageOpts: { skipSpecialText: true },
  },
  'huggingface.huggingface_classify': { values: { candidateLabels: '["a"]' } },
  'huggingface.huggingface_generate': { values: { temperature: '0.5', topP: '0.9' } },
  'launchdarkly.launchdarkly_get_flag': { values: { environmentKey: 'production' } },
};

export function buildSuite(runner) {
  const k = (apiKey) => ({ authType: 'API_KEY', creds: { apiKey } });
  const t = (accessToken) => ({ authType: 'API_KEY', creds: { accessToken } });

  const bitlyConn = k('bitly_invented');
  const clearbitConn = k('cb_invented');
  const cohereConn = k('cohere_invented');
  const ccConn = k('cc_invented');
  const contentfulConn = { authType: 'API_KEY', creds: { accessToken: 'ctf_invented', spaceId: 'space1' } };
  const driftConn = t('drift_invented');
  const ebConn = t('eb_invented');
  const formstackConn = k('fs_invented');
  const frontConn = k('front_invented');
  const ghConn = t('gh_invented');
  const hsConn = t('hs_invented');
  const hfConn = k('hf_invented');
  const hunterConn = k('hunter_invented');
  const ldConn = k('ld_invented');
  const outreachConn = t('outreach_invented');
  const slConn = k('sl_invented');
  const smConn = t('sm_invented');
  const yotpoConn = { authType: 'API_KEY', creds: { accessToken: 'yotpo_invented', appKey: 'yotpo_app_invented' } };

  const raw = [
    // --- bitly (4) ---
    makePassthroughEntry('bitly.bitly_api_request', bitlyConn),
    makeActionCases({
      component: 'bitly.bitly_get_link',
      connection: bitlyConn,
      preAnswers: [jsonAns(200, { id: 'bit.ly/abc', link: 'https://bit.ly/abc', long_url: 'https://example.com' })],
      ordinary: [{
        name: 'ordinary_get',
        inputs: { bitlink: 'bit.ly/abc' },
        answers: [
          jsonAns(200, { id: 'bit.ly/abc', link: 'https://bit.ly/abc', long_url: 'https://example.com' }),
          jsonAns(200, { total_clicks: 5, link_clicks: [] }),
        ],
      }],
    }),
    makeActionCases({
      component: 'bitly.bitly_list_links',
      connection: bitlyConn,
      preAnswers: [jsonAns(200, { default_group_guid: 'Bg1' })],
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [
          jsonAns(200, { default_group_guid: 'Bg1' }),
          jsonAns(200, { links: [{ id: 'bit.ly/abc', link: 'https://bit.ly/abc', long_url: 'https://example.com' }] }),
        ],
      }],
    }),
    makeActionCases({
      component: 'bitly.bitly_shorten_url',
      connection: bitlyConn,
      ordinary: [{ name: 'ordinary_shorten', inputs: { longUrl: 'https://example.com' }, answers: [jsonAns(201, { link: 'https://bit.ly/abc', id: 'bit.ly/abc', long_url: 'https://example.com' })] }],
    }),

    // --- clearbit (4) ---
    makeActionCases({
      component: 'clearbit.clearbit_api_request',
      connection: clearbitConn,
      ordinary: [
        { name: 'ordinary_get_person', inputs: { apiHost: 'person', method: 'GET', path: '/items', queryParams: { q: 'Café 🚀 "a&b/c%20"\nline2' }, headers: { 'x-trace': '1' }, timeoutSeconds: 15 }, answers: [jsonAns(200, { id: '1' })] },
        { name: 'ordinary_post_company', inputs: { apiHost: 'company', method: 'POST', path: '/items', body: { name: 'Ada' } }, answers: [jsonAns(201, { id: '2' })] },
        { name: 'ordinary_put_prospector', inputs: { apiHost: 'prospector', method: 'PUT', path: '/items/1', body: { name: 'Ada' } }, answers: [jsonAns(200, { id: '1' })] },
        { name: 'ordinary_patch', inputs: { apiHost: 'person', method: 'PATCH', path: '/items/1', body: { name: 'Ada' } }, answers: [jsonAns(200, { id: '1' })] },
        { name: 'ordinary_delete', inputs: { apiHost: 'person', method: 'DELETE', path: '/items/1', raiseOnStatus: false }, answers: [jsonAns(200, { deleted: true })] },
      ],
      odd: [{ name: 'odd_missing_path', inputs: { apiHost: 'person', method: 'GET' } }],
      skipUnreadable: true,
    }),
    makeActionCases({
      component: 'clearbit.clearbit_enrich_company',
      connection: clearbitConn,
      ordinary: [{ name: 'ordinary_enrich', inputs: { domain: 'example.com' }, answers: [jsonAns(200, { id: 'c1', name: 'Example', domain: 'example.com' })] }],
    }),
    makeActionCases({
      component: 'clearbit.clearbit_enrich_person',
      connection: clearbitConn,
      ordinary: [{ name: 'ordinary_enrich', inputs: { email: 'ada@example.com' }, answers: [jsonAns(200, { id: 'p1', email: 'ada@example.com', name: { fullName: 'Ada' } })] }],
    }),
    makeActionCases({
      component: 'clearbit.clearbit_find_prospects',
      connection: clearbitConn,
      ordinary: [{ name: 'ordinary_find', inputs: { domain: 'example.com' }, answers: [jsonAns(200, { results: [{ id: 'pr1', email: 'ada@example.com' }], total: 1 })] }],
    }),

    // --- cohere (4) ---
    makePassthroughEntry('cohere.cohere_api_request', cohereConn),
    makeActionCases({
      component: 'cohere.cohere_embed',
      connection: cohereConn,
      ordinary: [{ name: 'ordinary_embed', inputs: { texts: '["hello"]' }, answers: [jsonAns(200, { id: 'e1', embeddings: { float: [[0.1, 0.2]] }, meta: { billed_units: { input_tokens: 1 } } })] }],
    }),
    makeActionCases({
      component: 'cohere.cohere_generate',
      connection: cohereConn,
      ordinary: [{ name: 'ordinary_gen', inputs: { message: 'Hi' }, answers: [jsonAns(200, { id: 'r1', message: { role: 'assistant', content: [{ type: 'text', text: 'Hello!' }] }, usage: { billed_units: { input_tokens: 1, output_tokens: 1 } } })] }],
    }),
    makeActionCases({
      component: 'cohere.cohere_rerank',
      connection: cohereConn,
      ordinary: [{ name: 'ordinary_rerank', inputs: { query: 'hi', documents: '["doc1"]' }, answers: [jsonAns(200, { id: 'rr1', results: [{ index: 0, relevance_score: 0.9 }] })] }],
    }),

    // --- constantcontact (5) ---
    makePassthroughEntry('constantcontact.constantcontact_api_request', ccConn),
    makeActionCases({
      component: 'constantcontact.constantcontact_create_contact',
      connection: ccConn,
      ordinary: [{ name: 'ordinary_create', inputs: { email: 'ada@example.com' }, answers: [jsonAns(201, { contact_id: 'd9dc542c-c935-11ef-b404-d347037f41dd', email_address: { address: 'ada@example.com' } })] }],
    }),
    makeActionCases({
      component: 'constantcontact.constantcontact_list_campaigns',
      connection: ccConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { campaigns: [{ campaign_id: 'cmp1', name: 'News' }] })] }],
    }),
    makeActionCases({
      component: 'constantcontact.constantcontact_list_contact_lists',
      connection: ccConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { lists: [{ list_id: 'lst1', name: 'General' }] })] }],
    }),
    makeActionCases({
      component: 'constantcontact.constantcontact_list_contacts',
      connection: ccConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { contacts: [{ contact_id: 'c1', email_address: { address: 'ada@example.com' } }] })] }],
    }),

    // --- contentful (5) ---
    makePassthroughEntry('contentful.contentful_api_request', contentfulConn),
    makeActionCases({
      component: 'contentful.contentful_get_entry',
      connection: contentfulConn,
      ordinary: [{ name: 'ordinary_get', inputs: { entryId: 'e1' }, answers: [jsonAns(200, { sys: { id: 'e1', type: 'Entry' }, fields: { title: 'Hi' } })] }],
    }),
    makeActionCases({
      component: 'contentful.contentful_list_content_types',
      connection: contentfulConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { items: [{ sys: { id: 'ct1' }, name: 'Post' }], total: 1 })] }],
    }),
    makeActionCases({
      component: 'contentful.contentful_list_entries',
      connection: contentfulConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { items: [{ sys: { id: 'e1' }, fields: {} }], total: 1 })] }],
    }),
    makeActionCases({
      component: 'contentful.contentful_search_entries',
      connection: contentfulConn,
      ordinary: [{ name: 'ordinary_search', inputs: { query: 'hello' }, answers: [jsonAns(200, { items: [{ sys: { id: 'e1' }, fields: {} }], total: 1 })] }],
    }),

    // --- drift (4) ---
    makePassthroughEntry('drift.drift_api_request', driftConn),
    makeActionCases({
      component: 'drift.drift_get_conversation',
      connection: driftConn,
      ordinary: [{ name: 'ordinary_get', inputs: { conversationId: '1' }, answers: [jsonAns(200, { data: { id: 1, status: 'open' } })] }],
    }),
    makeActionCases({
      component: 'drift.drift_list_contacts',
      connection: driftConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, attributes: { email: 'ada@example.com' } }] })] }],
    }),
    makeActionCases({
      component: 'drift.drift_list_conversations',
      connection: driftConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, status: 'open' }] })] }],
    }),

    // --- eventbrite (4) ---
    makePassthroughEntry('eventbrite.eventbrite_api_request', ebConn),
    makeActionCases({
      component: 'eventbrite.eventbrite_get_event',
      connection: ebConn,
      ordinary: [{ name: 'ordinary_get', inputs: { eventId: '1' }, answers: [jsonAns(200, { id: '1', name: { text: 'Conf' }, status: 'live' })] }],
    }),
    makeActionCases({
      component: 'eventbrite.eventbrite_list_attendees',
      connection: ebConn,
      ordinary: [{ name: 'ordinary_list', inputs: { eventId: '1' }, answers: [jsonAns(200, { attendees: [{ id: 'a1', profile: { email: 'ada@example.com' } }], pagination: { has_more_items: false } })] }],
    }),
    makeActionCases({
      component: 'eventbrite.eventbrite_list_events',
      connection: ebConn,
      ordinary: [{ name: 'ordinary_list', inputs: { organizationId: 'org1' }, answers: [jsonAns(200, { events: [{ id: '1', name: { text: 'Conf' } }], pagination: { has_more_items: false } })] }],
    }),

    // --- formstack (4) ---
    makePassthroughEntry('formstack.formstack_api_request', formstackConn),
    makeActionCases({
      component: 'formstack.formstack_get_form',
      connection: formstackConn,
      ordinary: [{ name: 'ordinary_get', inputs: { formId: '1' }, answers: [jsonAns(200, { id: '1', name: 'Contact', fields: [] })] }],
    }),
    makeActionCases({
      component: 'formstack.formstack_list_forms',
      connection: formstackConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { forms: [{ id: '1', name: 'Contact' }], total: 1 })] }],
    }),
    makeActionCases({
      component: 'formstack.formstack_list_submissions',
      connection: formstackConn,
      ordinary: [{ name: 'ordinary_list', inputs: { formId: '1' }, answers: [jsonAns(200, { submissions: [{ id: 's1' }], total: 1 })] }],
    }),

    // --- front (4) ---
    makePassthroughEntry('front.front_api_request', frontConn),
    makeActionCases({
      component: 'front.front_get_conversation',
      connection: frontConn,
      ordinary: [{ name: 'ordinary_get', inputs: { conversationId: 'cnv_1' }, answers: [jsonAns(200, { id: 'cnv_1', subject: 'Hi', status: 'open' })] }],
    }),
    makeActionCases({
      component: 'front.front_list_conversations',
      connection: frontConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { _results: [{ id: 'cnv_1', subject: 'Hi' }] })] }],
    }),
    makeActionCases({
      component: 'front.front_list_inboxes',
      connection: frontConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { _results: [{ id: 'inb_1', name: 'Support' }] })] }],
    }),

    // --- greenhouse (5) ---
    makePassthroughEntry('greenhouse.greenhouse_api_request', ghConn),
    makeActionCases({
      component: 'greenhouse.greenhouse_get_candidate',
      connection: ghConn,
      ordinary: [{ name: 'ordinary_get', inputs: { candidateId: 1 }, answers: [jsonAns(200, [{ id: 1, first_name: 'Ada', last_name: 'Lovelace' }])] }],
    }),
    makeActionCases({
      component: 'greenhouse.greenhouse_list_applications',
      connection: ghConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, [{ id: 1, candidate_id: 1, status: 'active' }])] }],
    }),
    makeActionCases({
      component: 'greenhouse.greenhouse_list_candidates',
      connection: ghConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, [{ id: 1, first_name: 'Ada', last_name: 'Lovelace' }])] }],
    }),
    makeActionCases({
      component: 'greenhouse.greenhouse_list_jobs',
      connection: ghConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, [{ id: 1, name: 'Engineer', status: 'open' }])] }],
    }),

    // --- helpscout (5) ---
    makePassthroughEntry('helpscout.helpscout_api_request', hsConn),
    makeActionCases({
      component: 'helpscout.helpscout_create_conversation',
      connection: hsConn,
      ordinary: [{ name: 'ordinary_create', inputs: { mailboxId: '1', subject: 'Help', customerEmail: 'ada@example.com', text: 'Need help' }, answers: [{ status: 201, headers: [['resource-id', '123'], ['location', 'https://api.helpscout.net/v2/conversations/123']], bodyBase64: '' }] }],
    }),
    makeActionCases({
      component: 'helpscout.helpscout_get_conversation',
      connection: hsConn,
      ordinary: [{ name: 'ordinary_get', inputs: { conversationId: '123' }, answers: [jsonAns(200, { id: 123, subject: 'Help', status: 'active' })] }],
    }),
    makeActionCases({
      component: 'helpscout.helpscout_list_conversations',
      connection: hsConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { _embedded: { conversations: [{ id: 123, subject: 'Help' }] } })] }],
    }),
    makeActionCases({
      component: 'helpscout.helpscout_list_customers',
      connection: hsConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { _embedded: { customers: [{ id: 1, firstName: 'Ada' }] } })] }],
    }),

    // --- huggingface (4) ---
    makePassthroughEntry('huggingface.huggingface_api_request', hfConn),
    makeActionCases({
      component: 'huggingface.huggingface_classify',
      connection: hfConn,
      ordinary: [{ name: 'ordinary_classify', inputs: { text: 'Great', candidateLabels: '["pos","neg"]', model: 'facebook/bart-large-mnli' }, answers: [jsonAns(200, [{ label: 'pos', score: 0.9 }, { label: 'neg', score: 0.1 }])] }],
    }),
    makeActionCases({
      component: 'huggingface.huggingface_embed',
      connection: hfConn,
      ordinary: [{ name: 'ordinary_embed', inputs: { texts: '["hi"]', model: 'BAAI/bge-small-en' }, answers: [jsonAns(200, [[0.1, 0.2]])] }],
    }),
    makeActionCases({
      component: 'huggingface.huggingface_generate',
      connection: hfConn,
      ordinary: [{ name: 'ordinary_gen', inputs: { prompt: 'Hi', model: 'meta-llama/Llama-3' }, answers: [jsonAns(200, { choices: [{ message: { content: 'Hello' } }] })] }],
    }),

    // --- hunter (4) ---
    makePassthroughEntry('hunter.hunter_api_request', hunterConn),
    makeActionCases({
      component: 'hunter.hunter_domain_search',
      connection: hunterConn,
      ordinary: [{ name: 'ordinary_search', inputs: { domain: 'example.com' }, answers: [jsonAns(200, { data: { domain: 'example.com', emails: [{ value: 'ada@example.com' }] } })] }],
    }),
    makeActionCases({
      component: 'hunter.hunter_email_finder',
      connection: hunterConn,
      ordinary: [{ name: 'ordinary_find', inputs: { domain: 'example.com', firstName: 'Ada', lastName: 'Lovelace' }, answers: [jsonAns(200, { data: { email: 'ada@example.com', score: 95 } })] }],
    }),
    makeActionCases({
      component: 'hunter.hunter_email_verifier',
      connection: hunterConn,
      ordinary: [{ name: 'ordinary_verify', inputs: { email: 'ada@example.com' }, answers: [jsonAns(200, { data: { email: 'ada@example.com', status: 'valid', score: 99 } })] }],
    }),

    // --- launchdarkly (5) ---
    makePassthroughEntry('launchdarkly.launchdarkly_api_request', ldConn),
    makeActionCases({
      component: 'launchdarkly.launchdarkly_get_flag',
      connection: ldConn,
      ordinary: [{ name: 'ordinary_get', inputs: { projectKey: 'proj', flagKey: 'flag-key' }, answers: [jsonAns(200, { key: 'flag-key', name: 'Flag', kind: 'boolean', environments: { production: { on: true } } })] }],
    }),
    makeActionCases({
      component: 'launchdarkly.launchdarkly_list_flags',
      connection: ldConn,
      ordinary: [{ name: 'ordinary_list', inputs: { projectKey: 'proj' }, answers: [jsonAns(200, { items: [{ key: 'flag-key', name: 'Flag' }], totalCount: 1 })] }],
    }),
    makeActionCases({
      component: 'launchdarkly.launchdarkly_list_projects',
      connection: ldConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { items: [{ key: 'proj', name: 'Main' }], totalCount: 1 })] }],
    }),
    makeActionCases({
      component: 'launchdarkly.launchdarkly_toggle_flag',
      connection: ldConn,
      ordinary: [{ name: 'ordinary_toggle', inputs: { projectKey: 'proj', flagKey: 'flag-key', environmentKey: 'production', enabled: true }, answers: [jsonAns(200, { name: 'n', kind: 'boolean', key: 'flag-key', _version: 1, environments: {} })] }],
    }),

    // --- outreach (4) ---
    makePassthroughEntry('outreach.outreach_api_request', outreachConn),
    makeActionCases({
      component: 'outreach.outreach_get_prospect',
      connection: outreachConn,
      ordinary: [{ name: 'ordinary_get', inputs: { prospectId: 1 }, answers: [jsonAns(200, { data: { id: 1, type: 'prospect', attributes: { firstName: 'Ada' } } })] }],
    }),
    makeActionCases({
      component: 'outreach.outreach_list_prospects',
      connection: outreachConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, type: 'prospect', attributes: { firstName: 'Ada' } }] })] }],
    }),
    makeActionCases({
      component: 'outreach.outreach_list_sequences',
      connection: outreachConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, type: 'sequence', attributes: { name: 'Intro' } }] })] }],
    }),

    // --- salesloft (5) ---
    makePassthroughEntry('salesloft.salesloft_api_request', slConn),
    makeActionCases({
      component: 'salesloft.salesloft_create_person',
      connection: slConn,
      ordinary: [{ name: 'ordinary_create', inputs: { email_address: 'ada@example.com' }, answers: [jsonAns(200, { data: { id: 1, email_address: 'ada@example.com' } })] }],
    }),
    makeActionCases({
      component: 'salesloft.salesloft_list_activities',
      connection: slConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, type: 'email' }] })] }],
    }),
    makeActionCases({
      component: 'salesloft.salesloft_list_cadences',
      connection: slConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, name: 'Outbound' }] })] }],
    }),
    makeActionCases({
      component: 'salesloft.salesloft_list_people',
      connection: slConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: 1, email_address: 'ada@example.com' }] })] }],
    }),

    // --- surveymonkey (4) ---
    makePassthroughEntry('surveymonkey.surveymonkey_api_request', smConn),
    makeActionCases({
      component: 'surveymonkey.surveymonkey_get_survey_details',
      connection: smConn,
      ordinary: [{ name: 'ordinary_get', inputs: { surveyId: '1' }, answers: [jsonAns(200, { id: '1', title: 'NPS', pages: [] })] }],
    }),
    makeActionCases({
      component: 'surveymonkey.surveymonkey_list_responses',
      connection: smConn,
      ordinary: [{ name: 'ordinary_list', inputs: { surveyId: '1' }, answers: [jsonAns(200, { data: [{ id: 'r1' }], total: 1 })] }],
    }),
    makeActionCases({
      component: 'surveymonkey.surveymonkey_list_surveys',
      connection: smConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { data: [{ id: '1', title: 'NPS' }], total: 1 })] }],
    }),

    // --- yotpo (4) ---
    makePassthroughEntry('yotpo.yotpo_api_request', yotpoConn),
    makeActionCases({
      component: 'yotpo.yotpo_create_review',
      connection: yotpoConn,
      ordinary: [{ name: 'ordinary_create', inputs: { sku: 'SKU1', productTitle: 'Mug', displayName: 'Ada', email: 'ada@example.com', reviewContent: 'Nice', reviewTitle: 'Great', reviewScore: 5 }, answers: [jsonAns(200, { code: 200, message: 'ok', image_upload_token: 't' })] }],
    }),
    makeActionCases({
      component: 'yotpo.yotpo_get_product_reviews',
      connection: yotpoConn,
      ordinary: [{ name: 'ordinary_get', inputs: { productId: 'SKU1' }, answers: [jsonAns(200, { response: { reviews: [{ id: 1, title: 'Great', score: 5 }] } })] }],
    }),
    makeActionCases({
      component: 'yotpo.yotpo_list_reviews',
      connection: yotpoConn,
      ordinary: [{ name: 'ordinary_list', inputs: {}, answers: [jsonAns(200, { reviews: [{ id: 1, title: 'Great', score: 5 }], total_reviews: 1 })] }],
    }),
  ];

  return raw.map((spec) => {
    const ov = G7_COVERAGE_OVERRIDES[spec.component];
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
