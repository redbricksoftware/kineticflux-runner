/**
 * Group G1 recording suite: all 20 connector webhook triggers (zero outbound HTTP).
 *
 * Every trigger has:
 *   - >= 1 `ordinary` case (must succeed in Node)
 *   - For all 12 `acceptsEvent` triggers: accepted + declined eventFilter cases
 *     (plus empty-selection case accepting everything)
 *   - `odd input` cases: empty/missing payload, malformed JSON, wrong types,
 *     and Reserved JavaScript keys (__proto__/constructor/prototype).
 */
const j = (obj) => JSON.stringify(obj);

const whatsappBody = (value) => ({
  object: 'whatsapp_business_account',
  entry: [{ id: '100', changes: [{ field: 'messages', value }] }],
});

const adpBody = (codeValue) => ({
  events: [{ eventNameCode: { codeValue }, data: { transform: { associateOID: 'G3ABC' } } }],
});

const RESERVED_KEYS_JSON =
  '{"__proto__":{"polluted":true},"constructor":{"prototype":{"bad":1}},"event":"test.event","type":"test.event","action":"created"}';

export function buildSuite() {
  return [
    {
      component: 'adp.adp_trigger',
      cases: [
        { name: 'ordinary_new_hire_accepted', kind: 'ordinary', inputs: j({ body: adpBody('worker.hire.eventNotify'), event_types: ['New Hire'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: adpBody('worker.rehire'), event_types: ['New Hire'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: adpBody('worker.birthDate.change'), event_types: [] }) },
        { name: 'ordinary_canvas_data_fallback', kind: 'ordinary', inputs: j({ data: j(adpBody('worker.hire.eventNotify')) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{bad json' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'airtable.airtable_webhook_trigger',
      cases: [
        { name: 'ordinary_body_object', kind: 'ordinary', inputs: j({ body: { base: { id: 'app123' }, webhook: { id: 'ach456' }, timestamp: '2026-01-01T00:00:00.000Z' }, endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ base: { id: 'app123' }, webhook: { id: 'ach456' }, timestamp: '2026-01-01T00:00:00.000Z' }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{oops' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'calendly.calendly_events_trigger',
      cases: [
        { name: 'ordinary_invitee_created_accepted', kind: 'ordinary', inputs: j({ body: { event: 'invitee.created', created_at: '2026-01-01T00:00:00Z', payload: { email: 'a@example.com', name: 'Ada' } }, eventTypes: ['invitee.created'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ event: 'invitee.created', created_at: '2026-01-01T00:00:00Z', payload: { email: 'a@example.com', name: 'Ada' } }) }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { event: 'invitee.canceled', payload: {} }, eventTypes: ['invitee.created'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { event: 'invitee.created', payload: {} }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'not-json' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'clickup.clickup_events_trigger',
      cases: [
        { name: 'ordinary_task_created_accepted', kind: 'ordinary', inputs: j({ body: { event: 'taskCreated', task_id: 't1', webhook_id: 'w1' }, eventTypes: ['taskCreated'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ event: 'taskCreated', task_id: 't1', webhook_id: 'w1' }) }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { event: 'taskDeleted', task_id: 't1' }, eventTypes: ['taskCreated'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { event: 'taskUpdated', task_id: 't1' }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'github.github_webhook_trigger',
      cases: [
        { name: 'ordinary_push', kind: 'ordinary', inputs: j({ data: j({ ref: 'refs/heads/main', repository: { full_name: 'org/repo' }, sender: { login: 'octo' } }), headers: { 'x-github-event': 'push' }, eventTypes: ['push'] }) },
        { name: 'ordinary_pull_request_opened', kind: 'ordinary', inputs: j({ data: j({ action: 'opened', repository: { full_name: 'org/repo' }, sender: { login: 'octo' } }), headers: { 'x-github-event': 'pull_request' } }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '<<<' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'gitlab.gitlab_webhook_trigger',
      cases: [
        { name: 'ordinary_push_accepted', kind: 'ordinary', inputs: j({ body: { object_kind: 'push', project: { id: 42, path_with_namespace: 'g/p' }, user_name: 'Ada' }, eventTypes: ['push'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ object_kind: 'push', project: { id: 42, path_with_namespace: 'g/p' }, user_name: 'Ada' }) }) },
        { name: 'ordinary_job_alias_build_accepted', kind: 'ordinary', inputs: j({ body: { object_kind: 'build', project_id: 42 }, eventTypes: ['job'] }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { object_kind: 'issue' }, eventTypes: ['push'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { object_kind: 'pipeline' }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'bad' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'hubspot.hubspot_events_trigger',
      cases: [
        { name: 'ordinary_batch_accepted', kind: 'ordinary', inputs: j({ body: [{ subscriptionType: 'contact.creation', objectId: 10 }, { subscriptionType: 'deal.creation', objectId: 20 }], eventTypes: ['deal.creation'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j([{ subscriptionType: 'contact.creation', objectId: 10 }]) }) },
        { name: 'ordinary_single_object_accepted', kind: 'ordinary', inputs: j({ body: { subscriptionType: 'deal.creation', objectId: 20 }, eventTypes: ['deal.creation'] }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: [{ subscriptionType: 'contact.creation' }], eventTypes: ['deal.creation'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: [{ subscriptionType: 'ticket.creation' }], eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '[invalid' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'intercom.intercom_events_trigger',
      cases: [
        { name: 'ordinary_topic_accepted', kind: 'ordinary', inputs: j({ body: { type: 'notification_event', topic: 'conversation.user.created', id: 'notif_1', data: { item: { id: 'c1' } } }, eventTypes: ['conversation.user.created'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ type: 'notification_event', topic: 'conversation.user.created', id: 'notif_1', data: { item: { id: 'c1' } } }) }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { topic: 'ping' }, eventTypes: ['conversation.user.created'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { topic: 'contact.created' }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{nope' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'jira.jira_webhook_trigger',
      cases: [
        { name: 'ordinary_issue_created', kind: 'ordinary', inputs: j({ body: { webhookEvent: 'jira:issue_created', issue: { id: '100', key: 'PRJ-1', fields: { summary: 'Fix bug' } }, user: { displayName: 'Ada' } } }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ webhookEvent: 'jira:issue_updated', issue: { key: 'PRJ-2' } }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'not json' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'linear.linear_webhook_trigger',
      cases: [
        { name: 'ordinary_issue_create', kind: 'ordinary', inputs: j({ body: { action: 'create', type: 'Issue', data: { id: 'iss-1', title: 'Hello' }, createdAt: '2026-01-01T00:00:00.000Z' } }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ action: 'update', type: 'Comment', data: { id: 'cmt-1' } }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{x' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'monday.monday_webhook_trigger',
      cases: [
        { name: 'ordinary_create_pulse_accepted', kind: 'ordinary', inputs: j({ body: { event: { type: 'create_pulse', boardId: 123, pulseId: 456, pulseName: 'Task' } }, eventTypes: ['create_pulse'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ event: { type: 'create_pulse', boardId: 123, pulseId: 456, pulseName: 'Task' } }) }) },
        { name: 'ordinary_status_column_accepted', kind: 'ordinary', inputs: j({ body: { event: { type: 'update_column_value', columnType: 'color', boardId: 123, pulseId: 456 } }, eventTypes: ['change_status_column_value'] }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { event: { type: 'delete_pulse' } }, eventTypes: ['create_pulse'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { event: { type: 'create_update' } }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'bad' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'notion.notion_webhook_trigger',
      cases: [
        { name: 'ordinary_page_created_accepted', kind: 'ordinary', inputs: j({ body: { id: 'evt-1', type: 'page.created', entity: { id: 'pg-1', type: 'page' }, timestamp: '2026-01-01T00:00:00.000Z' }, eventTypes: ['page.created'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ id: 'evt-1', type: 'page.created', entity: { id: 'pg-1', type: 'page' }, timestamp: '2026-01-01T00:00:00.000Z' }) }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { type: 'page.deleted', entity: {} }, eventTypes: ['page.created'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { type: 'comment.created', entity: {} }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{{' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'shopify.shopify_events_trigger',
      cases: [
        { name: 'ordinary_orders_create_accepted', kind: 'ordinary', inputs: j({ body: { id: 999, name: '#1001', total_price: '42.00' }, headers: { 'X-Shopify-Topic': 'orders/create', 'X-Shopify-Shop-Domain': 'acme.myshopify.com' }, eventTypes: ['orders/create'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ id: 999, name: '#1001', total_price: '42.00' }), headers: { 'X-Shopify-Topic': 'orders/create', 'X-Shopify-Shop-Domain': 'acme.myshopify.com' } }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { id: 999 }, headers: { 'X-Shopify-Topic': 'orders/paid' }, eventTypes: ['orders/create'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { id: 999 }, headers: { 'X-Shopify-Topic': 'customers/create' }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{bad', headers: { 'x-shopify-topic': 'orders/create' } }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON, headers: { 'x-shopify-topic': 'orders/create' } }) },
      ],
    },
    {
      component: 'slack.slack_chat_trigger',
      cases: [
        { name: 'ordinary_message', kind: 'ordinary', inputs: j({ data: j({ type: 'event_callback', team_id: 'T1', event: { type: 'message', channel: 'C1', user: 'U1', text: 'hello', ts: '1767225600.000100' } }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'broken' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'slack.slack_events_trigger',
      cases: [
        { name: 'ordinary_event_callback', kind: 'ordinary', inputs: j({ data: j({ type: 'event_callback', team_id: 'T1', event_id: 'Ev1', event_time: 1767225600, event: { type: 'app_mention', channel: 'C1', user: 'U1', text: '<@B1> hi', ts: '1767225600.000200' } }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '}{' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'stripe.stripe_events_trigger',
      cases: [
        { name: 'ordinary_invoice_paid_accepted', kind: 'ordinary', inputs: j({ body: { id: 'evt_1', type: 'invoice.paid', created: 1767225600, data: { object: { id: 'in_1', amount_paid: 1000 } } }, eventTypes: ['invoice.paid'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ id: 'evt_1', type: 'invoice.paid', created: 1767225600, data: { object: { id: 'in_1', amount_paid: 1000 } } }) }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { id: 'evt_2', type: 'charge.failed', data: { object: {} } }, eventTypes: ['invoice.paid'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { id: 'evt_3', type: 'customer.created', data: { object: {} } }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'bad' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'typeform.typeform_webhook_trigger',
      cases: [
        { name: 'ordinary_form_response', kind: 'ordinary', inputs: j({ body: { event_id: '01ABC', event_type: 'form_response', form_response: { form_id: 'f1', token: 'tok1', submitted_at: '2026-01-01T00:00:00Z', answers: [] } } }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ event_type: 'form_response', form_response: { form_id: 'f2', token: 'tok2', submitted_at: '2026-01-01T00:00:00Z' } }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'not-json' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'whatsapp.whatsapp_messages_trigger',
      cases: [
        { name: 'ordinary_message_text_accepted', kind: 'ordinary', inputs: j({ body: whatsappBody({ statuses: [{ status: 'read' }], messages: [{ id: 'wamid.1', type: 'text', from: '15550100', timestamp: '1767225600', text: { body: 'hi' } }] }), eventTypes: ['message.text'], endpoint: 'https://hooks.example.com/wh/1', verifyToken: 'invented-verify-token' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j(whatsappBody({ messages: [{ id: 'wamid.1', type: 'text', from: '15550100', timestamp: '1767225600', text: { body: 'hi' } }] })) }) },
        { name: 'ordinary_status_failed_accepted', kind: 'ordinary', inputs: j({ body: whatsappBody({ statuses: [{ id: 'wamid.2', status: 'failed' }] }), eventTypes: ['status.failed'] }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: whatsappBody({ statuses: [{ status: 'read' }] }), eventTypes: ['message.text'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: whatsappBody({ messages: [{ id: 'wamid.3', type: 'image', from: '15550100' }] }), eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{bad' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'zendesk.zendesk_events_trigger',
      cases: [
        { name: 'ordinary_ticket_created', kind: 'ordinary', inputs: j({ data: j({ type: 'zen:event-type:ticket.created', id: 'z1', detail: { id: '42', subject: 'Help' } }), eventTypes: ['zen:event-type:ticket.created'] }) },
        { name: 'ordinary_wrapped_raw_legacy', kind: 'ordinary', inputs: j({ data: j({ raw: { type: 'zen:event-type:ticket.status_changed', id: 'z2' } }) }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: 'not json' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
    {
      component: 'zoom.zoom_events_trigger',
      cases: [
        { name: 'ordinary_meeting_started_accepted', kind: 'ordinary', inputs: j({ body: { event: 'meeting.started', event_ts: 1767225600000, payload: { account_id: 'acc1', object: { id: '123', topic: 'Sync' } } }, eventTypes: ['meeting.started'], endpoint: 'https://hooks.example.com/wh/1' }) },
        { name: 'ordinary_canvas_data_string', kind: 'ordinary', inputs: j({ data: j({ event: 'meeting.started', event_ts: 1767225600000, payload: { account_id: 'acc1', object: { id: '123', topic: 'Sync' } } }) }) },
        { name: 'ordinary_url_validation_always_accepted', kind: 'ordinary', inputs: j({ body: { event: 'endpoint.url_validation', payload: { plainToken: 'abc' } }, eventTypes: ['meeting.started'] }) },
        { name: 'ordinary_filter_declined', kind: 'ordinary', inputs: j({ body: { event: 'meeting.ended', payload: {} }, eventTypes: ['meeting.started'] }) },
        { name: 'ordinary_empty_filter_accepts_all', kind: 'ordinary', inputs: j({ body: { event: 'recording.completed', payload: {} }, eventTypes: [] }) },
        { name: 'odd_malformed_json', kind: 'odd input', inputs: j({ data: '{bad' }) },
        { name: 'odd_empty_payload', kind: 'odd input', inputs: j({}) },
        { name: 'odd_reserved_keys', kind: 'odd input', inputs: j({ data: RESERVED_KEYS_JSON }) },
      ],
    },
  ];
}
