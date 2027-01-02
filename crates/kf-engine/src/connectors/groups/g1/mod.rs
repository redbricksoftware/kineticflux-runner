//! Group G1: all 20 connector webhook trigger vertices (zero outbound HTTP).
//!
//! Each trigger mirrors its Node implementation under `runner/src/connectors/*/*.trigger.ts`
//! and uses `connectors::event_filters` + `connectors::object_access::parse_json_safe`
//! (which strips `__proto__`, `constructor`, and `prototype` keys).
//!
//! Note: `ctx.raw_inputs` is consulted for `body` and `headers` because the webhook ingress
//! seeds those fields at runtime even when a trigger's canvas A11 schema strips unknown keys.

use serde_json::{json, Map, Value};

use crate::connectors::event_filters::{
    adp_accepts_event, adp_extract_event_id, event_filter_for, friendly_name_for_adp_id,
    gitlab_event_kinds, hubspot_event_type, is_monday_status_change, MONDAY_STATUS_CHANGED,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{as_array, as_record, prop, str_val};
use crate::connectors::registry::{
    BoxConnectorFuture, ConnectorContext, ConnectorKind, ConnectorRunner, ConnectorStepEntry,
    RepeatSafetyRule,
};
use crate::repeat_safety::RepeatSafety;

const ZENDESK_SUPPORTED_EVENT_TYPES: &[&str] = &[
    "ticket.created",
    "ticket.comment_added",
    "ticket.status_changed",
    "ticket.agent_assignment_changed",
    "ticket.attachment_linked_to_comment",
    "ticket.attachment_redacted_from_comment",
    "ticket.brand_changed",
    "ticket.comment_made_private",
    "ticket.comment_redacted",
    "ticket.csat_received",
    "ticket.csat_requested",
    "ticket.custom_field_changed",
    "ticket.custom_status_changed",
    "ticket.description_changed",
    "ticket.email_ccs_changed",
    "ticket.external_id_changed",
    "ticket.followers_changed",
    "ticket.form_changed",
    "ticket.group_assignment_changed",
    "ticket.marked_as_spam",
    "ticket.merged",
    "ticket.next_sla_breach_changed",
    "ticket.ola_policy_changed",
    "ticket.organization_changed",
    "ticket.permanently_deleted",
    "ticket.priority_changed",
    "ticket.problem_link_changed",
    "ticket.requester_changed",
    "ticket.schedule_changed",
    "ticket.sla_policy_changed",
    "ticket.soft_deleted",
    "ticket.subject_changed",
    "ticket.submitter_changed",
    "ticket.tags_changed",
    "ticket.task_due_at_changed",
    "ticket.type_changed",
    "ticket.undeleted",
];

fn js_iso_from_ms(ms: f64) -> String {
    if !ms.is_finite() {
        return String::new();
    }
    let truncated = ms.trunc() as i64;
    chrono::DateTime::from_timestamp_millis(truncated)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default()
}

fn js_iso_from_secs_value(v: Option<&Value>) -> String {
    match v {
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|f| f.is_finite())
            .map(|f| js_iso_from_ms(f * 1000.0))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn js_iso_from_ms_value(v: Option<&Value>) -> String {
    match v {
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|f| f.is_finite())
            .map(js_iso_from_ms)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn js_string_of_num(n: &serde_json::Number) -> String {
    if let Some(f) = n.as_f64() {
        crate::hash::format_js_number(f)
    } else {
        n.to_string()
    }
}

fn is_truthy_raw(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// Prefer `body` (from `inputs` or `raw_inputs`), falling back to `data`.
fn raw_body_or_data<'a>(ctx: &'a ConnectorContext<'_>) -> Option<&'a Value> {
    ctx.inputs
        .get("body")
        .or_else(|| ctx.raw_inputs.get("body"))
        .filter(|v| !v.is_null())
        .or_else(|| ctx.inputs.get("data").filter(|v| !v.is_null()))
        .or_else(|| ctx.raw_inputs.get("data").filter(|v| !v.is_null()))
}

fn raw_data_only<'a>(ctx: &'a ConnectorContext<'_>) -> Option<&'a Value> {
    ctx.inputs
        .get("data")
        .or_else(|| ctx.raw_inputs.get("data"))
        .filter(|v| !v.is_null())
}

fn selected_strings(ctx: &ConnectorContext<'_>, key: &str) -> Vec<String> {
    ctx.inputs
        .get(key)
        .or_else(|| ctx.raw_inputs.get(key))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn header_ci(ctx: &ConnectorContext<'_>, name: &str) -> String {
    let Some(hdrs) = ctx
        .inputs
        .get("headers")
        .or_else(|| ctx.raw_inputs.get("headers"))
        .and_then(Value::as_object)
    else {
        return String::new();
    };
    if let Some(Value::String(s)) = hdrs.get(name) {
        return s.clone();
    }
    for (k, v) in hdrs {
        if k.eq_ignore_ascii_case(name) {
            if let Some(s) = v.as_str() {
                return s.to_string();
            }
        }
    }
    String::new()
}

enum ParsedPayload {
    Missing,
    BadJson,
    NonObject(Value),
    ObjectOrArray(Value),
}

fn parse_raw_payload(raw: Option<&Value>, treat_empty_string_as_missing: bool) -> ParsedPayload {
    let Some(val) = raw else {
        return ParsedPayload::Missing;
    };
    if treat_empty_string_as_missing {
        if val.as_str() == Some("") {
            return ParsedPayload::Missing;
        }
    } else if !is_truthy_raw(Some(val)) {
        return ParsedPayload::Missing;
    }
    let parsed = match val {
        Value::String(s) => match crate::raw_json::parse_json_slice_js(s.as_bytes()) {
            Ok(v) => v,
            Err(_) => return ParsedPayload::BadJson,
        },
        other => other.clone(),
    };
    if parsed.is_object() || parsed.is_array() {
        ParsedPayload::ObjectOrArray(parsed)
    } else {
        ParsedPayload::NonObject(parsed)
    }
}

fn trigger_entry(
    component_id: &'static str,
    version: u64,
    f: for<'a> fn(&'a ConnectorContext<'a>) -> BoxConnectorFuture<'a>,
) -> ConnectorStepEntry {
    ConnectorStepEntry {
        component_id,
        version,
        kind: ConnectorKind::Trigger,
        repeat_safety: RepeatSafetyRule::Static(RepeatSafety::ReadOnly),
        event_filter: event_filter_for(component_id),
        runner: ConnectorRunner::Native(f),
    }
}

fn sync_ok<F>(f: F) -> BoxConnectorFuture<'static>
where
    F: FnOnce() -> Value + Send + 'static,
{
    Box::pin(async move { Ok::<Value, ConnectorError>(f()) })
}

// 1. adp.adp_trigger (v5)
fn run_adp<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let res = (|| {
        let payload = match parse_raw_payload(raw_body_or_data(ctx), false) {
            ParsedPayload::ObjectOrArray(v) => v,
            _ => return json!({ "output_data": {} }),
        };
        let adp_event_id = adp_extract_event_id(&payload);
        let settings = json!({
            "event_types": ctx.inputs.get("event_types").or_else(|| ctx.raw_inputs.get("event_types")).cloned().unwrap_or_else(|| json!([])),
        });
        let args = crate::components::triggers::EventFilterArgs {
            settings: &settings,
            raw: &payload,
            headers: std::collections::BTreeMap::new(),
        };
        if !adp_accepts_event(&args) {
            return json!({ "output_data": {} });
        }
        let ev = crate::connectors::event_filters::adp_first_event(&payload);
        let data = as_record(prop(ev, "data").unwrap_or(&Value::Null));
        let context = as_record(data.get("eventContext").unwrap_or(&Value::Null));
        let mut worker = Map::new();
        if let Some(Value::String(oid)) = context.get("associateOID") {
            worker.insert("associateOID".to_string(), Value::String(oid.clone()));
        }
        for src in [
            context.get("worker"),
            data.get("transform").and_then(|t| prop(t, "worker")),
            data.get("output").and_then(|o| prop(o, "worker")),
        ] {
            if let Some(Value::Object(m)) = src {
                for (k, v) in m {
                    worker.insert(k.clone(), v.clone());
                }
            }
        }
        let effective_date = prop(ev, "effectiveDateTime")
            .and_then(Value::as_str)
            .or_else(|| {
                data.get("transform")
                    .and_then(|t| prop(t, "effectiveDateTime"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("")
            .to_string();
        let event_type = friendly_name_for_adp_id(&adp_event_id)
            .map(str::to_string)
            .unwrap_or_else(|| adp_event_id.clone());
        json!({
            "output_data": {
                "event_type": event_type,
                "event_id": adp_event_id,
                "worker": Value::Object(worker),
                "effective_date": effective_date,
                "raw_payload": payload,
            }
        })
    })();
    sync_ok(move || res)
}

// 2. airtable.airtable_webhook_trigger (v1)
fn run_airtable<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "baseId": "", "webhookId": "", "timestamp": "", "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let r = as_record(&payload);
            let base = as_record(r.get("base").unwrap_or(&Value::Null));
            let webhook = as_record(r.get("webhook").unwrap_or(&Value::Null));
            json!({
                "eventType": "ping",
                "baseId": str_val(base.get("id"), ""),
                "webhookId": str_val(webhook.get("id"), ""),
                "timestamp": str_val(r.get("timestamp"), ""),
                "raw": payload,
            })
        }
    };
    sync_ok(move || res)
}

// 3. calendly.calendly_events_trigger (v2)
fn run_calendly<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "inviteeName": "", "inviteeEmail": "", "inviteeUri": "", "scheduledEventUri": "", "status": "", "occurredAt": "", "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let env = as_record(&payload);
            let inner = as_record(env.get("payload").unwrap_or(&Value::Null));
            let event_type = str_val(env.get("event"), "");
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &event_type) {
                empty(json!({}))
            } else {
                let sched_uri = {
                    let s = str_val(inner.get("event"), "");
                    if !s.is_empty() {
                        s
                    } else {
                        str_val(prop(inner.get("scheduled_event").unwrap_or(&Value::Null), "uri"), "")
                    }
                };
                let occurred = {
                    let s = str_val(env.get("created_at"), "");
                    if !s.is_empty() { s } else { str_val(inner.get("created_at"), "") }
                };
                json!({
                    "eventType": event_type,
                    "inviteeName": str_val(inner.get("name"), ""),
                    "inviteeEmail": str_val(inner.get("email"), ""),
                    "inviteeUri": str_val(inner.get("uri"), ""),
                    "scheduledEventUri": sched_uri,
                    "status": str_val(inner.get("status"), ""),
                    "occurredAt": occurred,
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 4. clickup.clickup_events_trigger (v2)
fn run_clickup<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "webhookId": "", "taskId": "", "listId": "", "folderId": "", "spaceId": "", "historyItems": [], "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let ev = as_record(&payload);
            let event_type = str_val(ev.get("event"), "");
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &event_type) {
                empty(json!({}))
            } else {
                json!({
                    "eventType": event_type,
                    "webhookId": str_val(ev.get("webhook_id"), ""),
                    "taskId": str_val(ev.get("task_id"), ""),
                    "listId": str_val(ev.get("list_id"), ""),
                    "folderId": str_val(ev.get("folder_id"), ""),
                    "spaceId": str_val(ev.get("space_id"), ""),
                    "historyItems": Value::Array(as_array(ev.get("history_items").unwrap_or(&Value::Null)).to_vec()),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 5. github.github_webhook_trigger (v3)
fn run_github<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "action": null, "repository": null, "sender": null, "raw": raw });
    let raw_in = raw_data_only(ctx);
    let res = match parse_raw_payload(raw_in, false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let (event_type, raw_body) = if let Some(obj) = payload.as_object() {
                let mut rest = obj.clone();
                let et = rest
                    .remove("eventType")
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default();
                let is_output = !et.is_empty()
                    && rest.get("raw").is_some_and(Value::is_object);
                let body = if is_output {
                    rest.remove("raw").unwrap_or_else(|| json!({}))
                } else {
                    Value::Object(rest)
                };
                (et, body)
            } else {
                (String::new(), json!({}))
            };
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &event_type) {
                empty(json!({}))
            } else {
                let r = as_record(&raw_body);
                let action = r.get("action").and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null);
                let repository = r.get("repository").and_then(|v| prop(v, "full_name")).and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null);
                let sender = r.get("sender").and_then(|v| prop(v, "login")).and_then(Value::as_str).map(|s| Value::String(s.to_string())).unwrap_or(Value::Null);
                json!({
                    "eventType": event_type,
                    "action": action,
                    "repository": repository,
                    "sender": sender,
                    "raw": raw_body,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 6. gitlab.gitlab_webhook_trigger (v3)
fn run_gitlab<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "action": "", "projectId": null, "projectName": "", "userName": "", "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let r = as_record(&payload);
            let event_type = str_val(r.get("object_kind"), "");
            let raw_selected: Vec<Value> = ctx
                .inputs
                .get("eventTypes")
                .or_else(|| ctx.raw_inputs.get("eventTypes"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let allowed = gitlab_event_kinds(&raw_selected);
            if !allowed.is_empty() && !allowed.iter().any(|v| v.as_str() == Some(event_type.as_str())) {
                empty(json!({}))
            } else {
                let project = as_record(r.get("project").unwrap_or(&Value::Null));
                let oa = as_record(r.get("object_attributes").unwrap_or(&Value::Null));
                let user = as_record(r.get("user").unwrap_or(&Value::Null));
                let project_id = project.get("id").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null);
                let project_name = {
                    let s = str_val(project.get("path_with_namespace"), "");
                    if !s.is_empty() { s } else { str_val(project.get("name"), "") }
                };
                let user_name = {
                    let s = str_val(user.get("username"), "");
                    if !s.is_empty() { s } else { str_val(r.get("user_username"), "") }
                };
                json!({
                    "eventType": event_type,
                    "action": str_val(oa.get("action"), ""),
                    "projectId": project_id,
                    "projectName": project_name,
                    "userName": user_name,
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 7. hubspot.hubspot_events_trigger (v2)
fn run_hubspot<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({
        "eventType": "",
        "eventId": "",
        "objectId": "",
        "objectTypeId": "",
        "propertyName": "",
        "propertyValue": "",
        "portalId": "",
        "occurredAt": "",
        "eventCount": 0,
        "events": [],
        "raw": raw,
    });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let all: Vec<Value> = if let Some(arr) = payload.as_array() {
                arr.clone()
            } else {
                vec![payload.clone()]
            };
            let selected = selected_strings(ctx, "eventTypes");
            let matched: Vec<Value> = if selected.is_empty() {
                all
            } else {
                all.into_iter()
                    .filter(|ev| {
                        let t = hubspot_event_type(ev);
                        selected.iter().any(|s| s == &t)
                    })
                    .collect()
            };
            if matched.is_empty() {
                empty(payload)
            } else {
                let first = &matched[0];
                let fr = as_record(first);
                json!({
                    "eventType": hubspot_event_type(first),
                    "eventId": str_val(fr.get("eventId"), ""),
                    "objectId": str_val(fr.get("objectId"), ""),
                    "objectTypeId": str_val(fr.get("objectTypeId"), ""),
                    "propertyName": str_val(fr.get("propertyName"), ""),
                    "propertyValue": str_val(fr.get("propertyValue"), ""),
                    "portalId": str_val(fr.get("portalId"), ""),
                    "occurredAt": js_iso_from_ms_value(fr.get("occurredAt")),
                    "eventCount": matched.len(),
                    "events": Value::Array(matched),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 8. intercom.intercom_events_trigger (v2)
fn run_intercom<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "topic": "", "notificationId": "", "itemType": "", "itemId": "", "appId": "", "createdAt": "", "item": null, "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let ev = as_record(&payload);
            let topic = str_val(ev.get("topic"), "");
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &topic) {
                empty(json!({}))
            } else {
                let item = ev.get("data").and_then(|d| prop(d, "item"));
                let item_rec = as_record(item.unwrap_or(&Value::Null));
                json!({
                    "topic": topic,
                    "notificationId": str_val(ev.get("id"), ""),
                    "itemType": str_val(item_rec.get("type"), ""),
                    "itemId": str_val(item_rec.get("id"), ""),
                    "appId": str_val(ev.get("app_id"), ""),
                    "createdAt": js_iso_from_secs_value(ev.get("created_at")),
                    "item": item.cloned().unwrap_or(Value::Null),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 9. jira.jira_webhook_trigger (v1)
fn run_jira<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "issueKey": null, "issueId": null, "summary": null, "status": null, "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let r = as_record(&payload);
            let event_type = r.get("webhookEvent").and_then(Value::as_str).unwrap_or("").to_string();
            let issue = as_record(r.get("issue").unwrap_or(&Value::Null));
            let fields = as_record(issue.get("fields").unwrap_or(&Value::Null));
            let status = as_record(fields.get("status").unwrap_or(&Value::Null));
            json!({
                "eventType": event_type,
                "issueKey": issue.get("key").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "issueId": issue.get("id").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "summary": fields.get("summary").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "status": status.get("name").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "raw": payload,
            })
        }
    };
    sync_ok(move || res)
}

// 10. linear.linear_webhook_trigger (v1)
fn run_linear<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "entityType": null, "entityId": null, "action": null, "url": null, "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let r = as_record(&payload);
            let t = r.get("type").and_then(Value::as_str).unwrap_or("");
            let a = r.get("action").and_then(Value::as_str).unwrap_or("");
            let event_type = if !t.is_empty() && !a.is_empty() {
                format!("{t}.{a}")
            } else {
                t.to_string()
            };
            let data = as_record(r.get("data").unwrap_or(&Value::Null));
            json!({
                "eventType": event_type,
                "entityType": r.get("type").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "entityId": data.get("id").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "action": r.get("action").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "url": r.get("url").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "raw": payload,
            })
        }
    };
    sync_ok(move || res)
}

// 11. monday.monday_webhook_trigger (v3)
fn run_monday<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "boardId": null, "pulseId": null, "pulseName": "", "userId": null, "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let ev = as_record(prop(&payload, "event").unwrap_or(&Value::Null));
            let event_type = str_val(ev.get("type"), "");
            let selected = selected_strings(ctx, "eventTypes");
            let matches = selected.iter().any(|s| s == &event_type)
                || (selected.iter().any(|s| s == MONDAY_STATUS_CHANGED)
                    && is_monday_status_change(&payload));
            if !selected.is_empty() && !matches {
                empty(json!({}))
            } else {
                json!({
                    "eventType": event_type,
                    "boardId": ev.get("boardId").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null),
                    "pulseId": ev.get("pulseId").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null),
                    "pulseName": str_val(ev.get("pulseName"), ""),
                    "userId": ev.get("userId").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 12. notion.notion_webhook_trigger (v3)
fn run_notion<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "entityId": "", "entityType": "", "workspaceId": "", "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let r = as_record(&payload);
            let event_type = str_val(r.get("type"), "");
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &event_type) {
                empty(json!({}))
            } else {
                let entity = as_record(r.get("entity").unwrap_or(&Value::Null));
                json!({
                    "eventType": event_type,
                    "entityId": str_val(entity.get("id"), ""),
                    "entityType": str_val(entity.get("type"), ""),
                    "workspaceId": str_val(r.get("workspace_id"), ""),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 13. shopify.shopify_events_trigger (v2)
fn run_shopify<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "resourceId": "", "shopDomain": "", "webhookId": "", "occurredAt": "", "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let event_type = header_ci(ctx, "x-shopify-topic");
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &event_type) {
                empty(json!({}))
            } else {
                let r = as_record(&payload);
                let gid = str_val(r.get("admin_graphql_api_id"), "");
                let resource_id = if !gid.is_empty() {
                    gid.rsplit('/').next().unwrap_or(&gid).to_string()
                } else if let Some(Value::Number(n)) = r.get("id") {
                    js_string_of_num(n)
                } else {
                    str_val(r.get("id"), "")
                };
                let occurred = {
                    let s = str_val(r.get("updated_at"), "");
                    if !s.is_empty() { s } else { str_val(r.get("created_at"), "") }
                };
                json!({
                    "eventType": event_type,
                    "resourceId": resource_id,
                    "shopDomain": header_ci(ctx, "x-shopify-shop-domain"),
                    "webhookId": header_ci(ctx, "x-shopify-webhook-id"),
                    "occurredAt": occurred,
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 14. slack.slack_chat_trigger (v2)
fn run_slack_chat<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = || json!({
        "text": "",
        "sender": {},
        "sessionId": "",
        "principalId": "",
        "principalType": "",
        "channelKind": "",
        "channelRef": {},
        "raw": {},
    });
    let res = match parse_raw_payload(raw_data_only(ctx), false) {
        ParsedPayload::ObjectOrArray(payload) if payload.is_object() => {
            let p = as_record(&payload);
            let s = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let obj_or_empty = |k: &str| p.get(k).filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!({}));
            json!({
                "text": s("text"),
                "sender": obj_or_empty("sender"),
                "sessionId": s("sessionId"),
                "principalId": s("principalId"),
                "principalType": s("principalType"),
                "channelKind": s("channelKind"),
                "channelRef": obj_or_empty("channelRef"),
                "raw": obj_or_empty("raw"),
            })
        }
        _ => empty(),
    };
    sync_ok(move || res)
}

// 15. slack.slack_events_trigger (v3)
fn run_slack_events<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "event": {}, "teamId": "", "raw": raw });
    let res = match parse_raw_payload(raw_data_only(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let p = if payload.get("teamId").is_some_and(Value::is_string)
                && payload.get("raw").is_some_and(Value::is_object)
            {
                payload.get("raw").cloned().unwrap_or_else(|| json!({}))
            } else {
                payload
            };
            if p.get("type").and_then(Value::as_str) == Some("url_verification") {
                empty(p)
            } else {
                let ev = as_record(prop(&p, "event").unwrap_or(&Value::Null));
                let mut event_out = Map::new();
                event_out.insert(
                    "type".to_string(),
                    Value::String(ev.get("type").and_then(Value::as_str).unwrap_or("").to_string()),
                );
                for k in ["user", "channel", "ts", "text"] {
                    if let Some(Value::String(sv)) = ev.get(k) {
                        event_out.insert(k.to_string(), Value::String(sv.clone()));
                    }
                }
                let team_id = p.get("team_id").and_then(Value::as_str).unwrap_or("").to_string();
                json!({
                    "event": Value::Object(event_out),
                    "teamId": team_id,
                    "raw": p,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 16. stripe.stripe_events_trigger (v2)
fn run_stripe<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "eventId": "", "objectType": "", "objectId": "", "livemode": false, "occurredAt": "", "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let ev = as_record(&payload);
            let event_type = str_val(ev.get("type"), "");
            let selected = selected_strings(ctx, "eventTypes");
            if !selected.is_empty() && !selected.iter().any(|s| s == &event_type) {
                empty(json!({}))
            } else {
                let data_obj = as_record(
                    ev.get("data")
                        .and_then(|d| prop(d, "object"))
                        .unwrap_or(&Value::Null),
                );
                json!({
                    "eventType": event_type,
                    "eventId": str_val(ev.get("id"), ""),
                    "objectType": str_val(data_obj.get("object"), ""),
                    "objectId": str_val(data_obj.get("id"), ""),
                    "livemode": ev.get("livemode").and_then(Value::as_bool) == Some(true),
                    "occurredAt": js_iso_from_secs_value(ev.get("created")),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

// 17. typeform.typeform_webhook_trigger (v1)
fn run_typeform<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({ "eventType": "", "formId": null, "responseId": null, "submittedAt": null, "raw": raw });
    let res = match parse_raw_payload(raw_body_or_data(ctx), false) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let r = as_record(&payload);
            let fr = as_record(r.get("form_response").unwrap_or(&Value::Null));
            json!({
                "eventType": r.get("event_type").and_then(Value::as_str).unwrap_or(""),
                "formId": fr.get("form_id").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "responseId": fr.get("token").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "submittedAt": fr.get("submitted_at").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
                "raw": payload,
            })
        }
    };
    sync_ok(move || res)
}

// 18. whatsapp.whatsapp_messages_trigger (v2)
fn wa_to_iso(v: Option<&Value>) -> String {
    let s = str_val(v, "");
    let Ok(secs) = s.parse::<f64>() else {
        return String::new();
    };
    if !secs.is_finite() || secs <= 0.0 {
        return String::new();
    }
    js_iso_from_ms(secs * 1000.0)
}

fn wa_message_text(msg: &Map<String, Value>, msg_type: &str) -> String {
    match msg_type {
        "text" => str_val(msg.get("text").and_then(|t| prop(t, "body")), ""),
        "button" => str_val(msg.get("button").and_then(|b| prop(b, "text")), ""),
        "reaction" => str_val(msg.get("reaction").and_then(|r| prop(r, "emoji")), ""),
        "interactive" => {
            let inter = as_record(msg.get("interactive").unwrap_or(&Value::Null));
            let br = str_val(inter.get("button_reply").and_then(|b| prop(b, "title")), "");
            if !br.is_empty() {
                br
            } else {
                str_val(inter.get("list_reply").and_then(|l| prop(l, "title")), "")
            }
        }
        _ => String::new(),
    }
}

fn run_whatsapp<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({
        "eventType": "",
        "messageId": "",
        "from": "",
        "text": "",
        "contactName": "",
        "phoneNumberId": "",
        "wabaId": "",
        "occurredAt": "",
        "messages": [],
        "raw": raw,
    });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let mut events: Vec<(String, String, String, String, String, String)> = Vec::new();
            let mut messages: Vec<Value> = Vec::new();
            let mut phone_number_id = String::new();
            let mut waba_id = String::new();

            for entry in as_array(prop(&payload, "entry").unwrap_or(&Value::Null)) {
                let er = as_record(entry);
                if waba_id.is_empty() {
                    waba_id = str_val(er.get("id"), "");
                }
                for change in as_array(er.get("changes").unwrap_or(&Value::Null)) {
                    let value = as_record(prop(change, "value").unwrap_or(&Value::Null));
                    if phone_number_id.is_empty() {
                        phone_number_id = str_val(
                            value.get("metadata").and_then(|m| prop(m, "phone_number_id")),
                            "",
                        );
                    }
                    let mut names_by_wa_id = std::collections::HashMap::new();
                    for contact in as_array(value.get("contacts").unwrap_or(&Value::Null)) {
                        let cr = as_record(contact);
                        let wa_id = str_val(cr.get("wa_id"), "");
                        if !wa_id.is_empty() {
                            names_by_wa_id.insert(
                                wa_id,
                                str_val(cr.get("profile").and_then(|p| prop(p, "name")), ""),
                            );
                        }
                    }
                    for msg in as_array(value.get("messages").unwrap_or(&Value::Null)) {
                        let mr = as_record(msg);
                        let mtype = str_val(mr.get("type"), "");
                        let from = str_val(mr.get("from"), "");
                        let mid = str_val(mr.get("id"), "");
                        let text = wa_message_text(mr, &mtype);
                        let cname = names_by_wa_id.get(&from).cloned().unwrap_or_default();
                        let occ = wa_to_iso(mr.get("timestamp"));
                        messages.push(json!({
                            "id": mid,
                            "from": from,
                            "type": mtype,
                            "text": text,
                            "contactName": cname,
                            "occurredAt": occ,
                        }));
                        events.push((format!("message.{mtype}"), mid, from, text, cname, occ));
                    }
                    for st in as_array(value.get("statuses").unwrap_or(&Value::Null)) {
                        let sr = as_record(st);
                        events.push((
                            format!("status.{}", str_val(sr.get("status"), "")),
                            str_val(sr.get("id"), ""),
                            str_val(sr.get("recipient_id"), ""),
                            String::new(),
                            String::new(),
                            wa_to_iso(sr.get("timestamp")),
                        ));
                    }
                }
            }

            let selected = selected_strings(ctx, "eventTypes");
            let primary = if selected.is_empty() {
                events.first()
            } else {
                events.iter().find(|e| selected.iter().any(|s| s == &e.0))
            };
            match primary {
                None => empty(payload),
                Some(p) => json!({
                    "eventType": p.0,
                    "messageId": p.1,
                    "from": p.2,
                    "text": p.3,
                    "contactName": p.4,
                    "phoneNumberId": phone_number_id,
                    "wabaId": waba_id,
                    "occurredAt": p.5,
                    "messages": Value::Array(messages),
                    "raw": payload,
                }),
            }
        }
    };
    sync_ok(move || res)
}

// 19. zendesk.zendesk_events_trigger (v3)
fn zendesk_with_current_names(selected: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in selected {
        match t.as_str() {
            "comment.created" => {
                if !out.iter().any(|x| x == "ticket.comment_added") {
                    out.push("ticket.comment_added".to_string());
                }
            }
            "ticket.updated" => {
                for &cur in ZENDESK_SUPPORTED_EVENT_TYPES {
                    if cur != "ticket.created" && !out.iter().any(|x| x == cur) {
                        out.push(cur.to_string());
                    }
                }
            }
            other => {
                if !out.iter().any(|x| x == other) {
                    out.push(other.to_string());
                }
            }
        }
    }
    out
}

fn zendesk_normalize(payload: Value, now_iso: &str) -> Value {
    let ev_ref = if payload.is_object() { payload.clone() } else { json!({}) };
    let ev = as_record(&ev_ref);
    let raw_type = str_val(ev.get("type"), "");
    let event_type = raw_type.strip_prefix("zen:event-type:").unwrap_or(&raw_type).to_string();
    let raw_subj = str_val(ev.get("subject"), "");
    let subject = raw_subj.strip_prefix("zen:").unwrap_or(&raw_subj).to_string();
    let ticket_id = if subject.starts_with("ticket:") {
        match ev.get("detail").and_then(|d| prop(d, "id")) {
            Some(Value::Number(n)) => {
                n.as_f64()
                    .filter(|f| f.is_finite() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0)
                    .map(|f| json!(f as i64))
                    .unwrap_or(Value::Null)
            }
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    json!(0)
                } else {
                    t.parse::<f64>()
                        .ok()
                        .filter(|f| f.is_finite() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0)
                        .map(|f| json!(f as i64))
                        .unwrap_or(Value::Null)
                }
            }
            Some(Value::Bool(b)) => json!(if *b { 1 } else { 0 }),
            _ => Value::Null,
        }
    } else {
        Value::Null
    };
    let occurred = {
        let s = str_val(ev.get("time"), "");
        if !s.is_empty() { s } else { now_iso.to_string() }
    };
    json!({
        "eventType": event_type,
        "eventId": str_val(ev.get("id"), ""),
        "subject": subject,
        "ticketId": ticket_id,
        "occurredAt": occurred,
        "raw": payload,
    })
}

fn run_zendesk<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let raw_str = raw_data_only(ctx).and_then(Value::as_str).unwrap_or("{}");
    let mut payload = crate::raw_json::parse_json_slice_js(raw_str.as_bytes()).unwrap_or_else(|_| json!({}));
    if payload.is_object()
        && payload.get("type").is_none()
        && payload.get("raw").is_some_and(Value::is_object)
    {
        payload = payload.get("raw").cloned().unwrap_or_else(|| json!({}));
    }
    let now_iso = (ctx.clock)();
    let output = zendesk_normalize(payload, &now_iso);
    let selected = zendesk_with_current_names(&selected_strings(ctx, "eventTypes"));
    let res = if selected.is_empty()
        || output
            .get("eventType")
            .and_then(Value::as_str)
            .is_some_and(|et| selected.iter().any(|s| s == et))
    {
        output
    } else {
        zendesk_normalize(json!({}), &now_iso)
    };
    sync_ok(move || res)
}

// 20. zoom.zoom_events_trigger (v2)
fn run_zoom<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    let empty = |raw: Value| json!({
        "eventType": "",
        "meetingId": "",
        "meetingUuid": "",
        "topic": "",
        "hostId": "",
        "accountId": "",
        "occurredAt": "",
        "raw": raw,
    });
    let res = match parse_raw_payload(raw_body_or_data(ctx), true) {
        ParsedPayload::Missing | ParsedPayload::BadJson => empty(json!({})),
        ParsedPayload::NonObject(v) => empty(v),
        ParsedPayload::ObjectOrArray(payload) => {
            let env = as_record(&payload);
            let event_type = str_val(env.get("event"), "");
            let selected = selected_strings(ctx, "eventTypes");
            if event_type != "endpoint.url_validation"
                && !selected.is_empty()
                && !selected.iter().any(|s| s == &event_type)
            {
                empty(json!({}))
            } else {
                let inner = as_record(env.get("payload").unwrap_or(&Value::Null));
                let obj = as_record(inner.get("object").unwrap_or(&Value::Null));
                let meeting_id = match obj.get("id") {
                    Some(Value::Number(n)) => js_string_of_num(n),
                    other => str_val(other, ""),
                };
                json!({
                    "eventType": event_type,
                    "meetingId": meeting_id,
                    "meetingUuid": str_val(obj.get("uuid"), ""),
                    "topic": str_val(obj.get("topic"), ""),
                    "hostId": str_val(obj.get("host_id"), ""),
                    "accountId": str_val(inner.get("account_id"), ""),
                    "occurredAt": js_iso_from_ms_value(env.get("event_ts")),
                    "raw": payload,
                })
            }
        }
    };
    sync_ok(move || res)
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        trigger_entry("adp.adp_trigger", 5, run_adp),
        trigger_entry("airtable.airtable_webhook_trigger", 1, run_airtable),
        trigger_entry("calendly.calendly_events_trigger", 2, run_calendly),
        trigger_entry("clickup.clickup_events_trigger", 2, run_clickup),
        trigger_entry("github.github_webhook_trigger", 3, run_github),
        trigger_entry("gitlab.gitlab_webhook_trigger", 3, run_gitlab),
        trigger_entry("hubspot.hubspot_events_trigger", 2, run_hubspot),
        trigger_entry("intercom.intercom_events_trigger", 2, run_intercom),
        trigger_entry("jira.jira_webhook_trigger", 1, run_jira),
        trigger_entry("linear.linear_webhook_trigger", 1, run_linear),
        trigger_entry("monday.monday_webhook_trigger", 3, run_monday),
        trigger_entry("notion.notion_webhook_trigger", 3, run_notion),
        trigger_entry("shopify.shopify_events_trigger", 2, run_shopify),
        trigger_entry("slack.slack_chat_trigger", 2, run_slack_chat),
        trigger_entry("slack.slack_events_trigger", 3, run_slack_events),
        trigger_entry("stripe.stripe_events_trigger", 2, run_stripe),
        trigger_entry("typeform.typeform_webhook_trigger", 1, run_typeform),
        trigger_entry("whatsapp.whatsapp_messages_trigger", 2, run_whatsapp),
        trigger_entry("zendesk.zendesk_events_trigger", 3, run_zendesk),
        trigger_entry("zoom.zoom_events_trigger", 2, run_zoom),
    ]
}
