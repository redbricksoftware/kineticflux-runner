//! Group G10: Ortto (5 actions).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    assert_public_https_url, js_truthy, list_in_owned, strip_trailing_slashes,
    unreadable_answer_with_only_reads,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "ortto";
const NAME: &str = "Ortto";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(X-Api-Key:\s*)[^\s,]+").unwrap())
        .replace_all(s, "${1}[REDACTED]")
        .into_owned()
}

async fn ortto_post(
    ctx: &ConnectorContext<'_>,
    path: &str,
    body: &Value,
    only_reads: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let host = cred_str(conn, "apiHost");
    assert_public_https_url(ctx, host, "ortto.apiHost", VENDOR)?;
    let url = format!("{}{path}", strip_trailing_slashes(host));
    let auth = [ConnectorAuth::header("X-Api-Key", cred_str(conn, "apiKey"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "POST",
        &auth,
        &[],
        Some("application/json"),
        Some(body),
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        !only_reads,
    )
    .await?;
    if reply.status >= 400 {
        // Ortto extracts `data.error ?? data.message ?? e.message` (error BEFORE message).
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "error")).or_else(|| non_empty_str(prop(d, "message"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Ortto API error: HTTP {}", reply.status));
        let _ = redact;
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            msg,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Ok(Value::Null);
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json else {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, only_reads, empty));
    };
    if val.is_null() {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, only_reads, empty));
    }
    Ok(val)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = strip_trailing_slashes(cred_str(conn, "apiHost"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[("Accept", "application/json")],
            None,
            vec![("X-Api-Key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_create_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut fields = Map::new();
        fields.insert("str::email".to_string(), json!(req_str_input(ctx, "email")));
        if let Some(f) = ctx.inputs.get("firstName").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            fields.insert("str::first".to_string(), json!(f));
        }
        if let Some(l) = ctx.inputs.get("lastName").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            fields.insert("str::last".to_string(), json!(l));
        }
        if let Some(p) = ctx.inputs.get("phone").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            fields.insert(
                "phn::phone".to_string(),
                json!({ "phone": p, "parse_with_country_code": true }),
            );
        }
        let body = json!({
            "people": [{ "fields": Value::Object(fields) }],
            "merge_by": ["str::email"],
        });
        let result = ortto_post(ctx, "/v1/person/merge", &body, false).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'people')",
            ));
        }
        let first_person = prop(&result, "people")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .unwrap_or(&result);
        let contact = as_obj_or_empty(Some(first_person));
        if prop(&contact, "status").and_then(Value::as_str) == Some("suppressed") {
            let reason = {
                let s = str_val(prop(&contact, "error"), "");
                if s.is_empty() {
                    "its email address is suppressed".to_string()
                } else {
                    s
                }
            };
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Ortto did not save the contact: {reason}."),
            ));
        }
        written_id(VENDOR, NAME, prop(&contact, "person_id"))?;
        Ok(json!({ "contact": contact, "merged": true }))
    })
}

fn run_get_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let email = req_str_input(ctx, "email");
        let email_low = email.to_ascii_lowercase();
        let body = json!({
            "fields": ["str::first", "str::last", "str::email", "phn::phone"],
            "filter": { "$str::is": { "field_id": "str::email", "value": email } },
            "limit": 1,
        });
        let result = ortto_post(ctx, "/v1/person/get", &body, true).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'contacts')",
            ));
        }
        let contacts = list_in_owned(VENDOR, NAME, prop(&result, "contacts"))?;
        let found = contacts.into_iter().find(|one| {
            str_val(prop(one, "fields").and_then(|f| prop(f, "str::email")), "")
                .to_ascii_lowercase()
                == email_low
        });
        let has_contact = found.is_some();
        Ok(json!({
            "contact": found.unwrap_or(Value::Null),
            "found": has_contact,
        }))
    })
}

fn run_list_activities<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(40);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let body = json!({
            "person_id": req_str_input(ctx, "personId"),
            "limit": limit,
            "offset": offset,
        });
        let result = ortto_post(ctx, "/v1/person/get/activities", &body, true).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'activities')",
            ));
        }
        let activities = list_in_owned(VENDOR, NAME, prop(&result, "activities"))?;
        let count = activities.len();
        let has_more = prop(&result, "meta")
            .and_then(|m| prop(m, "has_more"))
            .and_then(Value::as_bool)
            == Some(true);
        let next_offset = if has_more {
            match prop(&result, "next_offset") {
                Some(v) if !v.is_null() => v.clone(),
                _ => f64_to_json((offset + count as i64) as f64),
            }
        } else {
            Value::Null
        };
        Ok(json!({
            "activities": activities,
            "count": count,
            "hasMore": has_more,
            "nextOffset": next_offset,
        }))
    })
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(100).max(1) as usize;
        let page_limit = limit.min(500);
        let mut contacts: Vec<Value> = Vec::new();
        let mut cursor_id: Option<String> = None;
        let mut offset: Option<Value> = None;
        let mut seen_offsets: HashSet<String> = HashSet::new();
        let mut truncated = false;
        for _ in 0..200 {
            let mut body = Map::new();
            body.insert("fields".to_string(), json!(["str::first", "str::last", "str::email", "phn::phone"]));
            body.insert("limit".to_string(), json!(page_limit));
            if let Some(off) = &offset {
                body.insert("offset".to_string(), off.clone());
            }
            if let Some(cid) = &cursor_id {
                if !cid.is_empty() {
                    body.insert("cursor_id".to_string(), json!(cid));
                }
            }
            let page = ortto_post(ctx, "/v1/person/get", &Value::Object(body), true).await?;
            if page.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of undefined (reading 'cursor_id')",
                ));
            }
            if let Some(cid) = prop(&page, "cursor_id").and_then(Value::as_str) {
                cursor_id = Some(cid.to_string());
            }
            let items = list_in_owned(VENDOR, NAME, prop(&page, "contacts"))?;
            let remaining = limit - contacts.len();
            if items.len() > remaining {
                contacts.extend(items.into_iter().take(remaining));
                truncated = true;
                break;
            }
            contacts.extend(items);
            let has_more = js_truthy(prop(&page, "has_more"));
            if !has_more {
                break;
            }
            if contacts.len() >= limit {
                truncated = true;
                break;
            }
            let next_off = match prop(&page, "next_offset") {
                Some(v) if !v.is_null() => v.clone(),
                _ => break,
            };
            let key = next_off.to_string();
            if !seen_offsets.insert(key) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.",
                ));
            }
            offset = Some(next_off);
        }
        let count = contacts.len();
        Ok(json!({ "contacts": contacts, "count": count, "truncated": truncated }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("ortto.ortto_api_request", 1, run_api_request),
        action_entry("ortto.ortto_create_contact", 2, RepeatSafety::Unsafe, run_create_contact),
        action_entry("ortto.ortto_get_contact", 4, RepeatSafety::ReadOnly, run_get_contact),
        action_entry("ortto.ortto_list_activities", 2, RepeatSafety::ReadOnly, run_list_activities),
        action_entry("ortto.ortto_list_contacts", 2, RepeatSafety::ReadOnly, run_list_contacts),
    ]
}
