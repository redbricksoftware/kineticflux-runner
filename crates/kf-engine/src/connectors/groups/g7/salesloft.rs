//! SalesLoft connector (G7, 5 steps).
//! Port of `runner/src/connectors/salesloft/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, list_in, opt_i64_input,
    opt_str_input, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{js_num_val, redact_basic_bearer, redact_json_field};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "salesloft";
const NAME: &str = "SalesLoft";
const BASE: &str = "https://api.salesloft.com/v2";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let key = cred_str(conn, "apiKey");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {key}"))],
        vec![],
    ))
}

const SL_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "SalesLoft API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_sl(s: &str) -> String {
    let s1 = redact_basic_bearer(s);
    redact_json_field(&s1, "apiKey")
}

fn nstr(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Null) | None => Value::Null,
        other => Value::String(str_val(other, "")),
    }
}

fn map_person(v: &Value) -> Value {
    json!({
        "id": js_num_val(prop(v, "id")),
        "first_name": nstr(prop(v, "first_name")),
        "last_name": nstr(prop(v, "last_name")),
        "email_address": nstr(prop(v, "email_address")),
        "phone": nstr(prop(v, "phone")),
        "title": nstr(prop(v, "title")),
        "company_name": nstr(prop(v, "person_company_name")),
        "created_at": str_val(prop(v, "created_at"), ""),
        "updated_at": str_val(prop(v, "updated_at"), ""),
    })
}

fn map_cadence(v: &Value) -> Value {
    let archived_at = nstr(prop(v, "archived_at"));
    let state = nstr(prop(v, "current_state"));
    let active = if let Some(s) = state.as_str() {
        s == "active"
    } else {
        archived_at.is_null() && prop(v, "draft") != Some(&Value::Bool(true))
    };
    json!({
        "id": js_num_val(prop(v, "id")),
        "name": str_val(prop(v, "name"), ""),
        "active": active,
        "archived_at": archived_at,
        "created_at": str_val(prop(v, "created_at"), ""),
        "updated_at": str_val(prop(v, "updated_at"), ""),
    })
}

fn map_activity(v: &Value) -> Value {
    let person = match prop(v, "recipient") {
        Some(Value::Null) | None => Value::Null,
        Some(p) => json!({ "id": js_num_val(prop(p, "id")) }),
    };
    json!({
        "id": js_num_val(prop(v, "id")),
        "person": person,
        "recipient_email_address": nstr(prop(v, "recipient_email_address")),
        "status": nstr(prop(v, "status")),
        "subject": nstr(prop(v, "subject")),
        "sent_at": nstr(prop(v, "sent_at")),
        "created_at": str_val(prop(v, "created_at"), ""),
        "updated_at": str_val(prop(v, "updated_at"), ""),
    })
}

fn numeric_retry_after_ms(raw: Option<&str>) -> Option<u64> {
    let s = raw?;
    let n = s.trim().parse::<f64>().ok()?;
    if n.is_finite() {
        if n >= 0.0 { Some((n * 1000.0) as u64) } else { None }
    } else {
        None
    }
}

async fn sl_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", api_key)];
    let writes = method != "GET";
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "message").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("SalesLoft API error: HTTP {}", reply.status));
        let (code, retryable) = match reply.status {
            401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
            429 => ("CONNECTOR_RATE_LIMITED", true),
            500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
            _ => ("CONNECTOR_API_ERROR", false),
        };
        let retry_after_ms = if code == "CONNECTOR_RATE_LIMITED" {
            numeric_retry_after_ms(reply.headers.get("retry-after").map(String::as_str))
        } else {
            None
        };
        let mut err = ConnectorError::plain(code, VENDOR, redact_sl(&msg));
        err.retryable = retryable;
        err.status = Some(reply.status);
        err.retry_after_ms = retry_after_ms;
        return Err(err);
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&SL_PT, ctx).await })
}

fn list_people<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
            ("include_paging_counts", "true".to_string()),
        ]);
        let data = sl_fetch(ctx, key, "GET", &format!("/people.json?{qs}"), None).await?;
        let people: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(map_person)
            .collect();
        let total_raw = prop(&data, "metadata")
            .and_then(|m| prop(m, "paging"))
            .and_then(|p| prop(p, "total_count"))
            .filter(|v| !v.is_null());
        let total_count = total_raw
            .map(|v| {
                let n = crate::connectors::object_access::num_val(Some(v), people.len() as f64);
                crate::connectors::groups::g6a::common::f64_to_json(n)
            })
            .unwrap_or_else(|| json!(people.len()));
        Ok(json!({ "people": people, "totalCount": total_count }))
    })
}

fn create_person<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let mut body = serde_json::Map::new();
        body.insert("email_address".into(), json!(req_str_input(ctx, "email_address")));
        if let Some(v) = opt_str_input(ctx, "first_name") {
            body.insert("first_name".into(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "last_name") {
            body.insert("last_name".into(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "phone") {
            body.insert("phone".into(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "title") {
            body.insert("title".into(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "company_name") {
            body.insert("person_company_name".into(), json!(v));
        }
        let data = sl_fetch(ctx, key, "POST", "/people.json", Some(&Value::Object(body))).await?;
        let person_raw = prop(&data, "data").unwrap_or(&data);
        match prop(person_raw, "id") {
            None | Some(Value::Null) => {
                return Err(unreadable_answer(VENDOR, NAME, true, false));
            }
            Some(Value::String(s)) if s.is_empty() => {
                return Err(unreadable_answer(VENDOR, NAME, true, false));
            }
            Some(_) => {}
        }
        Ok(json!({ "person": map_person(person_raw) }))
    })
}

fn list_cadences<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
        ]);
        let data = sl_fetch(ctx, key, "GET", &format!("/cadences.json?{qs}"), None).await?;
        let cadences: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(map_cadence)
            .collect();
        let count = cadences.len();
        Ok(json!({ "cadences": cadences, "count": count }))
    })
}

fn list_activities<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = cred_str(conn, "apiKey");
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(25);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
        ]);
        let data = sl_fetch(ctx, key, "GET", &format!("/activities/emails.json?{qs}"), None).await?;
        let activities: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(map_activity)
            .collect();
        let count = activities.len();
        Ok(json!({ "activities": activities, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("salesloft.salesloft_api_request", 1, api_request),
        action_entry("salesloft.salesloft_list_people", 2, RepeatSafety::ReadOnly, list_people),
        action_entry("salesloft.salesloft_create_person", 2, RepeatSafety::Unsafe, create_person),
        action_entry("salesloft.salesloft_list_cadences", 2, RepeatSafety::ReadOnly, list_cadences),
        action_entry("salesloft.salesloft_list_activities", 2, RepeatSafety::ReadOnly, list_activities),
    ]
}
