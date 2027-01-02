//! Group G11: Copper (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{list_in_owned, unreadable_answer_with_only_reads};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "copper";
const NAME: &str = "Copper";
const BASE: &str = "https://api.copper.com/developer_api/v1";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)(X-PW-AccessToken[:\s]+)\S+").unwrap())
        .replace_all(s, "${1}[REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)(access_token[=:\s]+)\S+").unwrap())
        .replace_all(&s1, "${1}[REDACTED]")
        .into_owned()
}

async fn copper_post(
    ctx: &ConnectorContext<'_>,
    path: &str,
    body: &Value,
    only_reads: bool,
    retryable_ov: Option<bool>,
) -> Result<(Value, std::collections::HashMap<String, String>), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [
        ConnectorAuth::header("X-PW-AccessToken", cred_str(conn, "apiKey")),
        ConnectorAuth::header("X-PW-UserEmail", cred_str(conn, "email")),
    ];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        "POST",
        &auth,
        &[("X-PW-Application", "developer_api")],
        // Typed Copper client does NOT send Accept header.
        None,
        Some(body),
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        !only_reads && retryable_ov != Some(true),
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            if e.code == "CONNECTOR_NETWORK_ERROR" {
                e.retryable = r;
            }
        }
        e
    })?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")).or_else(|| non_empty_str(prop(d, "error"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Copper API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            retryable_ov,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, only_reads, false));
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json else {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, only_reads, empty));
    };
    if val.is_null() && !only_reads {
        return Err(unreadable_answer_with_only_reads(VENDOR, NAME, true, false, empty));
    }
    Ok((val, reply.headers))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![
                ("X-PW-AccessToken".to_string(), cred_str(conn, "apiKey").to_string()),
                ("X-PW-Application".to_string(), "developer_api".to_string()),
                ("X-PW-UserEmail".to_string(), cred_str(conn, "email").to_string()),
            ],
            Vec::new(),
        )
        .await
    })
}

fn run_create_person<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        if let Some(email) = ctx.inputs.get("email").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("emails".to_string(), json!([{ "email": email, "category": "work" }]));
        }
        if let Some(phone) = ctx.inputs.get("phone").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("phone_numbers".to_string(), json!([{ "number": phone, "category": "work" }]));
        }
        if let Some(cid) = ctx.inputs.get("companyId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let n: f64 = crate::input_schema::js_trim(cid).parse().unwrap_or(f64::NAN);
            if !n.is_finite() || n.fract() != 0.0 {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Copper createPerson: companyId must be a numeric id, got \"{cid}\""),
                ));
            }
            body.insert("company_id".to_string(), f64_to_json(n));
        }
        let (data, _) = copper_post(ctx, "/people", &Value::Object(body), false, Some(false)).await?;
        let person = as_obj_or_empty(Some(&data));
        let id_str = prop(&person, "id")
            .filter(|v| !v.is_null())
            .map(|v| match v {
                Value::String(s) => Value::String(s.clone()),
                Value::Number(n) => Value::String(n.to_string()),
                Value::Bool(b) => Value::String(b.to_string()),
                other => Value::String(other.to_string()),
            });
        let id = written_id(VENDOR, NAME, id_str.as_ref())?;
        let primary_email = prop(&person, "emails")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|e| prop(e, "email"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
        let name_out = prop(&person, "name").cloned().unwrap_or(Value::Null);
        Ok(json!({ "id": id, "name": name_out, "email": primary_email }))
    })
}

async fn copper_search(
    ctx: &ConnectorContext<'_>,
    path: &str,
    out_key: &str,
) -> Result<Value, ConnectorError> {
    let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(25).max(1) as usize;
    let cursor_str = ctx
        .inputs
        .get("cursor")
        .and_then(Value::as_str)
        .map(crate::input_schema::js_trim)
        .filter(|s| !s.is_empty());
    let page_number: i64 = match cursor_str {
        None => 1,
        Some(s) => match s.parse::<f64>() {
            Ok(n) if n.is_finite() && n.fract() == 0.0 && n >= 1.0 => n as i64,
            _ => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cursor must be the Next Cursor of an earlier page.",
                ));
            }
        },
    };
    let body = json!({
        "page_size": page_size,
        "page_number": page_number,
        "sort_by": "date_created",
        "sort_direction": "asc",
    });
    let (data, headers) = copper_post(ctx, path, &body, true, None).await?;
    if data.is_null() {
        return Err(crate::connectors::groups::g2::common::unreadable_answer(
            VENDOR, NAME, false, false,
        ));
    }
    let items: Vec<Value> = list_in_owned(VENDOR, NAME, Some(&data))?
        .into_iter()
        .map(|v| if v.is_array() { v } else { as_obj_or_empty(Some(&v)) })
        .collect();
    let seen = ((page_number - 1) as usize) * page_size + items.len();
    let total_hdr = headers
        .get("x-pw-total")
        .and_then(|s| crate::input_schema::js_trim(s).parse::<f64>().ok())
        .filter(|f| f.is_finite());
    let total_count = total_hdr.unwrap_or(seen as f64);
    let has_more = items.len() == page_size && (total_hdr.is_none() || (seen as f64) < total_count);
    let next_cursor = if has_more {
        (page_number + 1).to_string()
    } else {
        String::new()
    };
    Ok(json!({
        out_key: items,
        "totalCount": f64_to_json(total_count),
        "nextCursor": next_cursor,
    }))
}

fn run_list_companies<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { copper_search(ctx, "/companies/search", "companies").await })
}

fn run_list_opportunities<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { copper_search(ctx, "/opportunities/search", "opportunities").await })
}

fn run_list_people<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { copper_search(ctx, "/people/search", "people").await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("copper.copper_api_request", 1, run_api_request),
        action_entry("copper.copper_create_person", 1, RepeatSafety::Unsafe, run_create_person),
        action_entry("copper.copper_list_companies", 2, RepeatSafety::ReadOnly, run_list_companies),
        action_entry("copper.copper_list_opportunities", 2, RepeatSafety::ReadOnly, run_list_opportunities),
        action_entry("copper.copper_list_people", 2, RepeatSafety::ReadOnly, run_list_people),
    ]
}
