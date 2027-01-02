//! Group G9: Aircall (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input, path_seg,
    req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, basic_auth, basic_auth_header, epoch_secs_to_iso, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "aircall";
const NAME: &str = "Aircall";
const BASE: &str = "https://api.aircall.io/v1";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_TOK: OnceLock<Regex> = OnceLock::new();
    static RE_ID: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+\S+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_TOK
        .get_or_init(|| Regex::new(r"(?i)apiToken=[^&\s]+").unwrap())
        .replace_all(&s1, "apiToken=[REDACTED]");
    RE_ID
        .get_or_init(|| Regex::new(r"(?i)apiId=[^&\s]+").unwrap())
        .replace_all(&s2, "apiId=[REDACTED]")
        .into_owned()
}

async fn aircall_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiId"), cred_str(conn, "apiToken"))];
    let url = format!("{BASE}{path}");
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Aircall API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiId"), cred_str(conn, "apiToken"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_list_calls<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = Vec::new();
        if let Some(pp) = opt_i64_input(ctx, "perPage") {
            pairs.push(("per_page", pp.to_string()));
        }
        if let Some(p) = opt_i64_input(ctx, "page") {
            pairs.push(("page", p.to_string()));
        }
        let path = if pairs.is_empty() {
            "/calls".to_string()
        } else {
            format!("/calls?{}", build_query(&pairs))
        };
        let data = aircall_req(ctx, "GET", &path, None, false).await?;
        let calls: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "calls"))?
            .iter()
            .map(|v| as_obj_or_empty(Some(v)))
            .collect();
        let meta = prop(&data, "meta");
        Ok(json!({
            "calls": calls,
            "total": crate::connectors::groups::g6a::common::f64_to_json(num_val(meta.and_then(|m| prop(m, "total")), 0.0)),
            "currentPage": crate::connectors::groups::g6a::common::f64_to_json(num_val(meta.and_then(|m| prop(m, "current_page")), 1.0)),
            "perPage": crate::connectors::groups::g6a::common::f64_to_json(num_val(meta.and_then(|m| prop(m, "per_page")), 20.0)),
        }))
    })
}

fn run_get_call<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = opt_i64_input(ctx, "callId")
            .map(|n| n.to_string())
            .unwrap_or_else(|| req_str_input(ctx, "callId").to_string());
        let seg = path_seg(VENDOR, "callId", &id)?;
        let data = aircall_req(ctx, "GET", &format!("/calls/{seg}"), None, false).await?;
        let call = as_obj_or_empty(prop(&data, "call").or(Some(&data)));
        found_id(VENDOR, NAME, prop(&call, "id"))?;
        Ok(json!({
            "id": prop(&call, "id").cloned().unwrap_or(Value::Null),
            "direction": prop(&call, "direction").cloned().unwrap_or(Value::Null),
            "status": prop(&call, "status").cloned().unwrap_or(Value::Null),
            "duration": prop(&call, "duration").cloned().unwrap_or(Value::Null),
            "startedAt": epoch_secs_to_iso(prop(&call, "started_at")),
            "answeredAt": epoch_secs_to_iso(prop(&call, "answered_at")),
            "endedAt": epoch_secs_to_iso(prop(&call, "ended_at")),
            "numberName": prop(&call, "number").and_then(|n| prop(n, "name")).cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = Vec::new();
        if let Some(pp) = opt_i64_input(ctx, "perPage") {
            pairs.push(("per_page", pp.to_string()));
        }
        if let Some(p) = opt_i64_input(ctx, "page") {
            pairs.push(("page", p.to_string()));
        }
        let path = if pairs.is_empty() {
            "/contacts".to_string()
        } else {
            format!("/contacts?{}", build_query(&pairs))
        };
        let data = aircall_req(ctx, "GET", &path, None, false).await?;
        let contacts: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "contacts"))?
            .iter()
            .map(|v| as_obj_or_empty(Some(v)))
            .collect();
        let meta = prop(&data, "meta");
        Ok(json!({
            "contacts": contacts,
            "total": crate::connectors::groups::g6a::common::f64_to_json(num_val(meta.and_then(|m| prop(m, "total")), 0.0)),
            "currentPage": crate::connectors::groups::g6a::common::f64_to_json(num_val(meta.and_then(|m| prop(m, "current_page")), 1.0)),
        }))
    })
}

fn run_create_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({
            "phone_numbers": [{ "label": "Work", "value": req_str_input(ctx, "phoneNumber") }],
            "first_name": req_str_input(ctx, "firstName"),
            "last_name": req_str_input(ctx, "lastName"),
        });
        let data = aircall_req(ctx, "POST", "/contacts", Some(&body), true).await?;
        let contact = as_obj_or_empty(prop(&data, "contact").or(Some(&data)));
        let id = written_id(VENDOR, NAME, prop(&contact, "id"))?;
        Ok(json!({
            "id": id,
            "firstName": prop(&contact, "first_name").cloned().unwrap_or(Value::Null),
            "lastName": prop(&contact, "last_name").cloned().unwrap_or(Value::Null),
            "phoneNumbers": prop(&contact, "phone_numbers").cloned().unwrap_or_else(|| json!([])),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("aircall.aircall_api_request", 1, run_api_request),
        action_entry("aircall.aircall_list_calls", 1, RepeatSafety::ReadOnly, run_list_calls),
        action_entry("aircall.aircall_get_call", 2, RepeatSafety::ReadOnly, run_get_call),
        action_entry("aircall.aircall_list_contacts", 1, RepeatSafety::ReadOnly, run_list_contacts),
        action_entry("aircall.aircall_create_contact", 1, RepeatSafety::Unsafe, run_create_contact),
    ]
}
