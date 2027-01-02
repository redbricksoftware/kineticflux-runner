//! Group G10: Zoho Desk (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    assert_public_https_url, list_in_owned, path_seg_js,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zoho-desk";
const NAME: &str = "Zoho Desk";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Zoho-oauthtoken\s+\S+").unwrap())
        .replace_all(s, "Zoho-oauthtoken [REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE3
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""accessToken": "[REDACTED]""#)
        .into_owned()
}

async fn zd_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = cred_str(conn, "baseUrl");
    assert_public_https_url(ctx, base, "zoho-desk.baseUrl", VENDOR)?;
    let auth = [
        ConnectorAuth::raw_authorization(format!("Zoho-oauthtoken {}", cred_str(conn, "accessToken"))),
        ConnectorAuth::header("orgId", cred_str(conn, "orgId")),
    ];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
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
            .unwrap_or_else(|| format!("Zoho Desk API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    if reply.status == 204 {
        return Ok(if method == "GET" { json!({ "data": [] }) } else { json!({}) });
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn map_ticket(data: &Value) -> Value {
    json!({
        "id": str_val(prop(data, "id"), ""),
        "ticketNumber": str_val(prop(data, "ticketNumber"), ""),
        "subject": str_val(prop(data, "subject"), ""),
        "description": str_val(prop(data, "description"), ""),
        "status": str_val(prop(data, "status"), ""),
        "priority": str_val(prop(data, "priority"), ""),
        "channel": str_val(prop(data, "channel"), ""),
        "departmentId": str_val(prop(data, "departmentId"), ""),
        "contactId": str_val(prop(data, "contactId"), ""),
        "createdTime": str_val(prop(data, "createdTime"), ""),
        "modifiedTime": str_val(prop(data, "modifiedTime"), ""),
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = cred_str(conn, "baseUrl");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[("Accept", "application/json")],
            None,
            vec![
                (
                    "Authorization".to_string(),
                    format!("Zoho-oauthtoken {}", cred_str(conn, "accessToken")),
                ),
                ("orgId".to_string(), cred_str(conn, "orgId").to_string()),
            ],
            Vec::new(),
        )
        .await
    })
}

fn run_create_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("subject".to_string(), json!(req_str_input(ctx, "subject")));
        body.insert(
            "departmentId".to_string(),
            json!(crate::input_schema::js_trim(req_str_input(ctx, "departmentId"))),
        );
        body.insert(
            "contactId".to_string(),
            json!(crate::input_schema::js_trim(req_str_input(ctx, "contactId"))),
        );
        if let Some(d) = ctx.inputs.get("description").and_then(Value::as_str) {
            body.insert("description".to_string(), json!(d));
        }
        let priority = ctx.inputs.get("priority").and_then(Value::as_str).unwrap_or("Medium");
        let status = ctx.inputs.get("status").and_then(Value::as_str).unwrap_or("Open");
        let channel = ctx.inputs.get("channel").and_then(Value::as_str).unwrap_or("Web");
        body.insert("priority".to_string(), json!(priority));
        body.insert("status".to_string(), json!(status));
        body.insert("channel".to_string(), json!(channel));
        let data = zd_req(ctx, "POST", "/tickets", Some(&Value::Object(body)), true).await?;
        let mut ticket = map_ticket(&data);
        let id = written_id(VENDOR, NAME, prop(&ticket, "id"))?;
        ticket.as_object_mut().unwrap().insert("id".to_string(), id);
        Ok(ticket)
    })
}

fn run_get_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tid = path_seg_js(VENDOR, "ticketId", req_str_input(ctx, "ticketId"))?;
        let data = zd_req(ctx, "GET", &format!("/tickets/{tid}"), None, false).await?;
        let ticket = map_ticket(&data);
        found_id(VENDOR, NAME, prop(&ticket, "id"))?;
        Ok(ticket)
    })
}

fn run_list_tickets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let from = opt_i64_input(ctx, "from").unwrap_or(0);
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let data = zd_req(ctx, "GET", &format!("/tickets?from={from}&limit={limit}"), None, false).await?;
        let tickets: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "data"))?
            .into_iter()
            .map(|t| {
                json!({
                    "id": str_val(prop(&t, "id"), ""),
                    "ticketNumber": str_val(prop(&t, "ticketNumber"), ""),
                    "subject": str_val(prop(&t, "subject"), ""),
                    "status": str_val(prop(&t, "status"), ""),
                    "priority": str_val(prop(&t, "priority"), ""),
                    "createdTime": str_val(prop(&t, "createdTime"), ""),
                })
            })
            .collect();
        let count = tickets.len();
        Ok(json!({ "tickets": tickets, "count": count }))
    })
}

fn run_list_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let from = opt_i64_input(ctx, "from").unwrap_or(0);
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let data = zd_req(ctx, "GET", &format!("/contacts?from={from}&limit={limit}"), None, false).await?;
        let contacts: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "data"))?
            .into_iter()
            .map(|c| {
                json!({
                    "id": str_val(prop(&c, "id"), ""),
                    "firstName": str_val(prop(&c, "firstName"), ""),
                    "lastName": str_val(prop(&c, "lastName"), ""),
                    "email": str_val(prop(&c, "email"), ""),
                    "phone": str_val(prop(&c, "phone"), ""),
                    "accountId": str_val(prop(&c, "accountId"), ""),
                    "createdTime": str_val(prop(&c, "createdTime"), ""),
                })
            })
            .collect();
        let count = contacts.len();
        Ok(json!({ "contacts": contacts, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("zoho-desk.zoho_desk_api_request", 1, run_api_request),
        action_entry("zoho-desk.zoho_desk_create_ticket", 2, RepeatSafety::Unsafe, run_create_ticket),
        action_entry("zoho-desk.zoho_desk_get_ticket", 1, RepeatSafety::ReadOnly, run_get_ticket),
        action_entry("zoho-desk.zoho_desk_list_contacts", 1, RepeatSafety::ReadOnly, run_list_contacts),
        action_entry("zoho-desk.zoho_desk_list_tickets", 1, RepeatSafety::ReadOnly, run_list_tickets),
    ]
}
