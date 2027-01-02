//! ConnectWise Manage native G6a actions:
//! - `connectwise.connectwise_api_request@1`
//! - `connectwise.connectwise_create_ticket@1`
//! - `connectwise.connectwise_get_ticket@1`
//! - `connectwise.connectwise_list_companies@1`
//! - `connectwise.connectwise_list_tickets@1`

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, opt_i64_input, opt_str_input,
    path_seg, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{CheckedHost, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "connectwise";
const TIMEOUT_MS: u64 = 30_000;

fn redact_cw(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_CLIENT: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"(?i)Authorization:\s*Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Authorization: Basic [REDACTED]");
    RE_CLIENT
        .get_or_init(|| Regex::new(r"(?i)clientId:\s*[^\s,}]+").unwrap())
        .replace_all(&s1, "clientId: [REDACTED]")
        .into_owned()
}

struct CwCreds {
    base_url: String,
    basic_header: String,
    client_id: String,
}

fn cw_creds(ctx: &ConnectorContext<'_>) -> Result<CwCreds, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let site_url = cred_str(conn, "siteUrl").trim_end_matches('/');
    let company_id = cred_str(conn, "companyId");
    let public_key = cred_str(conn, "publicKey");
    let private_key = cred_str(conn, "privateKey");
    let client_id = cred_str(conn, "clientId");
    let host = CheckedHost::from_bare_hostname(VENDOR, "siteUrl", site_url)?;
    let raw = format!("{company_id}+{public_key}:{private_key}");
    let basic_header = format!("Basic {}", B64_STD.encode(raw.as_bytes()));
    Ok(CwCreds {
        base_url: format!("{}/v4_6_release/apis/3.0", host.as_str()),
        basic_header,
        client_id: client_id.to_string(),
    })
}

fn cw_auth(c: &CwCreds) -> [ConnectorAuth; 2] {
    [
        ConnectorAuth::raw_authorization(c.basic_header.clone()),
        ConnectorAuth::header("clientId", c.client_id.clone()),
    ]
}

fn cw_status_error(
    status: u16,
    json_body: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let first_err = json_body
        .and_then(|j| prop(j, "errors"))
        .map(as_array)
        .and_then(|arr| arr.first())
        .and_then(|e| prop(e, "message"))
        .and_then(Value::as_str);
    let msg = first_err
        .or_else(|| {
            json_body
                .and_then(|j| prop(j, "message"))
                .and_then(Value::as_str)
        })
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("ConnectWise API error: {status}"));
    http_status_error(VENDOR, status, redact_cw(&msg), headers, now_ms, None)
}

fn nested_name(obj: &Value, field: &str) -> Value {
    prop(obj, field)
        .and_then(|v| prop(v, "name"))
        .cloned()
        .unwrap_or(Value::Null)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let site_url = cred_str(conn, "siteUrl").trim_end_matches('/');
        let company_id = cred_str(conn, "companyId");
        let public_key = cred_str(conn, "publicKey");
        let private_key = cred_str(conn, "privateKey");
        let client_id = cred_str(conn, "clientId");
        let raw = format!("{company_id}+{public_key}:{private_key}");
        let basic_header = format!("Basic {}", B64_STD.encode(raw.as_bytes()));
        let base_url = format!("https://{site_url}/v4_6_release/apis/3.0");
        run_dynamic_passthrough(
            VENDOR,
            "ConnectWise API Request",
            &base_url,
            vec![
                ("Authorization".to_string(), basic_header),
                ("clientId".to_string(), client_id.to_string()),
            ],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn create_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = cw_creds(ctx)?;
        let summary = opt_str_input(ctx, "summary").unwrap_or("");
        let company_id = opt_i64_input(ctx, "companyId").unwrap_or(0);
        let mut body = Map::new();
        body.insert("summary".to_string(), Value::String(summary.to_string()));
        body.insert("company".to_string(), json!({ "id": company_id }));
        if let Some(p) = opt_str_input(ctx, "priority").filter(|s| !s.trim().is_empty()) {
            body.insert("priority".to_string(), json!({ "name": p }));
        }
        if let Some(s) = opt_str_input(ctx, "status").filter(|s| !s.trim().is_empty()) {
            body.insert("status".to_string(), json!({ "name": s }));
        }
        let url = format!("{}/service/tickets", creds.base_url);
        let auth = cw_auth(&creds);
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &auth,
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cw_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let ticket = require_json_reply(VENDOR, "ConnectWise", true, false, &reply)?;
        let _ = written_id(VENDOR, "ConnectWise", prop(&ticket, "id"))?;
        Ok(json!({
            "id": prop(&ticket, "id").cloned().unwrap_or(Value::Null),
            "summary": prop(&ticket, "summary").cloned().unwrap_or(Value::Null),
            "status": nested_name(&ticket, "status"),
            "priority": nested_name(&ticket, "priority"),
            "company": nested_name(&ticket, "company"),
            "ticket": ticket,
        }))
    })
}

fn get_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = cw_creds(ctx)?;
        let ticket_id = opt_i64_input(ctx, "ticketId").unwrap_or(0);
        let seg = path_seg(VENDOR, "ticketId", &ticket_id.to_string())?;
        let url = format!("{}/service/tickets/{seg}", creds.base_url);
        let auth = cw_auth(&creds);
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &auth,
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cw_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let ticket = require_json_reply(VENDOR, "ConnectWise", false, false, &reply)?;
        let _ = found_id(VENDOR, "ConnectWise", prop(&ticket, "id"))?;
        Ok(json!({
            "id": prop(&ticket, "id").cloned().unwrap_or(Value::Null),
            "summary": prop(&ticket, "summary").cloned().unwrap_or(Value::Null),
            "status": nested_name(&ticket, "status"),
            "priority": nested_name(&ticket, "priority"),
            "company": nested_name(&ticket, "company"),
            "contact": nested_name(&ticket, "contact"),
            "severity": prop(&ticket, "severity").cloned().unwrap_or(Value::Null),
            "impact": prop(&ticket, "impact").cloned().unwrap_or(Value::Null),
            "ticket": ticket,
        }))
    })
}

fn list_companies<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = cw_creds(ctx)?;
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(25);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("pageSize", page_size.to_string()),
            ("page", page.to_string()),
        ]);
        let url = format!("{}/company/companies?{qs}", creds.base_url);
        let auth = cw_auth(&creds);
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &auth,
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cw_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let companies = require_json_reply(VENDOR, "ConnectWise", false, false, &reply)?;
        if !companies.is_array() {
            return Err(unreadable_answer(VENDOR, "ConnectWise", false, false));
        }
        let count = companies.as_array().map(Vec::len).unwrap_or(0);
        Ok(json!({
            "companies": companies,
            "count": count,
        }))
    })
}

fn list_tickets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let creds = cw_creds(ctx)?;
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(25);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[
            ("pageSize", page_size.to_string()),
            ("page", page.to_string()),
        ]);
        let url = format!("{}/service/tickets?{qs}", creds.base_url);
        let auth = cw_auth(&creds);
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &auth,
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cw_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
            ));
        }
        let tickets = require_json_reply(VENDOR, "ConnectWise", false, false, &reply)?;
        if !tickets.is_array() {
            return Err(unreadable_answer(VENDOR, "ConnectWise", false, false));
        }
        let count = tickets.as_array().map(Vec::len).unwrap_or(0);
        Ok(json!({
            "tickets": tickets,
            "count": count,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("connectwise.connectwise_api_request", 1, api_request),
        action_entry(
            "connectwise.connectwise_create_ticket",
            1,
            RepeatSafety::Unsafe,
            create_ticket,
        ),
        action_entry(
            "connectwise.connectwise_get_ticket",
            1,
            RepeatSafety::ReadOnly,
            get_ticket,
        ),
        action_entry(
            "connectwise.connectwise_list_companies",
            1,
            RepeatSafety::ReadOnly,
            list_companies,
        ),
        action_entry(
            "connectwise.connectwise_list_tickets",
            1,
            RepeatSafety::ReadOnly,
            list_tickets,
        ),
    ]
}
