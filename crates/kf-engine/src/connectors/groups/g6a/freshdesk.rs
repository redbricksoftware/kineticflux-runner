//! Freshdesk native G6a actions:
//! - `freshdesk.freshdesk_api_request@1`
//! - `freshdesk.freshdesk_create_ticket@1`
//! - `freshdesk.freshdesk_get_ticket@2`
//! - `freshdesk.freshdesk_list_tickets@1`
//! - `freshdesk.freshdesk_update_ticket@2`

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::connectors::blank_text::blank_to_undefined;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, fresh_message, http_status_error, js_num_val, redact_basic_bearer,
    redact_json_field, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{CheckedHost, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "freshdesk";
const TIMEOUT_MS: u64 = 30_000;

fn redact_fd(s: &str) -> String {
    let s = redact_basic_bearer(s);
    redact_json_field(&s, "apiKey")
}

fn fd_host(ctx: &ConnectorContext<'_>) -> Result<(CheckedHost, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let subdomain = cred_str(conn, "subdomain");
    let api_key = cred_str(conn, "apiKey");
    let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".freshdesk.com")?;
    Ok((host, api_key.to_string()))
}

fn fd_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
    retryable_override: Option<bool>,
) -> ConnectorError {
    let msg = fresh_message(reply.json.as_ref())
        .unwrap_or_else(|| format!("Freshdesk API error: {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_fd(&msg),
        &reply.headers,
        now_ms,
        retryable_override,
    )
}

fn map_ticket(data: &Value, writes: bool) -> Result<Value, ConnectorError> {
    let id = if writes {
        written_id(VENDOR, "Freshdesk", prop(data, "id"))?
    } else {
        found_id(VENDOR, "Freshdesk", prop(data, "id"))?
    };
    let desc = prop(data, "description_text").or_else(|| prop(data, "description"));
    let req_email = prop(data, "requester")
        .and_then(|r| prop(r, "email"))
        .or_else(|| prop(data, "email"));
    Ok(json!({
        "id": js_num_val(Some(&id)),
        "subject": str_val(prop(data, "subject"), ""),
        "description": str_val(desc, ""),
        "status": js_num_val(prop(data, "status")),
        "priority": js_num_val(prop(data, "priority")),
        "requesterEmail": str_val(req_email, ""),
        "createdAt": str_val(prop(data, "created_at"), ""),
        "updatedAt": str_val(prop(data, "updated_at"), ""),
    }))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, api_key) = fd_host(ctx)?;
        let base_url = format!("{}/api/v2", host.as_str());
        let basic = format!("Basic {}", B64_STD.encode(format!("{api_key}:X").as_bytes()));
        run_dynamic_passthrough(
            VENDOR,
            "Freshdesk API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn create_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, api_key) = fd_host(ctx)?;
        let mut body = Map::new();
        body.insert(
            "email".to_string(),
            Value::String(req_str_input(ctx, "email").to_string()),
        );
        body.insert(
            "subject".to_string(),
            Value::String(req_str_input(ctx, "subject").to_string()),
        );
        body.insert(
            "description".to_string(),
            Value::String(req_str_input(ctx, "description").to_string()),
        );
        body.insert(
            "priority".to_string(),
            json!(opt_i64_input(ctx, "priority").unwrap_or(1)),
        );
        body.insert(
            "status".to_string(),
            json!(opt_i64_input(ctx, "status").unwrap_or(2)),
        );
        if let Some(t) = opt_str_input(ctx, "type") {
            body.insert("type".to_string(), Value::String(t.to_string()));
        }

        let url = format!("{}/api/v2/tickets", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[basic_auth(&api_key, "X")],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(fd_status_error(&reply, ctx.now_ms(), Some(false)));
        }
        let data = require_json_reply(VENDOR, "Freshdesk", true, true, &reply)?;
        let t = map_ticket(&data, true)?;
        Ok(json!({
            "id": t["id"],
            "subject": t["subject"],
            "status": t["status"],
            "priority": t["priority"],
            "createdAt": t["createdAt"],
        }))
    })
}

fn get_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, api_key) = fd_host(ctx)?;
        let ticket_id = opt_i64_input(ctx, "ticketId").unwrap_or(0);
        let tid_seg = path_seg(VENDOR, "ticketId", &ticket_id.to_string())?;
        let url = format!("{}/api/v2/tickets/{tid_seg}?include=requester", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "X")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(fd_status_error(&reply, ctx.now_ms(), None));
        }
        let data = require_json_reply(VENDOR, "Freshdesk", false, true, &reply)?;
        map_ticket(&data, false)
    })
}

fn list_tickets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, api_key) = fd_host(ctx)?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(30);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let order_by = opt_str_input(ctx, "orderBy").unwrap_or("created_at");
        let order_type = opt_str_input(ctx, "orderType").unwrap_or("desc");
        let qs = build_query(&[
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
            ("order_by", order_by.to_string()),
            ("order_type", order_type.to_string()),
        ]);
        let url = format!("{}/api/v2/tickets?{qs}", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "X")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(fd_status_error(&reply, ctx.now_ms(), None));
        }
        let data = require_json_reply(VENDOR, "Freshdesk", false, true, &reply)?;
        let tickets: Vec<Value> = list_in(VENDOR, "Freshdesk", Some(&data))?
            .iter()
            .map(|t| {
                json!({
                    "id": js_num_val(prop(t, "id")),
                    "subject": str_val(prop(t, "subject"), ""),
                    "status": js_num_val(prop(t, "status")),
                    "priority": js_num_val(prop(t, "priority")),
                    "createdAt": str_val(prop(t, "created_at"), ""),
                })
            })
            .collect();
        let count = tickets.len();
        Ok(json!({
            "tickets": tickets,
            "count": count,
        }))
    })
}

fn update_ticket<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, api_key) = fd_host(ctx)?;
        let cleaned = blank_to_undefined(ctx.inputs, &["subject", "description"]);
        let ticket_id = opt_i64_input(ctx, "ticketId").unwrap_or(0);
        let tid_seg = path_seg(VENDOR, "ticketId", &ticket_id.to_string())?;

        let mut body = Map::new();
        if let Some(s) = cleaned.get("subject").and_then(Value::as_str) {
            body.insert("subject".to_string(), Value::String(s.to_string()));
        }
        if let Some(d) = cleaned.get("description").and_then(Value::as_str) {
            body.insert("description".to_string(), Value::String(d.to_string()));
        }
        if let Some(p) = opt_i64_input(ctx, "priority") {
            body.insert("priority".to_string(), json!(p));
        }
        if let Some(st) = opt_i64_input(ctx, "status") {
            body.insert("status".to_string(), json!(st));
        }
        if let Some(a) = opt_i64_input(ctx, "assigneeId") {
            body.insert("responder_id".to_string(), json!(a));
        }

        let url = format!("{}/api/v2/tickets/{tid_seg}", host.as_str());
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "PUT",
            &[basic_auth(&api_key, "X")],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(fd_status_error(&reply, ctx.now_ms(), None));
        }
        let data = require_json_reply(VENDOR, "Freshdesk", true, true, &reply)?;
        let id = written_id(VENDOR, "Freshdesk", prop(&data, "id"))?;
        Ok(json!({
            "id": js_num_val(Some(&id)),
            "subject": str_val(prop(&data, "subject"), ""),
            "status": js_num_val(prop(&data, "status")),
            "priority": js_num_val(prop(&data, "priority")),
            "updatedAt": str_val(prop(&data, "updated_at"), ""),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("freshdesk.freshdesk_api_request", 1, api_request),
        action_entry(
            "freshdesk.freshdesk_create_ticket",
            1,
            RepeatSafety::Unsafe,
            create_ticket,
        ),
        action_entry(
            "freshdesk.freshdesk_get_ticket",
            2,
            RepeatSafety::ReadOnly,
            get_ticket,
        ),
        action_entry(
            "freshdesk.freshdesk_list_tickets",
            1,
            RepeatSafety::ReadOnly,
            list_tickets,
        ),
        action_entry(
            "freshdesk.freshdesk_update_ticket",
            2,
            RepeatSafety::Idempotent,
            update_ticket,
        ),
    ]
}
