//! Auth0 native G6b actions:
//! - `auth0.auth0_api_request@1`
//! - `auth0.auth0_create_user@2`
//! - `auth0.auth0_list_connections@2`
//! - `auth0.auth0_list_users@2`
//!
//! `auth0.auth0_get_user@1` is declarative in `g6b/mod.rs`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, opt_str_input, req_str_input,
    written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, js_as_record, redact_basic_bearer, redact_json_field,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::{encode_uri_component, passthrough_entry};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "auth0";
const TIMEOUT_MS: u64 = 30_000;

fn redact_auth0(s: &str) -> String {
    let s = redact_basic_bearer(s);
    redact_json_field(&s, "accessToken")
}

fn auth0_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let domain = cred_str(conn, "domain");
    let token = cred_str(conn, "accessToken");
    let host = CheckedHost::from_bare_hostname(VENDOR, "domain", domain)?;
    Ok((format!("{}/api/v2", host.as_str()), token.to_string()))
}

fn auth0_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let msg = reply
        .json
        .as_ref()
        .and_then(|j| {
            prop(j, "message")
                .or_else(|| prop(j, "error"))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Auth0 API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_auth0(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

async fn list_page(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    token: &str,
    path: &str,
    field: &str,
    per_page: i64,
) -> Result<(Vec<Value>, String), ConnectorError> {
    let cursor_str = opt_str_input(ctx, "cursor").unwrap_or("");
    let page = if cursor_str.is_empty() {
        0.0_f64
    } else {
        match cursor_str.trim().parse::<f64>() {
            Ok(n) if n.is_finite() && n.fract() == 0.0 && n >= 0.0 => n,
            _ => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cursor must be the Next Cursor of an earlier page.",
                ));
            }
        }
    };
    let page_str = crate::hash::format_js_number(page);
    let sep = if path.contains('?') { '&' } else { '?' };
    let url = format!("{base_url}{path}{sep}per_page={per_page}&page={page_str}&include_totals=true");
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[ConnectorAuth::prefixed_authorization("Bearer", token)],
        &[],
        None,
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(auth0_status_error(&reply, ctx.now_ms()));
    }
    let raw = require_json_reply(VENDOR, "Auth0", false, true, &reply)?;
    let answer = js_as_record(&raw);
    let items: Vec<Value> = list_in(VENDOR, "Auth0", prop(&answer, field))?
        .iter()
        .map(js_as_record)
        .collect();
    let start = num_val(prop(&answer, "start"), 0.0);
    let total = num_val(prop(&answer, "total"), 0.0);
    let is_last = items.is_empty() || (start + items.len() as f64) >= total;
    let next_cursor = if is_last {
        String::new()
    } else {
        crate::hash::format_js_number(page + 1.0)
    };
    Ok((items, next_cursor))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = auth0_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Auth0 API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn create_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = auth0_creds(ctx)?;
        let connection = opt_str_input(ctx, "connection")
            .unwrap_or("Username-Password-Authentication");
        let body = json!({
            "email": req_str_input(ctx, "email"),
            "password": req_str_input(ctx, "password"),
            "connection": connection,
        });
        let url = format!("{base_url}/users");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            Some(&body),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(auth0_status_error(&reply, ctx.now_ms()));
        }
        let raw = require_json_reply(VENDOR, "Auth0", true, true, &reply)?;
        let user = js_as_record(&raw);
        let _ = written_id(VENDOR, "Auth0", prop(&user, "user_id"))?;
        Ok(json!({ "user": user }))
    })
}

fn list_connections<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = auth0_creds(ctx)?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(50);
        let (connections, next_cursor) =
            list_page(ctx, &base_url, &token, "/connections", "connections", per_page).await?;
        Ok(json!({
            "connections": connections,
            "nextCursor": next_cursor,
        }))
    })
}

fn list_users<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = auth0_creds(ctx)?;
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(50);
        let engine = opt_str_input(ctx, "searchEngine").unwrap_or("v3");
        let mut path = format!("/users?search_engine={}", encode_uri_component(engine));
        if let Some(q) = opt_str_input(ctx, "query").filter(|s| !s.is_empty()) {
            path.push_str("&q=");
            path.push_str(&encode_uri_component(q));
        }
        let (users, next_cursor) =
            list_page(ctx, &base_url, &token, &path, "users", per_page).await?;
        Ok(json!({
            "users": users,
            "nextCursor": next_cursor,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("auth0.auth0_api_request", 1, api_request),
        action_entry(
            "auth0.auth0_create_user",
            2,
            RepeatSafety::Unsafe,
            create_user,
        ),
        action_entry(
            "auth0.auth0_list_connections",
            2,
            RepeatSafety::ReadOnly,
            list_connections,
        ),
        action_entry(
            "auth0.auth0_list_users",
            2,
            RepeatSafety::ReadOnly,
            list_users,
        ),
    ]
}
