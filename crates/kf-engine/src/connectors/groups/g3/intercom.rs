//! Group G3: Intercom (7 actions, replacing `intercom-client` over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, build_query, cred_str, found_id, opt_i64_input, opt_nonempty_str,
    opt_truthy_str, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g3::common::{g3_arr, g3_transport_err, send_g3_http};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::rate_limit_wait::{rate_limit_delay, retry_jitter_unit, sleep_retry_cancellable};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "intercom";
const DISPLAY: &str = "Intercom";
const BASE: &str = "https://api.intercom.io";
const API_VERSION: &str = "2.11";
const EXPECTED_AUTH: &[&str] = &["INTERCOM_ACCESS_TOKEN", "INTERCOM_OAUTH2"];

fn apply_ic_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "accessToken")))],
        Vec::new(),
    ))
}

const IC_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Intercom API Request",
    base_url: BASE,
    auth_types: EXPECTED_AUTH,
    default_headers: &[("Accept", "application/json"), ("Intercom-Version", API_VERSION)],
    path_allow_pattern: None,
    apply_auth: apply_ic_auth,
};

fn redact_ic(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap()).replace_all(s, "Bearer [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap()).replace_all(&s1, "Basic [REDACTED]").into_owned()
}

fn require_ic_token<'a>(ctx: &'a ConnectorContext<'_>) -> Result<&'a str, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    if conn.auth_type != "INTERCOM_ACCESS_TOKEN" && conn.auth_type != "INTERCOM_OAUTH2" {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Expected INTERCOM_ACCESS_TOKEN or INTERCOM_OAUTH2 auth, but connector instance resolved to {}",
                conn.auth_type
            ),
        ));
    }
    Ok(cred_str(conn, "accessToken"))
}

fn format_ic_sdk_error(status: u16, body: &[u8]) -> String {
    let pretty = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
    let prefix = match status {
        401 => "UnauthorizedError\n",
        403 => "ForbiddenError\n",
        404 => "NotFoundError\n",
        422 => "UnprocessableEntityError\n",
        _ => "",
    };
    redact_ic(&format!("{prefix}Status code: {status}\nBody: {pretty}"))
}

fn wrap_ic_http(status: u16, body: &[u8]) -> ConnectorError {
    let msg = format_ic_sdk_error(status, body);
    let mut err = match status {
        401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            if let Ok(v) = serde_json::from_slice::<Value>(body) {
                let ra = v.get("retry-after").or_else(|| v.get("Retry-After"));
                if let Some(n) = ra.and_then(Value::as_f64).filter(|&x| x > 0.0) {
                    e.retry_after_ms = Some((n * 1000.0) as u64);
                } else if let Some(s) = ra.and_then(Value::as_str) {
                    if let Ok(n) = s.trim().parse::<f64>() {
                        if n > 0.0 {
                            e.retry_after_ms = Some((n * 1000.0) as u64);
                        }
                    }
                }
            }
            e
        }
        s if s >= 500 => {
            let mut e = ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg);
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
    };
    err.status = Some(status);
    err
}

/// `getRetryDelayFromHeaders` of the SDK of Intercom.
fn sdk_retry_delay(ctx: &ConnectorContext<'_>, headers: &HashMap<String, String>, attempt: usize) -> u64 {
    const LONGEST: u64 = 60_000;
    if let Some(wait) = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), ctx.now_ms()).filter(|ms| *ms > 0) {
        return wait.min(LONGEST);
    }
    let reset = headers.get("x-ratelimit-reset").and_then(|v| v.trim().parse::<i64>().ok());
    if let Some(wait) = reset.and_then(|s| u64::try_from(s.saturating_mul(1000) - ctx.now_ms()).ok()).filter(|ms| *ms > 0) {
        return (wait.min(LONGEST) as f64 * (1.0 + retry_jitter_unit(ctx) * 0.2)) as u64;
    }
    ((1000u64 << attempt).min(LONGEST) as f64 * (1.0 + (retry_jitter_unit(ctx) - 0.5) * 0.2)) as u64
}

#[allow(clippy::too_many_arguments)]
async fn ic_fetch(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
    max_retries: usize,
    max_429_retries: usize,
) -> Result<Value, ConnectorError> {
    let auth = ConnectorAuth::Bearer(token.to_string());
    let mut last_err = None;
    let max_attempts = max_retries.max(max_429_retries);
    for attempt in 0..=max_attempts {
        let mut hdrs = HashMap::new();
        hdrs.insert("Accept".to_string(), "*/*".to_string());
        hdrs.insert("Intercom-Version".to_string(), API_VERSION.to_string());
        if body.is_some() {
            hdrs.insert("Content-Type".to_string(), "application/json".to_string());
        }
        let reply = send_g3_http(ctx, method, url, hdrs, body.clone(), Some(&auth))
            .await
            .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
        if reply.status >= 400 {
            let can_retry = if reply.status == 429 {
                attempt < max_429_retries
            } else {
                (reply.status == 408 || reply.status >= 500) && attempt < max_retries
            };
            let err = wrap_ic_http(reply.status, &reply.body);
            let delay = if !can_retry {
                None
            } else if max_retries > 0 {
                Some(sdk_retry_delay(ctx, &reply.headers, attempt))
            } else {
                rate_limit_delay(attempt, 1000, err.retry_after_ms)
            };
            let Some(delay) = delay else {
                return Err(err);
            };
            sleep_retry_cancellable(ctx, delay).await.map_err(|e| g3_transport_err(VENDOR, e, writes))?;
            continue;
        }
        if reply.body.is_empty() {
            let empty = writes || reply.status != 204;
            return Err(unreadable_answer(VENDOR, DISPLAY, writes, empty));
        }
        let val = serde_json::from_slice::<Value>(&reply.body)
            .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))?;
        if !val.is_object() {
            return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
        }
        return Ok(val);
    }
    Err(last_err.take().unwrap_or_else(|| unreadable_answer(VENDOR, DISPLAY, writes, false)))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&IC_PT, ctx).await })
}

fn run_create_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = require_ic_token(ctx)?;
        let mut body = Map::new();
        body.insert("role".to_string(), json!(opt_nonempty_str(ctx, "role").unwrap_or("lead")));
        if let Some(v) = opt_nonempty_str(ctx, "email") {
            body.insert("email".to_string(), json!(v));
        }
        if let Some(v) = opt_nonempty_str(ctx, "name") {
            body.insert("name".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "phone") {
            body.insert("phone".to_string(), json!(v));
        }
        if let Some(ca) = ctx.inputs.get("customAttributes").filter(|v| !v.is_null()) {
            body.insert("custom_attributes".to_string(), ca.clone());
        }
        let contact = ic_fetch(
            ctx,
            token,
            "POST",
            &format!("{BASE}/contacts"),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
            0,
            3,
        )
        .await?;
        written_id(VENDOR, DISPLAY, contact.get("id"))?;
        Ok(json!({ "contact": contact }))
    })
}

fn run_find_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = require_ic_token(ctx)?;
        let cid = path_seg(VENDOR, "contactId", req_str_input(ctx, "contactId"))?;
        let contact = ic_fetch(
            ctx,
            token,
            "GET",
            &format!("{BASE}/contacts/{cid}"),
            None,
            false,
            2,
            2,
        )
        .await?;
        found_id(VENDOR, DISPLAY, contact.get("id"))?;
        Ok(json!({ "contact": contact }))
    })
}

fn run_list_conversations<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = require_ic_token(ctx)?;
        let mut url = format!("{BASE}/conversations");
        if let Some(pp) = opt_i64_input(ctx, "perPage") {
            url.push('?');
            url.push_str(&build_query(&[("per_page", pp.to_string())]));
        }
        let data = ic_fetch(ctx, token, "GET", &url, None, false, 2, 2).await?;
        let conversations = g3_arr(prop(&data, "conversations"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?
            .clone();
        let mut out = Map::new();
        out.insert("conversations".to_string(), Value::Array(conversations));
        if let Some(tc) = data.get("total_count").filter(|v| v.is_number()) {
            out.insert("totalCount".to_string(), tc.clone());
        }
        Ok(Value::Object(out))
    })
}

fn run_reply_conversation<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = require_ic_token(ctx)?;
        let cid = path_seg(VENDOR, "conversationId", req_str_input(ctx, "conversationId"))?;
        let payload = json!({
            "message_type": opt_nonempty_str(ctx, "messageType").unwrap_or("comment"),
            "type": "admin",
            "admin_id": req_str_input(ctx, "adminId"),
            "body": req_str_input(ctx, "body"),
        });
        let conv = ic_fetch(
            ctx,
            token,
            "POST",
            &format!("{BASE}/conversations/{cid}/reply"),
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
            0,
            3,
        )
        .await?;
        written_id(VENDOR, DISPLAY, conv.get("id"))?;
        Ok(json!({ "conversation": conv }))
    })
}

fn run_search_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = require_ic_token(ctx)?;
        let mut payload = Map::new();
        let val_str = match ctx.inputs.get("value") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        };
        payload.insert(
            "query".to_string(),
            json!({
                "field": req_str_input(ctx, "field"),
                "operator": req_str_input(ctx, "operator"),
                "value": val_str,
            }),
        );
        if let Some(pp) = opt_i64_input(ctx, "perPage") {
            payload.insert("pagination".to_string(), json!({ "per_page": pp }));
        }
        let data = ic_fetch(
            ctx,
            token,
            "POST",
            &format!("{BASE}/contacts/search"),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(payload)).unwrap())),
            false,
            2,
            2,
        )
        .await?;
        let contacts = g3_arr(prop(&data, "data"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?
            .clone();
        let mut out = Map::new();
        out.insert("contacts".to_string(), Value::Array(contacts));
        if let Some(tc) = data.get("total_count").filter(|v| v.is_number()) {
            out.insert("totalCount".to_string(), tc.clone());
        }
        Ok(Value::Object(out))
    })
}

fn run_update_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let token = require_ic_token(ctx)?;
        let cid = path_seg(VENDOR, "contactId", req_str_input(ctx, "contactId"))?;
        let mut body = Map::new();
        if let Some(v) = opt_nonempty_str(ctx, "email") {
            body.insert("email".to_string(), json!(v));
        }
        if let Some(v) = opt_nonempty_str(ctx, "name") {
            body.insert("name".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "phone") {
            body.insert("phone".to_string(), json!(v));
        }
        if let Some(v) = opt_nonempty_str(ctx, "role") {
            body.insert("role".to_string(), json!(v));
        }
        if let Some(ca) = ctx.inputs.get("customAttributes").filter(|v| !v.is_null()) {
            body.insert("custom_attributes".to_string(), ca.clone());
        }
        let contact = ic_fetch(
            ctx,
            token,
            "PUT",
            &format!("{BASE}/contacts/{cid}"),
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())),
            true,
            2,
            2,
        )
        .await?;
        written_id(VENDOR, DISPLAY, contact.get("id"))?;
        Ok(json!({ "contact": contact }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("intercom.intercom_api_request", 1, run_api_request),
        action_entry("intercom.intercom-create-contact", 2, RepeatSafety::Unsafe, run_create_contact),
        action_entry("intercom.intercom-find-contact", 1, RepeatSafety::ReadOnly, run_find_contact),
        action_entry("intercom.intercom-list-conversations", 1, RepeatSafety::ReadOnly, run_list_conversations),
        action_entry("intercom.intercom-reply-conversation", 1, RepeatSafety::Unsafe, run_reply_conversation),
        action_entry("intercom.intercom-search-contacts", 1, RepeatSafety::ReadOnly, run_search_contacts),
        action_entry("intercom.intercom-update-contact", 2, RepeatSafety::Idempotent, run_update_contact),
    ]
}
