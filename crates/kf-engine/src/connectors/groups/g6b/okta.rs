//! Okta native G6b actions:
//! - `okta.okta_api_request@1`
//! - `okta.okta_assign_user_to_group@1`
//! - `okta.okta_create_user@1`
//! - `okta.okta_get_user@1`
//! - `okta.okta_list_users@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_bool_input,
    opt_i64_input, opt_str_input, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, redact_basic_bearer, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{
    message_text, parse_retry_after_ms_at, CheckedHost, ConnectorAuth, ConnectorError,
};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "okta";
const TIMEOUT_MS: u64 = 30_000;

fn redact_okta(s: &str) -> String {
    static RE_TOK: OnceLock<Regex> = OnceLock::new();
    static RE_SSWS: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_TOK
        .get_or_init(|| Regex::new(r"00[A-Za-z0-9_-]{20,}").unwrap())
        .replace_all(s, "[redacted-okta-token]");
    let s2 = RE_SSWS
        .get_or_init(|| Regex::new(r"SSWS\s+\S+").unwrap())
        .replace_all(&s1, "SSWS [REDACTED]");
    redact_basic_bearer(&s2)
}

fn okta_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    static RE_SCHEME: OnceLock<Regex> = OnceLock::new();
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let domain = cred_str(conn, "domain");
    let api_key = cred_str(conn, "apiKey");
    let clean = RE_SCHEME
        .get_or_init(|| Regex::new(r"(?i)^https?://").unwrap())
        .replace(js_trim(domain), "");
    let clean = clean.trim_end_matches('/');
    let host = CheckedHost::from_bare_hostname(VENDOR, "domain", clean)?;
    Ok((format!("{}/api/v1", host.as_str()), api_key.to_string()))
}

fn extract_reset_ms(raw: Option<&str>, now_ms: i64) -> Option<u64> {
    let val = raw?.trim().parse::<f64>().ok()?;
    if !val.is_finite() {
        return None;
    }
    let now_secs = (now_ms as f64) / 1000.0;
    let delay_ms = (val - now_secs).max(0.0) * 1000.0;
    Some(delay_ms.floor() as u64)
}

fn okta_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let msg = reply
        .json
        .as_ref()
        .and_then(|j| {
            prop(j, "errorSummary")
                .or_else(|| prop(j, "message"))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Okta API error: HTTP {}", reply.status));
    let (code, retryable, retry_after_ms) = match reply.status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => {
            let ra = extract_reset_ms(
                reply.headers.get("x-rate-limit-reset").map(String::as_str),
                now_ms,
            )
            .or_else(|| {
                parse_retry_after_ms_at(
                    reply.headers.get("retry-after").map(String::as_str),
                    now_ms,
                )
            });
            ("CONNECTOR_RATE_LIMITED", true, ra)
        }
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, None),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, redact_okta(&msg));
    err.retryable = retryable;
    err.status = Some(reply.status);
    err.retry_after_ms = retry_after_ms;
    err
}

fn normalize_user(raw: &Value) -> Value {
    let profile = prop(raw, "profile");
    let last_login = prop(raw, "lastLogin")
        .filter(|v| !v.is_null())
        .map(|v| Value::String(str_val(Some(v), "")))
        .unwrap_or(Value::Null);
    json!({
        "id": str_val(prop(raw, "id"), ""),
        "status": str_val(prop(raw, "status"), ""),
        "login": str_val(profile.and_then(|p| prop(p, "login")), ""),
        "email": str_val(profile.and_then(|p| prop(p, "email")), ""),
        "firstName": str_val(profile.and_then(|p| prop(p, "firstName")), ""),
        "lastName": str_val(profile.and_then(|p| prop(p, "lastName")), ""),
        "createdAt": str_val(prop(raw, "created"), ""),
        "lastLogin": last_login,
    })
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = okta_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Okta API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("SSWS {api_key}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn assign_user_to_group<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = okta_creds(ctx)?;
        let group_seg = path_seg(VENDOR, "groupId", req_str_input(ctx, "groupId"))?;
        let user_seg = path_seg(VENDOR, "userId", req_str_input(ctx, "userId"))?;
        let url = format!("{base_url}/groups/{group_seg}/users/{user_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "PUT",
            &[ConnectorAuth::prefixed_authorization("SSWS", &api_key)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if reply.status == 204 {
            return Ok(json!({ "success": true }));
        }
        if !(200..300).contains(&reply.status) {
            return Err(okta_status_error(&reply, ctx.now_ms()));
        }
        Err(unreadable_answer(VENDOR, "Okta", true, false))
    })
}

fn create_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = okta_creds(ctx)?;
        let activate = opt_bool_input(ctx, "activate").unwrap_or(true);
        let body = json!({
            "profile": {
                "firstName": req_str_input(ctx, "firstName"),
                "lastName": req_str_input(ctx, "lastName"),
                "email": req_str_input(ctx, "email"),
                "login": req_str_input(ctx, "login"),
            }
        });
        let url = format!("{base_url}/users?activate={activate}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::prefixed_authorization("SSWS", &api_key)],
            &[],
            Some(&body),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(okta_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "Okta", true, true, &reply)?;
        let user = normalize_user(&data);
        let id = written_id(VENDOR, "Okta", prop(&user, "id"))?;
        Ok(json!({
            "id": id,
            "status": user["status"],
            "login": user["login"],
            "email": user["email"],
            "firstName": user["firstName"],
            "lastName": user["lastName"],
            "createdAt": user["createdAt"],
        }))
    })
}

fn get_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = okta_creds(ctx)?;
        let user_seg = path_seg(VENDOR, "userId", req_str_input(ctx, "userId"))?;
        let url = format!("{base_url}/users/{user_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("SSWS", &api_key)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(okta_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "Okta", false, true, &reply)?;
        let user = normalize_user(&data);
        let id = found_id(VENDOR, "Okta", prop(&user, "id"))?;
        Ok(json!({
            "id": id,
            "status": user["status"],
            "login": user["login"],
            "email": user["email"],
            "firstName": user["firstName"],
            "lastName": user["lastName"],
            "createdAt": user["createdAt"],
            "lastLogin": user["lastLogin"],
        }))
    })
}

fn list_users<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = okta_creds(ctx)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(s) = opt_str_input(ctx, "search").filter(|s| !s.is_empty()) {
            pairs.push(("search", s.to_string()));
        }
        if let Some(f) = opt_str_input(ctx, "filter").filter(|s| !s.is_empty()) {
            pairs.push(("filter", f.to_string()));
        }
        let qs = build_query(&pairs);
        let url = format!("{base_url}/users?{qs}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("SSWS", &api_key)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(okta_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "Okta", false, true, &reply)?;
        let users: Vec<Value> = list_in(VENDOR, "Okta", Some(&data))?
            .iter()
            .map(|raw| {
                let u = normalize_user(raw);
                json!({
                    "id": u["id"],
                    "status": u["status"],
                    "login": u["login"],
                    "email": u["email"],
                    "firstName": u["firstName"],
                    "lastName": u["lastName"],
                    "createdAt": u["createdAt"],
                })
            })
            .collect();
        let count = users.len();
        Ok(json!({ "users": users, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("okta.okta_api_request", 1, api_request),
        action_entry(
            "okta.okta_assign_user_to_group",
            1,
            RepeatSafety::Idempotent,
            assign_user_to_group,
        ),
        action_entry(
            "okta.okta_create_user",
            1,
            RepeatSafety::Unsafe,
            create_user,
        ),
        action_entry(
            "okta.okta_get_user",
            1,
            RepeatSafety::ReadOnly,
            get_user,
        ),
        action_entry(
            "okta.okta_list_users",
            1,
            RepeatSafety::ReadOnly,
            list_users,
        ),
    ]
}
