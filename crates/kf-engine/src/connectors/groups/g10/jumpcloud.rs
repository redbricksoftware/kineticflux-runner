//! Group G10: JumpCloud (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    list_in_owned, opt_clone_or_null, path_seg_js,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, read_json_g8, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::retry_after_header_or_date;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "jumpcloud";
const NAME: &str = "JumpCloud";
const BASE_V1: &str = "https://console.jumpcloud.com/api";
const BASE_V2: &str = "https://console.jumpcloud.com/api/v2";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)x-api-key:\s*\S+").unwrap())
        .replace_all(s, "x-api-key: [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)apiKey[=:]\s*\S+").unwrap())
        .replace_all(&s1, "apiKey: [REDACTED]")
        .into_owned()
}

async fn jc_req(
    ctx: &ConnectorContext<'_>,
    base: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<(Value, std::collections::HashMap<String, String>), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header("x-api-key", cred_str(conn, "apiKey"))];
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
        writes && retryable_ov != Some(true),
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
            .and_then(|d| prop(d, "message").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("JumpCloud API error: HTTP {}", reply.status));
        let err = match reply.status {
            401 | 403 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, redact(&msg), Some(reply.status), false, None),
            429 => {
                // JumpCloud typed mapper uses numeric-only Retry-After.
                let ra = crate::connectors::groups::g8::common::retry_after_num_only(
                    reply.headers.get("retry-after").map(String::as_str),
                );
                let _ = retry_after_header_or_date;
                make_err("CONNECTOR_RATE_LIMITED", VENDOR, redact(&msg), Some(429), true, ra)
            }
            s if s >= 500 => make_err(
                "CONNECTOR_NETWORK_ERROR",
                VENDOR,
                redact(&msg),
                Some(s),
                retryable_ov.unwrap_or(true),
                None,
            ),
            s => {
                let (code, r) = status_failure_code(s);
                make_err(code, VENDOR, redact(&msg), Some(s), retryable_ov.unwrap_or(r), None)
            }
        };
        return Err(err);
    }
    let val = read_json_g8(VENDOR, NAME, writes, false, &reply)?;
    Ok((val, reply.headers))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE_V1,
            &[("Accept", "application/json")],
            None,
            vec![("x-api-key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_create_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("username".to_string(), json!(req_str_input(ctx, "username")));
        body.insert("email".to_string(), json!(req_str_input(ctx, "email")));
        if let Some(fn_s) = ctx.inputs.get("firstName").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("firstname".to_string(), json!(fn_s));
        }
        if let Some(ln_s) = ctx.inputs.get("lastName").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("lastname".to_string(), json!(ln_s));
        }
        let (user, _) = jc_req(ctx, BASE_V1, "POST", "/systemusers", Some(&Value::Object(body)), true, Some(false)).await?;
        if user.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading '_id')",
            ));
        }
        Ok(json!({
            "id": written_id(VENDOR, NAME, prop(&user, "_id"))?,
            "username": opt_clone_or_null(prop(&user, "username")),
            "email": opt_clone_or_null(prop(&user, "email")),
        }))
    })
}

fn run_get_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let uid = path_seg_js(VENDOR, "userId", req_str_input(ctx, "userId"))?;
        let (user, _) = jc_req(ctx, BASE_V1, "GET", &format!("/systemusers/{uid}"), None, false, None).await?;
        if user.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading '_id')",
            ));
        }
        found_id(VENDOR, NAME, prop(&user, "_id"))?;
        Ok(json!({
            "id": opt_clone_or_null(prop(&user, "_id")),
            "username": opt_clone_or_null(prop(&user, "username")),
            "email": opt_clone_or_null(prop(&user, "email")),
            "firstName": opt_clone_or_null(prop(&user, "firstname")),
            "lastName": opt_clone_or_null(prop(&user, "lastname")),
            "activated": opt_clone_or_null(prop(&user, "activated")),
        }))
    })
}

fn run_list_user_groups<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50).max(0) as usize;
        let skip = opt_i64_input(ctx, "skip").unwrap_or(0).max(0) as usize;
        let mut groups: Vec<Value> = Vec::new();
        let mut total_count: Option<f64> = None;
        let mut last_page_is_full = false;
        while groups.len() < limit {
            let size = 100.min(limit - groups.len());
            let (data, headers) = jc_req(
                ctx,
                BASE_V2,
                "GET",
                &format!("/usergroups?limit={size}&skip={}", skip + groups.len()),
                None,
                false,
                None,
            )
            .await?;
            if data.is_null() {
                return Err(crate::connectors::groups::g2::common::unreadable_answer(
                    VENDOR, NAME, false, false,
                ));
            }
            let page = list_in_owned(VENDOR, NAME, Some(&data))?;
            if let Some(total_hdr) = headers.get("x-total-count") {
                if let Ok(n) = crate::input_schema::js_trim(total_hdr).parse::<f64>() {
                    if n.is_finite() {
                        total_count = Some(n);
                    }
                }
            }
            last_page_is_full = page.len() >= size;
            groups.extend(page);
            if !last_page_is_full {
                break;
            }
        }
        let has_more = match total_count {
            None => last_page_is_full,
            Some(tc) => ((skip + groups.len()) as f64) < tc,
        };
        Ok(json!({
            "groups": groups,
            "totalCount": total_count.map(f64_to_json).unwrap_or(Value::Null),
            "hasMore": has_more,
        }))
    })
}

fn run_list_users<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let skip = opt_i64_input(ctx, "skip").unwrap_or(0);
        let (body, _) = jc_req(
            ctx,
            BASE_V1,
            "GET",
            &format!("/systemusers?limit={limit}&skip={skip}"),
            None,
            false,
            None,
        )
        .await?;
        if body.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'results')",
            ));
        }
        let results = list_in_owned(VENDOR, NAME, prop(&body, "results"))?;
        let total = match prop(&body, "totalCount") {
            None | Some(Value::Null) => json!(0),
            Some(v) => v.clone(),
        };
        let total_f = total.as_f64().unwrap_or(0.0);
        let has_more = ((skip + results.len() as i64) as f64) < total_f;
        Ok(json!({
            "users": results,
            "totalCount": total,
            "hasMore": has_more,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("jumpcloud.jumpcloud_api_request", 1, run_api_request),
        action_entry("jumpcloud.jumpcloud_create_user", 1, RepeatSafety::Unsafe, run_create_user),
        action_entry("jumpcloud.jumpcloud_get_user", 1, RepeatSafety::ReadOnly, run_get_user),
        action_entry("jumpcloud.jumpcloud_list_user_groups", 2, RepeatSafety::ReadOnly, run_list_user_groups),
        action_entry("jumpcloud.jumpcloud_list_users", 2, RepeatSafety::ReadOnly, run_list_users),
    ]
}
