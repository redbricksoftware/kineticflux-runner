//! LaunchDarkly connector (G7, 5 steps).
//! Port of `runner/src/connectors/launchdarkly/*`.
//! NOTE: LaunchDarkly uses RAW `Authorization: {apiKey}` (NO "Bearer " prefix).

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, fetch_raw_ct, found_id, list_in, opt_bool_input,
    opt_nonempty_str, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "launchdarkly";
const NAME: &str = "LaunchDarkly";
const BASE: &str = "https://app.launchdarkly.com/api/v2";
const TIMEOUT_MS: u64 = 30_000;
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let key = cred_str(conn, "apiKey");
    Ok((vec![("Authorization".to_string(), key.to_string())], vec![]))
}

const LD_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "LaunchDarkly API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn require_key(conn: &ResolvedConnectorCreds) -> Result<String, ConnectorError> {
    let key = cred_str(conn, "apiKey");
    if crate::input_schema::js_trim(key).is_empty() {
        let mut err = ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "MISSING_API_KEY: LaunchDarkly API access token is required",
        );
        err.vendor_error = Some("LaunchDarkly API access token is required".to_string());
        return Err(err);
    }
    Ok(key.to_string())
}

fn redact_ld(s: &str) -> String {
    static RE_AUTH: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_KEY: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let s1 = RE_AUTH
        .get_or_init(|| regex::Regex::new(r"(?i)Authorization:\s*\S+").unwrap())
        .replace_all(s, "Authorization: [REDACTED]");
    RE_KEY
        .get_or_init(|| regex::Regex::new(r"(?i)api[-_]?key=[^&\s]+").unwrap())
        .replace_all(&s1, "api_key=[REDACTED]")
        .into_owned()
}

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

async fn ld_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::raw_authorization(api_key)];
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
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "message").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("LaunchDarkly API error: HTTP {}", reply.status));
        let (code, retryable) = match reply.status {
            401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
            429 => ("CONNECTOR_RATE_LIMITED", true),
            500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
            _ => ("CONNECTOR_API_ERROR", false),
        };
        let retry_after_ms = if code == "CONNECTOR_RATE_LIMITED" {
            let now = ctx.now_ms();
            if let Some(ra) = reply.headers.get("retry-after") {
                parse_retry_after_ms_at(Some(ra.as_str()), now)
            } else if let Some(reset_str) = reply.headers.get("x-ratelimit-reset") {
                reset_str
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|&r| r > 0.0 && r.is_finite())
                    .map(|r| ((r - (now as f64)) / 1000.0).ceil().max(0.0) as u64 * 1000)
            } else {
                None
            }
        } else {
            None
        };
        let mut err = ConnectorError::plain(code, VENDOR, redact_ld(&msg));
        err.retryable = retryable;
        err.status = Some(reply.status);
        err.retry_after_ms = retry_after_ms;
        return Err(err);
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

async fn ld_list_all(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    path: &str,
) -> Result<(Vec<Value>, Value, bool), ConnectorError> {
    let mut items: Vec<Value> = Vec::new();
    let mut total_count: Option<f64> = None;
    let mut total_count_val: Option<Value> = None;
    let mut has_more = true;
    for _page in 0..MAX_PAGES {
        if !has_more {
            break;
        }
        let raw = ld_fetch(
            ctx,
            api_key,
            "GET",
            &format!("{path}?limit={PAGE_SIZE}&offset={}", items.len()),
            None,
        )
        .await?;
        let data = js_as_record(&raw);
        let got: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "items"))?
            .iter()
            .map(js_as_record)
            .collect();
        let got_len = got.len();
        items.extend(got);
        if let Some(tc_val) = prop(&data, "totalCount")
            && let Some(tc) = tc_val.as_f64()
        {
            total_count = Some(tc);
            total_count_val = Some(tc_val.clone());
        }
        let has_next_link = prop(&data, "_links").and_then(|l| prop(l, "next")).is_some();
        has_more = got_len > 0 && (has_next_link || (items.len() as f64) < total_count.unwrap_or(0.0));
    }
    let total = total_count_val.unwrap_or_else(|| json!(items.len()));
    Ok((items, total, has_more))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&LD_PT, ctx).await })
}

fn list_projects<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = require_key(conn)?;
        let (projects, total_count, has_more) = ld_list_all(ctx, &key, "/projects").await?;
        Ok(json!({
            "projects": projects,
            "count": total_count,
            "hasMore": has_more,
        }))
    })
}

fn list_flags<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = require_key(conn)?;
        let proj = req_str_input(ctx, "projectKey");
        let seg = path_seg(VENDOR, "projectKey", proj)?;
        let (flags, total_count, has_more) = ld_list_all(ctx, &key, &format!("/flags/{seg}")).await?;
        Ok(json!({
            "flags": flags,
            "count": total_count,
            "hasMore": has_more,
        }))
    })
}

fn get_flag<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = require_key(conn)?;
        let proj = req_str_input(ctx, "projectKey");
        let flag_key = req_str_input(ctx, "flagKey");
        let env_key = opt_nonempty_str(ctx, "environmentKey");
        let p_seg = path_seg(VENDOR, "projectKey", proj)?;
        let f_seg = path_seg(VENDOR, "flagKey", flag_key)?;
        let raw = ld_fetch(ctx, &key, "GET", &format!("/flags/{p_seg}/{f_seg}"), None).await?;
        let flag = js_as_record(&raw);
        found_id(VENDOR, NAME, prop(&flag, "key"))?;

        let mut env_map = serde_json::Map::new();
        let mut keys: Vec<String> = Vec::new();
        match prop(&flag, "environments") {
            Some(Value::Object(obj)) => {
                for (k, v) in obj {
                    keys.push(k.clone());
                    let on_val = prop(v, "on")
                        .and_then(Value::as_bool)
                        .map(Value::Bool)
                        .unwrap_or(Value::Null);
                    env_map.insert(k.clone(), on_val);
                }
            }
            Some(Value::Array(arr)) => {
                for (i, v) in arr.iter().enumerate() {
                    let k = i.to_string();
                    keys.push(k.clone());
                    let on_val = prop(v, "on")
                        .and_then(Value::as_bool)
                        .map(Value::Bool)
                        .unwrap_or(Value::Null);
                    env_map.insert(k, on_val);
                }
            }
            _ => {}
        }

        let on_state = if let Some(ek) = env_key {
            if let Some(val) = env_map.get(ek) {
                val.clone()
            } else {
                let avail = if keys.is_empty() {
                    "none".to_string()
                } else {
                    keys.join(", ")
                };
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("The flag has no environment \"{ek}\". It has: {avail}."),
                ));
            }
        } else {
            let mut seen: Vec<Option<bool>> = Vec::new();
            for v in env_map.values() {
                let b = v.as_bool();
                if !seen.contains(&b) {
                    seen.push(b);
                }
            }
            if seen.len() > 1 {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "The flag is not in the same state in all environments ({}). Enter the Environment Key.",
                        keys.join(", ")
                    ),
                ));
            }
            match seen.first().copied().flatten() {
                Some(b) => Value::Bool(b),
                None => Value::Null,
            }
        };

        Ok(json!({
            "key": prop(&flag, "key").cloned().unwrap_or(Value::Null),
            "name": prop(&flag, "name").cloned().unwrap_or(Value::Null),
            "description": prop(&flag, "description").cloned().unwrap_or(Value::Null),
            "kind": prop(&flag, "kind").cloned().unwrap_or(Value::Null),
            "on": on_state,
            "environments": Value::Object(env_map),
            "creationDate": prop(&flag, "creationDate").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn toggle_flag<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let key = require_key(conn)?;
        let proj = req_str_input(ctx, "projectKey");
        let flag_key = req_str_input(ctx, "flagKey");
        let env_key = req_str_input(ctx, "environmentKey");
        let enabled = opt_bool_input(ctx, "enabled").unwrap_or(false);
        let p_seg = path_seg(VENDOR, "projectKey", proj)?;
        let f_seg = path_seg(VENDOR, "flagKey", flag_key)?;
        let patch = json!([{
            "op": "replace",
            "path": format!("/environments/{}/on", escape_json_pointer_token(env_key)),
            "value": enabled,
        }]);
        let raw = ld_fetch(ctx, &key, "PATCH", &format!("/flags/{p_seg}/{f_seg}"), Some(&patch)).await?;
        let result = js_as_record(&raw);
        let out_key = written_id(VENDOR, NAME, prop(&result, "key"))?;
        let env_on = prop(&result, "environments")
            .and_then(|e| prop(e, env_key))
            .and_then(|ev| prop(ev, "on"))
            .map(|v| Value::Bool(match v {
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
                Value::String(s) => !s.is_empty(),
                Value::Null => false,
                Value::Array(_) | Value::Object(_) => true,
            }))
            .unwrap_or(Value::Null);
        Ok(json!({
            "key": out_key,
            "name": prop(&result, "name").cloned().unwrap_or(Value::Null),
            "on": env_on,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("launchdarkly.launchdarkly_api_request", 1, api_request),
        action_entry("launchdarkly.launchdarkly_list_projects", 2, RepeatSafety::ReadOnly, list_projects),
        action_entry("launchdarkly.launchdarkly_list_flags", 2, RepeatSafety::ReadOnly, list_flags),
        action_entry("launchdarkly.launchdarkly_get_flag", 2, RepeatSafety::ReadOnly, get_flag),
        action_entry("launchdarkly.launchdarkly_toggle_flag", 1, RepeatSafety::Idempotent, toggle_flag),
    ]
}
