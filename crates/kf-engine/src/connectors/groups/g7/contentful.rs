//! Contentful connector (G7, 5 steps).
//! Port of `runner/src/connectors/contentful/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_nonempty_str, path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "contentful";
const NAME: &str = "Contentful";
const TIMEOUT_MS: u64 = 30_000;

fn base_url(space_id: &str) -> Result<String, ConnectorError> {
    let seg = path_seg(VENDOR, "spaceId", space_id)?;
    Ok(format!("https://cdn.contentful.com/spaces/{seg}"))
}

fn redact_contentful(s: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r#"(?i)Bearer\s+[^\s"',]+"#).unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn numeric_reset_ms(raw: Option<&str>) -> Option<u64> {
    let s = raw?;
    let n = s.trim().parse::<f64>().ok()?;
    if n.is_finite() {
        if n >= 0.0 { Some((n * 1000.0) as u64) } else { None }
    } else {
        None
    }
}

async fn cf_get(
    ctx: &ConnectorContext<'_>,
    token: &str,
    space_id: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let base = base_url(space_id)?;
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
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
        false,
    )
    .await?;

    if !(200..300).contains(&reply.status) {
        let raw_msg = reply
            .json
            .as_ref()
            .and_then(|v| prop(v, "message").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Contentful API error: HTTP {}", reply.status));
        let msg = redact_contentful(&raw_msg);
        let (code, retryable) = match reply.status {
            401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
            429 => ("CONNECTOR_RATE_LIMITED", true),
            500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
            _ => ("CONNECTOR_API_ERROR", false),
        };
        let retry_after_ms = if code == "CONNECTOR_RATE_LIMITED" {
            numeric_reset_ms(
                reply
                    .headers
                    .get("x-contentful-ratelimit-reset")
                    .map(String::as_str),
            )
        } else {
            None
        };
        let mut err = ConnectorError::plain(code, VENDOR, msg);
        err.retryable = retryable;
        err.status = Some(reply.status);
        err.retry_after_ms = retry_after_ms;
        return Err(err);
    }

    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let space_id = cred_str(conn, "spaceId");
        let base = base_url(space_id)?;
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Contentful API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn list_entries<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let space_id = cred_str(conn, "spaceId");
        let content_type = opt_nonempty_str(ctx, "contentType");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let skip = opt_i64_input(ctx, "skip").unwrap_or(0);
        let mut pairs = Vec::new();
        if let Some(ct) = content_type {
            pairs.push(("content_type", ct.to_string()));
        }
        pairs.push(("limit", limit.to_string()));
        pairs.push(("skip", skip.to_string()));
        let qs = build_query(&pairs);
        let result = cf_get(ctx, token, space_id, &format!("/entries?{qs}")).await?;
        let entries = list_in(VENDOR, NAME, prop(&result, "items"))?;
        Ok(json!({
            "entries": entries,
            "total": prop(&result, "total").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(0)),
        }))
    })
}

fn get_entry<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let space_id = cred_str(conn, "spaceId");
        let entry_id = req_str_input(ctx, "entryId");
        let seg = path_seg(VENDOR, "entryId", entry_id)?;
        let result = cf_get(ctx, token, space_id, &format!("/entries/{seg}")).await?;
        let sys = prop(&result, "sys");
        found_id(VENDOR, NAME, sys.and_then(|s| prop(s, "id")))?;
        Ok(json!({
            "id": sys.and_then(|s| prop(s, "id")).cloned().unwrap_or(Value::Null),
            "contentType": sys
                .and_then(|s| prop(s, "contentType"))
                .and_then(|c| prop(c, "sys"))
                .and_then(|cs| prop(cs, "id"))
                .cloned()
                .unwrap_or(Value::Null),
            "fields": prop(&result, "fields").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!({})),
            "createdAt": sys.and_then(|s| prop(s, "createdAt")).cloned().unwrap_or(Value::Null),
            "updatedAt": sys.and_then(|s| prop(s, "updatedAt")).cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_content_types<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let space_id = cred_str(conn, "spaceId");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let qs = build_query(&[("limit", limit.to_string())]);
        let result = cf_get(ctx, token, space_id, &format!("/content_types?{qs}")).await?;
        let raw_items = list_in(VENDOR, NAME, prop(&result, "items"))?;
        let mut content_types: Vec<Value> = Vec::with_capacity(raw_items.len());
        for ct in raw_items {
            if ct.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            let sys = prop(ct, "sys");
            content_types.push(json!({
                "id": sys.and_then(|s| prop(s, "id")).cloned().unwrap_or(Value::Null),
                "name": prop(ct, "name").cloned().unwrap_or(Value::Null),
                "description": prop(ct, "description").cloned().unwrap_or(Value::Null),
            }));
        }
        Ok(json!({
            "contentTypes": content_types,
            "total": prop(&result, "total").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(0)),
        }))
    })
}

fn search_entries<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let space_id = cred_str(conn, "spaceId");
        let query = req_str_input(ctx, "query");
        let content_type = opt_nonempty_str(ctx, "contentType");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let mut pairs = vec![("query", query.to_string())];
        if let Some(ct) = content_type {
            pairs.push(("content_type", ct.to_string()));
        }
        pairs.push(("limit", limit.to_string()));
        let qs = build_query(&pairs);
        let result = cf_get(ctx, token, space_id, &format!("/entries?{qs}")).await?;
        let entries = list_in(VENDOR, NAME, prop(&result, "items"))?;
        Ok(json!({
            "entries": entries,
            "total": prop(&result, "total").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(0)),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("contentful.contentful_api_request", 1, api_request),
        action_entry("contentful.contentful_list_entries", 1, RepeatSafety::ReadOnly, list_entries),
        action_entry("contentful.contentful_get_entry", 1, RepeatSafety::ReadOnly, get_entry),
        action_entry("contentful.contentful_list_content_types", 1, RepeatSafety::ReadOnly, list_content_types),
        action_entry("contentful.contentful_search_entries", 1, RepeatSafety::ReadOnly, search_entries),
    ]
}
