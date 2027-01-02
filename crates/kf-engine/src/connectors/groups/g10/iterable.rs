//! Group G10: Iterable (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::list_in_owned;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "iterable";
const NAME: &str = "Iterable";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Api-Key:\s*[^\s,]+").unwrap())
        .replace_all(s, "Api-Key: [redacted]")
        .into_owned()
}

fn base_url(region: Option<&str>) -> &'static str {
    if region == Some("eu") {
        "https://api.eu.iterable.com/api"
    } else {
        "https://api.iterable.com/api"
    }
}

async fn it_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let api_key = cred_str(conn, "apiKey");
    if api_key.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Iterable API key is required.",
        ));
    }
    let region = conn.creds.get("region").and_then(Value::as_str);
    let url = format!("{}{path}", base_url(region));
    let auth = [ConnectorAuth::header("Api-Key", api_key)];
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
        // Note: Iterable typed error mapper checks `data.msg` only (ignores `data.message`).
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "msg")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Iterable API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            true,
            true,
            retryable_ov,
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let region = conn.creds.get("region").and_then(Value::as_str);
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base_url(region),
            &[("Accept", "application/json")],
            None,
            vec![("Api-Key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_list_campaigns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut campaigns = Vec::new();
        let mut has_more = true;
        for page in 1..=10 {
            if !has_more {
                break;
            }
            let data = it_req(
                ctx,
                "GET",
                &format!("/campaigns?page={page}&pageSize=1000"),
                None,
                false,
                None,
            )
            .await?;
            let items = list_in_owned(VENDOR, NAME, prop(&data, "campaigns"))?;
            let item_count = items.len();
            for c in items {
                campaigns.push(json!({
                    "id": f64_to_json(num_val(prop(&c, "id"), 0.0)),
                    "name": str_val(prop(&c, "name"), ""),
                    "type": str_val(prop(&c, "type"), ""),
                    "createdAt": str_val(prop(&c, "createdAt"), ""),
                }));
            }
            let has_next = crate::connectors::groups::g10::common::js_truthy(prop(&data, "nextPageUrl"));
            has_more = has_next && item_count > 0;
        }
        let count = campaigns.len();
        Ok(json!({ "campaigns": campaigns, "count": count, "hasMore": has_more }))
    })
}

fn run_list_lists<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = it_req(ctx, "GET", "/lists", None, false, None).await?;
        let lists: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "lists"))?
            .into_iter()
            .map(|item| {
                json!({
                    "id": f64_to_json(num_val(prop(&item, "id"), 0.0)),
                    "name": str_val(prop(&item, "name"), ""),
                    "size": f64_to_json(num_val(prop(&item, "size"), 0.0)),
                    "createdAt": str_val(prop(&item, "createdAt"), ""),
                })
            })
            .collect();
        let count = lists.len();
        Ok(json!({ "lists": lists, "count": count }))
    })
}

fn run_send_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let body = json!({
            "campaignId": opt_i64_input(ctx, "campaignId").unwrap_or(0),
            "recipientEmail": req_str_input(ctx, "recipientEmail"),
        });
        let data = it_req(ctx, "POST", "/email/target", Some(&body), true, Some(false)).await?;
        written_id(VENDOR, NAME, prop(&data, "code"))?;
        let success = match prop(&data, "success") {
            None | Some(Value::Null) => true,
            other => crate::connectors::groups::g10::common::js_truthy(other),
        };
        Ok(json!({
            "success": success,
            "msg": str_val(prop(&data, "msg"), ""),
        }))
    })
}

fn run_upsert_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("email".to_string(), json!(req_str_input(ctx, "email")));
        if let Some(df) = ctx.inputs.get("dataFields").filter(|v| !v.is_null()) {
            body.insert("dataFields".to_string(), df.clone());
        }
        if let Some(uid) = ctx.inputs.get("userId").and_then(Value::as_str) {
            body.insert("userId".to_string(), json!(uid));
        }
        let data = it_req(ctx, "POST", "/users/update", Some(&Value::Object(body)), true, None).await?;
        let code_str = str_val(prop(&data, "code"), "");
        let code = written_id(VENDOR, NAME, Some(&Value::String(code_str)))?;
        let success = match prop(&data, "success") {
            None | Some(Value::Null) => true,
            other => crate::connectors::groups::g10::common::js_truthy(other),
        };
        Ok(json!({
            "success": success,
            "code": code,
            "msg": str_val(prop(&data, "msg"), ""),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("iterable.iterable_api_request", 1, run_api_request),
        action_entry("iterable.iterable_list_campaigns", 2, RepeatSafety::ReadOnly, run_list_campaigns),
        action_entry("iterable.iterable_list_lists", 1, RepeatSafety::ReadOnly, run_list_lists),
        action_entry("iterable.iterable_send_email", 1, RepeatSafety::Unsafe, run_send_email),
        action_entry("iterable.iterable_upsert_user", 1, RepeatSafety::Idempotent, run_upsert_user),
    ]
}
