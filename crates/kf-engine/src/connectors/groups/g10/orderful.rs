//! Group G10: Orderful (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{
    list_in_owned, opt_clone_or_null, path_seg_js,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, opt_i64_input, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "orderful";
const NAME: &str = "Orderful";
const BASE: &str = "https://api.orderful.com/v3";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)orderful-api-key:[^\s,}]+").unwrap())
        .replace_all(s, "orderful-api-key:[REDACTED]")
        .into_owned()
}

async fn of_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header("orderful-api-key", cred_str(conn, "apiKey"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")).or_else(|| non_empty_str(prop(d, "error"))))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Orderful API error: HTTP {}", reply.status));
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
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn next_cursor_of(result: &Value) -> Value {
    let Some(next) = prop(result, "metadata")
        .and_then(|m| prop(m, "pagination"))
        .and_then(|p| prop(p, "links"))
        .and_then(|l| prop(l, "next"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Value::Null;
    };
    let parsed = url::Url::parse("https://api.orderful.com")
        .ok()
        .and_then(|base| base.join(next).ok());
    parsed
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "nextCursor")
                .map(|(_, v)| Value::String(v.into_owned()))
        })
        .unwrap_or(Value::Null)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("orderful-api-key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_get_transaction<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tid = path_seg_js(VENDOR, "transactionId", req_str_input(ctx, "transactionId"))?;
        let result = of_get(ctx, &format!("/transactions/{tid}")).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'id')",
            ));
        }
        found_id(VENDOR, NAME, prop(&result, "id"))?;
        Ok(json!({
            "id": opt_clone_or_null(prop(&result, "id")),
            "type": opt_clone_or_null(prop(&result, "type").and_then(|t| prop(t, "name"))),
            "stream": opt_clone_or_null(prop(&result, "stream")),
            "businessNumber": opt_clone_or_null(prop(&result, "businessNumber")),
            "validationStatus": opt_clone_or_null(prop(&result, "validationStatus")),
            "deliveryStatus": opt_clone_or_null(prop(&result, "deliveryStatus")),
            "acknowledgmentStatus": opt_clone_or_null(prop(&result, "acknowledgmentStatus")),
            "sender": opt_clone_or_null(prop(&result, "sender")),
            "receiver": opt_clone_or_null(prop(&result, "receiver")),
            "createdAt": opt_clone_or_null(prop(&result, "createdAt")),
            "lastUpdatedAt": opt_clone_or_null(prop(&result, "lastUpdatedAt")),
            "raw": result,
        }))
    })
}

fn run_list_connections<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let mut params = vec![("limit", limit.to_string())];
        if let Some(c) = ctx.inputs.get("cursor").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("nextCursor", c.to_string()));
        }
        let result = of_get(ctx, &format!("/relationships?{}", build_query(&params))).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'data')",
            ));
        }
        let connections = list_in_owned(VENDOR, NAME, prop(&result, "data"))?;
        let count = connections.len();
        let next_cursor = next_cursor_of(&result);
        Ok(json!({ "connections": connections, "count": count, "nextCursor": next_cursor }))
    })
}

fn run_list_transactions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let path = match ctx.inputs.get("cursor").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(c) => format!("/transactions?{}", build_query(&[("nextCursor", c.to_string())])),
            None => "/transactions".to_string(),
        };
        let result = of_get(ctx, &path).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'data')",
            ));
        }
        let transactions = list_in_owned(VENDOR, NAME, prop(&result, "data"))?;
        let count = transactions.len();
        let next_cursor = next_cursor_of(&result);
        Ok(json!({ "transactions": transactions, "count": count, "nextCursor": next_cursor }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("orderful.orderful_api_request", 1, run_api_request),
        action_entry("orderful.orderful_get_transaction", 2, RepeatSafety::ReadOnly, run_get_transaction),
        action_entry("orderful.orderful_list_connections", 2, RepeatSafety::ReadOnly, run_list_connections),
        action_entry("orderful.orderful_list_transactions", 2, RepeatSafety::ReadOnly, run_list_transactions),
    ]
}
