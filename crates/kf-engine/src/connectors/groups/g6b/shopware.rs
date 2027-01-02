//! Shopware native G6b actions:
//! - `shopware.shopware_api_request@2`
//! - `shopware.shopware_get_order@2`
//! - `shopware.shopware_get_product@2`
//! - `shopware.shopware_list_orders@3`
//! - `shopware.shopware_list_products@3`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, js_num_val, normalize_base_url, redact_basic_bearer,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{bool_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "shopware";
const TIMEOUT_MS: u64 = 30_000;

fn redact_sw(s: &str) -> String {
    static RE_ACCESS: OnceLock<Regex> = OnceLock::new();
    static RE_JSON: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_ACCESS
        .get_or_init(|| Regex::new(r"(?i)(sw-access-key:\s*)[^\s,]+").unwrap())
        .replace_all(s, "${1}[REDACTED]");
    let s2 = redact_basic_bearer(&s1);
    RE_JSON
        .get_or_init(|| Regex::new(r#"(?i)("(?:client_secret|access_token)"\s*:\s*")[^"]+"#).unwrap())
        .replace_all(&s2, "${1}[REDACTED]")
        .into_owned()
}

fn sw_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let token = cred_str(conn, "accessToken");
    if token.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "The Shopware connection has no access token. Reconnect it with the Access Key ID and the Secret Access Key of an integration.",
        ));
    }
    let base_url = normalize_base_url(cred_str(conn, "baseUrl"));
    Ok((format!("{base_url}/api"), token.to_string()))
}

fn sw_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let first = reply
        .json
        .as_ref()
        .and_then(|j| prop(j, "errors"))
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let msg = first
        .and_then(|e| {
            prop(e, "detail")
                .or_else(|| prop(e, "title"))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Shopware API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_sw(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

async fn search_list(
    ctx: &ConnectorContext<'_>,
    entity: &str,
    out_key: &str,
) -> Result<Value, ConnectorError> {
    let (base_url, token) = sw_creds(ctx)?;
    let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
    let page = opt_i64_input(ctx, "page").unwrap_or(1);
    let body = json!({
        "limit": limit,
        "page": page,
        "total-count-mode": 1,
    });
    let url = format!("{base_url}/search/{entity}");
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
        return Err(sw_status_error(&reply, ctx.now_ms()));
    }
    let data = require_json_reply(VENDOR, "Shopware", false, false, &reply)?;
    let items = list_in(VENDOR, "Shopware", prop(&data, "data"))?.to_vec();
    let total = prop(&data, "total")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| json!(0));
    let mut out = serde_json::Map::new();
    out.insert(out_key.to_string(), Value::Array(items));
    out.insert("total".to_string(), total);
    Ok(Value::Object(out))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = sw_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Shopware API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn get_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = sw_creds(ctx)?;
        let oid_seg = path_seg(VENDOR, "orderId", req_str_input(ctx, "orderId"))?;
        let url = format!("{base_url}/order/{oid_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(sw_status_error(&reply, ctx.now_ms()));
        }
        let result = require_json_reply(VENDOR, "Shopware", false, false, &reply)?;
        let empty = json!({});
        let order = prop(&result, "data").filter(|v| !v.is_null()).unwrap_or(&empty);
        let id = found_id(VENDOR, "Shopware", prop(order, "id"))?;
        let amount_total = match prop(order, "amountTotal") {
            Some(v) => js_num_val(Some(v)),
            None => Value::Null,
        };
        Ok(json!({
            "id": id,
            "orderNumber": prop(order, "orderNumber").cloned().unwrap_or(Value::Null),
            "orderDateTime": prop(order, "orderDateTime").cloned().unwrap_or(Value::Null),
            "amountTotal": amount_total,
            "currencyId": prop(order, "currencyId").cloned().unwrap_or(Value::Null),
            "stateMachineState": prop(order, "stateMachineState").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn get_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = sw_creds(ctx)?;
        let pid_seg = path_seg(VENDOR, "productId", req_str_input(ctx, "productId"))?;
        let url = format!("{base_url}/product/{pid_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(sw_status_error(&reply, ctx.now_ms()));
        }
        let result = require_json_reply(VENDOR, "Shopware", false, false, &reply)?;
        let empty = json!({});
        let product = prop(&result, "data").filter(|v| !v.is_null()).unwrap_or(&empty);
        let id = found_id(VENDOR, "Shopware", prop(product, "id"))?;
        let active = match prop(product, "active") {
            Some(v) => Value::Bool(bool_val(Some(v))),
            None => Value::Null,
        };
        Ok(json!({
            "id": id,
            "name": prop(product, "name").cloned().unwrap_or(Value::Null),
            "productNumber": prop(product, "productNumber").cloned().unwrap_or(Value::Null),
            "price": prop(product, "price").cloned().unwrap_or(Value::Null),
            "active": active,
            "description": prop(product, "description").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { search_list(ctx, "order", "orders").await })
}

fn list_products<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { search_list(ctx, "product", "products").await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("shopware.shopware_api_request", 2, api_request),
        action_entry(
            "shopware.shopware_get_order",
            2,
            RepeatSafety::ReadOnly,
            get_order,
        ),
        action_entry(
            "shopware.shopware_get_product",
            2,
            RepeatSafety::ReadOnly,
            get_product,
        ),
        action_entry(
            "shopware.shopware_list_orders",
            3,
            RepeatSafety::ReadOnly,
            list_orders,
        ),
        action_entry(
            "shopware.shopware_list_products",
            3,
            RepeatSafety::ReadOnly,
            list_products,
        ),
    ]
}
