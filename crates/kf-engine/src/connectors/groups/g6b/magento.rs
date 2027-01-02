//! Magento native G6b actions:
//! - `magento.magento_api_request@1`
//! - `magento.magento_get_order@1`
//! - `magento.magento_get_product@1`
//! - `magento.magento_list_orders@1`
//! - `magento.magento_list_products@1`

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, redact_basic_bearer, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "magento";
const TIMEOUT_MS: u64 = 30_000;

fn magento_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let domain = cred_str(conn, "domain");
    let token = cred_str(conn, "accessToken");
    let host = CheckedHost::from_bare_hostname(VENDOR, "domain", domain)?;
    Ok((format!("{}/rest/V1", host.as_str()), token.to_string()))
}

fn magento_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let msg = reply
        .json
        .as_ref()
        .and_then(|j| prop(j, "message").map(message_text))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Magento API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_basic_bearer(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

async fn fetch_list(
    ctx: &ConnectorContext<'_>,
    resource: &str,
    out_key: &str,
) -> Result<Value, ConnectorError> {
    let (base_url, token) = magento_creds(ctx)?;
    let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(20);
    let page = opt_i64_input(ctx, "page").unwrap_or(1);
    let url = format!(
        "{base_url}/{resource}?searchCriteria%5BpageSize%5D={page_size}&searchCriteria%5BcurrentPage%5D={page}"
    );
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
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(magento_status_error(&reply, ctx.now_ms()));
    }
    let data = require_json_reply(VENDOR, "Magento", false, false, &reply)?;
    let items = list_in(VENDOR, "Magento", prop(&data, "items"))?.to_vec();
    let total_count = prop(&data, "total_count")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| json!(0));
    let mut out = serde_json::Map::new();
    out.insert(out_key.to_string(), Value::Array(items));
    out.insert("totalCount".to_string(), total_count);
    Ok(Value::Object(out))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = magento_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Magento API Request",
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
        let (base_url, token) = magento_creds(ctx)?;
        let oid_seg = path_seg(VENDOR, "orderId", req_str_input(ctx, "orderId"))?;
        let url = format!("{base_url}/orders/{oid_seg}");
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
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(magento_status_error(&reply, ctx.now_ms()));
        }
        let order = require_json_reply(VENDOR, "Magento", false, false, &reply)?;
        let entity_id = found_id(VENDOR, "Magento", prop(&order, "entity_id"))?;
        Ok(json!({
            "entity_id": entity_id,
            "increment_id": prop(&order, "increment_id").cloned().unwrap_or(Value::Null),
            "state": prop(&order, "state").cloned().unwrap_or(Value::Null),
            "status": prop(&order, "status").cloned().unwrap_or(Value::Null),
            "grand_total": prop(&order, "grand_total").cloned().unwrap_or(Value::Null),
            "items": prop(&order, "items").cloned().unwrap_or_else(|| json!([])),
        }))
    })
}

fn get_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = magento_creds(ctx)?;
        let sku_seg = path_seg(VENDOR, "sku", req_str_input(ctx, "sku"))?;
        let url = format!("{base_url}/products/{sku_seg}");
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
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(magento_status_error(&reply, ctx.now_ms()));
        }
        let product = require_json_reply(VENDOR, "Magento", false, false, &reply)?;
        let sku = found_id(VENDOR, "Magento", prop(&product, "sku"))?;
        Ok(json!({
            "id": prop(&product, "id").cloned().unwrap_or(Value::Null),
            "sku": sku,
            "name": prop(&product, "name").cloned().unwrap_or(Value::Null),
            "price": prop(&product, "price").cloned().unwrap_or(Value::Null),
            "status": prop(&product, "status").cloned().unwrap_or(Value::Null),
            "type_id": prop(&product, "type_id").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { fetch_list(ctx, "orders", "orders").await })
}

fn list_products<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { fetch_list(ctx, "products", "products").await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("magento.magento_api_request", 1, api_request),
        action_entry(
            "magento.magento_get_order",
            1,
            RepeatSafety::ReadOnly,
            get_order,
        ),
        action_entry(
            "magento.magento_get_product",
            1,
            RepeatSafety::ReadOnly,
            get_product,
        ),
        action_entry(
            "magento.magento_list_orders",
            1,
            RepeatSafety::ReadOnly,
            list_orders,
        ),
        action_entry(
            "magento.magento_list_products",
            1,
            RepeatSafety::ReadOnly,
            list_products,
        ),
    ]
}
