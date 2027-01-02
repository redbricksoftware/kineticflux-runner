//! Shopify native G6b actions:
//! - `shopify.shopify_api_request@1`
//! - `shopify.shopify-create-product@2`
//! - `shopify.shopify-get-order@1`
//! - `shopify.shopify-get-product@1`
//! - `shopify.shopify-list-orders@1`
//! - `shopify.shopify-list-products@1`
//! - `shopify.shopify-update-product@2`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::blank_text::blank_to_undefined;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, opt_i64_input, opt_str_input,
    path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, js_num_str, opt_num_input, redact_basic_bearer, require_json_reply,
    run_dynamic_passthrough,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "shopify";
const TIMEOUT_MS: u64 = 30_000;
const DEFAULT_API_VERSION: &str = "2025-10";

fn redact_shopify(s: &str) -> String {
    static RE_HDR: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_HDR
        .get_or_init(|| Regex::new(r"(?i)X-Shopify-Access-Token:\s*\S+").unwrap())
        .replace_all(s, "X-Shopify-Access-Token: [REDACTED]");
    redact_basic_bearer(&s1)
}

fn is_valid_shop_domain(s: &str) -> bool {
    static RE_SHOP: OnceLock<Regex> = OnceLock::new();
    RE_SHOP
        .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.myshopify\.com$").unwrap())
        .is_match(s)
}

fn validate_plain_value(label: &str, value: &str) -> Result<String, ConnectorError> {
    static RE_PLAIN: OnceLock<Regex> = OnceLock::new();
    if value.is_empty()
        || !RE_PLAIN
            .get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]+$").unwrap())
            .is_match(value)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Invalid {label}: {value:?}"),
        ));
    }
    Ok(value.to_string())
}

fn shopify_creds(
    ctx: &ConnectorContext<'_>,
    component_name: &str,
    is_passthrough: bool,
) -> Result<(String, String), ConnectorError> {
    let conn = if is_passthrough {
        auth_conn(VENDOR, ctx, &["SHOPIFY_ACCESS_TOKEN", "SHOPIFY_OAUTH2"])?
    } else {
        let c = ctx.connection.ok_or_else(|| {
            let inst_id = ctx
                .inputs
                .get("connectorInstanceId")
                .or_else(|| ctx.raw_inputs.get("connectorInstanceId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let msg = match inst_id {
                Some(id) => format!("Connector instance not found: {id}"),
                None => "Shopify requires a connected credential instance".to_string(),
            };
            ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg)
        })?;
        if c.auth_type != "SHOPIFY_ACCESS_TOKEN" && c.auth_type != "SHOPIFY_OAUTH2" {
            return Err(ConnectorError::plain(
                "CONNECTOR_AUTH_FAILED",
                VENDOR,
                format!(
                    "{component_name}: expected SHOPIFY_ACCESS_TOKEN or SHOPIFY_OAUTH2, got {}",
                    c.auth_type
                ),
            ));
        }
        c
    };
    let shop = cred_str(conn, "shop");
    if !is_valid_shop_domain(shop) {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Invalid Shopify shop domain: \"{shop}\". Must match *.myshopify.com."),
        ));
    }
    let token = cred_str(conn, "accessToken");
    let raw_ver = conn
        .creds
        .get("apiVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_API_VERSION);
    let ver = validate_plain_value("API version", raw_ver)?;
    Ok((format!("https://{shop}/admin/api/{ver}"), token.to_string()))
}

fn extract_shopify_msg(body: Option<&Value>) -> String {
    let Some(b) = body.filter(|v| v.is_object()) else {
        return "Shopify request failed".to_string();
    };
    if let Some(s) = prop(b, "error").and_then(Value::as_str) {
        return redact_shopify(s);
    }
    if let Some(s) = prop(b, "errors").and_then(Value::as_str) {
        return redact_shopify(s);
    }
    if let Some(obj) = prop(b, "errors").and_then(Value::as_object) {
        let msgs: Vec<String> = obj
            .iter()
            .map(|(k, v)| {
                let txt = if let Some(arr) = v.as_array() {
                    arr.iter()
                        .map(|x| crate::connectors::object_access::str_val(Some(x), ""))
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    crate::connectors::object_access::str_val(Some(v), "")
                };
                format!("{k}: {txt}")
            })
            .collect();
        return redact_shopify(&msgs.join("; "));
    }
    "Shopify request failed".to_string()
}

fn shopify_status_error(reply: &crate::connectors::groups::g2::common::HttpReply) -> ConnectorError {
    let msg = extract_shopify_msg(reply.json.as_ref());
    let status = reply.status;
    let (code, retryable, retry_after_ms) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => {
            let ra = reply
                .headers
                .get("retry-after")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|n| n.is_finite())
                .map(|n| (n * 1000.0) as u64);
            ("CONNECTOR_RATE_LIMITED", true, ra)
        }
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, None),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = retry_after_ms;
    if let Some(b) = &reply.json
        && let Ok(s) = serde_json::to_string(b)
    {
        err.vendor_error = Some(redact_shopify(&s));
    }
    err
}

async fn shopify_req(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    token: &str,
    method: &str,
    endpoint: &str,
    qs: Option<&str>,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let url = match qs.filter(|q| !q.is_empty()) {
        Some(q) => format!("{base_url}/{endpoint}.json?{q}"),
        None => format!("{base_url}/{endpoint}.json"),
    };
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        method,
        &[ConnectorAuth::header("X-Shopify-Access-Token", token)],
        &[],
        body,
        None,
        TIMEOUT_MS,
        method != "GET",
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(shopify_status_error(&reply));
    }
    require_json_reply(VENDOR, "Shopify", method != "GET", true, &reply)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyApiRequestComponent", true)?;
        run_dynamic_passthrough(
            VENDOR,
            "Shopify API Request",
            &base_url,
            vec![("X-Shopify-Access-Token".to_string(), token)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn create_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyCreateProductComponent", false)?;
        let mut payload = Map::new();
        payload.insert(
            "title".to_string(),
            Value::String(req_str_input(ctx, "title").to_string()),
        );
        for key in ["body_html", "vendor", "product_type", "tags"] {
            if let Some(v) = opt_str_input(ctx, key) {
                payload.insert(key.to_string(), Value::String(v.to_string()));
            }
        }
        if let Some(variants) = ctx.inputs.get("variants") {
            payload.insert("variants".to_string(), variants.clone());
        }
        let body = json!({ "product": Value::Object(payload) });
        let data = shopify_req(ctx, &base_url, &token, "POST", "products", None, Some(&body)).await?;
        let product = prop(&data, "product").cloned().unwrap_or(Value::Null);
        let _ = written_id(VENDOR, "Shopify", prop(&product, "id"))?;
        Ok(json!({ "product": product }))
    })
}

fn get_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyGetOrderComponent", false)?;
        let oid = opt_num_input(ctx, "orderId")
            .map(|v| js_num_str(&v))
            .unwrap_or_else(|| req_str_input(ctx, "orderId").to_string());
        let seg = path_seg(VENDOR, "orderId", &oid)?;
        let data = shopify_req(
            ctx,
            &base_url,
            &token,
            "GET",
            &format!("orders/{seg}"),
            None,
            None,
        )
        .await?;
        let order = prop(&data, "order").cloned().unwrap_or(Value::Null);
        let _ = found_id(VENDOR, "Shopify", prop(&order, "id"))?;
        Ok(json!({ "order": order }))
    })
}

fn get_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyGetProductComponent", false)?;
        let pid = opt_num_input(ctx, "productId")
            .map(|v| js_num_str(&v))
            .unwrap_or_else(|| req_str_input(ctx, "productId").to_string());
        let seg = path_seg(VENDOR, "productId", &pid)?;
        let data = shopify_req(
            ctx,
            &base_url,
            &token,
            "GET",
            &format!("products/{seg}"),
            None,
            None,
        )
        .await?;
        let product = prop(&data, "product").cloned().unwrap_or(Value::Null);
        let _ = found_id(VENDOR, "Shopify", prop(&product, "id"))?;
        Ok(json!({ "product": product }))
    })
}

fn list_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyListOrdersComponent", false)?;
        let mut pairs = Vec::new();
        if let Some(st) = opt_str_input(ctx, "status").filter(|s| !js_trim(s).is_empty()) {
            pairs.push(("status", st.to_string()));
        }
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", lim.to_string()));
        }
        let qs = build_query(&pairs);
        let data = shopify_req(ctx, &base_url, &token, "GET", "orders", Some(&qs), None).await?;
        let Some(orders) = prop(&data, "orders").filter(|v| v.is_array()).cloned() else {
            return Err(unreadable_answer(VENDOR, "Shopify", false, false));
        };
        Ok(json!({ "orders": orders }))
    })
}

fn list_products<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyListProductsComponent", false)?;
        let mut pairs = Vec::new();
        if let Some(lim) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", lim.to_string()));
        }
        if let Some(t) = opt_str_input(ctx, "title").filter(|s| !js_trim(s).is_empty()) {
            pairs.push(("title", t.to_string()));
        }
        let qs = build_query(&pairs);
        let data = shopify_req(ctx, &base_url, &token, "GET", "products", Some(&qs), None).await?;
        let Some(products) = prop(&data, "products").filter(|v| v.is_array()).cloned() else {
            return Err(unreadable_answer(VENDOR, "Shopify", false, false));
        };
        Ok(json!({ "products": products }))
    })
}

fn update_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = shopify_creds(ctx, "ShopifyUpdateProductComponent", false)?;
        let cleaned = blank_to_undefined(
            ctx.inputs,
            &[
                "title",
                "body_html",
                "vendor",
                "product_type",
                "tags",
                "status",
            ],
        );
        let pid_val = opt_num_input(ctx, "productId")
            .unwrap_or_else(|| Value::String(req_str_input(ctx, "productId").to_string()));
        let pid_str = js_num_str(&pid_val);
        let seg = path_seg(VENDOR, "productId", &pid_str)?;
        let mut payload = Map::new();
        payload.insert("id".to_string(), pid_val);
        for key in [
            "title",
            "body_html",
            "vendor",
            "product_type",
            "tags",
            "status",
        ] {
            if let Some(v) = cleaned.get(key).and_then(Value::as_str) {
                payload.insert(key.to_string(), Value::String(v.to_string()));
            }
        }
        let body = json!({ "product": Value::Object(payload) });
        let data = shopify_req(
            ctx,
            &base_url,
            &token,
            "PUT",
            &format!("products/{seg}"),
            None,
            Some(&body),
        )
        .await?;
        let product = prop(&data, "product").cloned().unwrap_or(Value::Null);
        let _ = written_id(VENDOR, "Shopify", prop(&product, "id"))?;
        Ok(json!({ "product": product }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("shopify.shopify_api_request", 1, api_request),
        action_entry(
            "shopify.shopify-create-product",
            2,
            RepeatSafety::Unsafe,
            create_product,
        ),
        action_entry(
            "shopify.shopify-get-order",
            1,
            RepeatSafety::ReadOnly,
            get_order,
        ),
        action_entry(
            "shopify.shopify-get-product",
            1,
            RepeatSafety::ReadOnly,
            get_product,
        ),
        action_entry(
            "shopify.shopify-list-orders",
            1,
            RepeatSafety::ReadOnly,
            list_orders,
        ),
        action_entry(
            "shopify.shopify-list-products",
            1,
            RepeatSafety::ReadOnly,
            list_products,
        ),
        action_entry(
            "shopify.shopify-update-product",
            2,
            RepeatSafety::Idempotent,
            update_product,
        ),
    ]
}
