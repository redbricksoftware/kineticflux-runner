//! Group G10: BigCommerce (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::decimal::{parse_decimal_input, ParseDecimalOptions};
use crate::connectors::groups::g10::common::{list_in_owned, path_seg_js, val_to_seg_str};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    as_obj_or_empty, assert_connector_subdomain, standard_g9_error,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "bigcommerce";
const NAME: &str = "BigCommerce";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)X-Auth-Token:\s*\S+").unwrap())
        .replace_all(s, "X-Auth-Token: [REDACTED]");
    RE2.get_or_init(|| Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s1, r#""accessToken": "[REDACTED]""#)
        .into_owned()
}

fn bc_base(store_hash: &str, ver: &str) -> Result<String, ConnectorError> {
    let sh = assert_connector_subdomain(store_hash, "storeHash")?;
    Ok(format!("https://api.bigcommerce.com/stores/{sh}/{ver}"))
}

async fn bc_req(
    ctx: &ConnectorContext<'_>,
    ver: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = bc_base(cred_str(conn, "storeHash"), ver)?;
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::header("X-Auth-Token", cred_str(conn, "accessToken"))];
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
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("BigCommerce API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            retryable_ov,
        ));
    }
    let val = read_json_g8(VENDOR, NAME, writes, false, &reply)?;
    if ver == "v2" && method == "GET" && (reply.status == 204 || reply.status == 205) {
        return Ok(json!([]));
    }
    Ok(val)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = bc_base(cred_str(conn, "storeHash"), "v3")?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("X-Auth-Token".to_string(), cred_str(conn, "accessToken").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_create_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let price = parse_decimal_input(
            req_str_input(ctx, "price"),
            &ParseDecimalOptions {
                vendor: VENDOR,
                field: "Price",
                positive: false,
                non_negative: true,
                exact: true,
            },
        )?;
        let weight = parse_decimal_input(
            req_str_input(ctx, "weight"),
            &ParseDecimalOptions {
                vendor: VENDOR,
                field: "Weight",
                positive: false,
                non_negative: true,
                exact: false,
            },
        )?;
        let body = json!({
            "name": req_str_input(ctx, "name"),
            "type": req_str_input(ctx, "type"),
            "weight": f64_to_json(weight),
            "price": f64_to_json(price),
        });
        let resp = bc_req(ctx, "v3", "POST", "/catalog/products", Some(&body), true, Some(false)).await?;
        let inner = prop(&resp, "data").unwrap_or(&resp);
        let first = match inner {
            Value::Array(arr) => arr.first(),
            other => Some(other),
        };
        let product = as_obj_or_empty(first);
        written_id(VENDOR, NAME, prop(&product, "id"))?;
        Ok(json!({ "product": product }))
    })
}

fn run_get_product<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pid_str = val_to_seg_str(ctx.inputs.get("productId"));
        let pid = path_seg_js(VENDOR, "productId", &pid_str)?;
        let resp = bc_req(ctx, "v3", "GET", &format!("/catalog/products/{pid}"), None, false, None).await?;
        let inner = prop(&resp, "data").unwrap_or(&resp);
        let product = as_obj_or_empty(Some(inner));
        found_id(VENDOR, NAME, prop(&product, "id"))?;
        Ok(json!({ "product": product }))
    })
}

fn run_list_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let resp = bc_req(ctx, "v2", "GET", &format!("/orders?limit={limit}"), None, false, None).await?;
        let orders: Vec<Value> = list_in_owned(VENDOR, NAME, Some(&resp))?
            .into_iter()
            .map(|o| as_obj_or_empty(Some(&o)))
            .collect();
        Ok(json!({ "orders": orders }))
    })
}

fn run_list_products<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let resp = bc_req(ctx, "v3", "GET", &format!("/catalog/products?limit={limit}"), None, false, None).await?;
        let products: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&resp, "data"))?
            .into_iter()
            .map(|p| as_obj_or_empty(Some(&p)))
            .collect();
        Ok(json!({ "products": products }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("bigcommerce.bigcommerce_api_request", 1, run_api_request),
        action_entry("bigcommerce.create_product", 3, RepeatSafety::Unsafe, run_create_product),
        action_entry("bigcommerce.get_product", 1, RepeatSafety::ReadOnly, run_get_product),
        action_entry("bigcommerce.list_orders", 1, RepeatSafety::ReadOnly, run_list_orders),
        action_entry("bigcommerce.list_products", 1, RepeatSafety::ReadOnly, run_list_products),
    ]
}
