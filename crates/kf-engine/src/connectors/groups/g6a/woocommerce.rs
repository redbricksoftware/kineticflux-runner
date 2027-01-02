//! WooCommerce native G6a action: `woocommerce.woocommerce_create_order@1`.

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, opt_nonempty_str, opt_str_input,
    req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, http_status_error, js_as_record, normalize_base_url,
    redact_basic_bearer, redact_json_field, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, ConnectorError};
use crate::connectors::object_access::{as_record, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "woocommerce";
const TIMEOUT_MS: u64 = 30_000;

fn redact_wc(s: &str) -> String {
    let s = redact_basic_bearer(s);
    let s = redact_json_field(&s, "consumerKey");
    redact_json_field(&s, "consumerSecret")
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["WOOCOMMERCE_API_KEY"])?;
        let store_url = normalize_base_url(cred_str(conn, "storeUrl"));
        let ck = cred_str(conn, "consumerKey");
        let cs = cred_str(conn, "consumerSecret");
        let basic = format!("Basic {}", B64_STD.encode(format!("{ck}:{cs}").as_bytes()));
        let base_url = format!("{store_url}/wp-json/wc/v3");
        run_dynamic_passthrough(
            VENDOR,
            "WooCommerce API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn list_products<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["WOOCOMMERCE_API_KEY"])?;
        let store_url = normalize_base_url(cred_str(conn, "storeUrl"));
        let ck = cred_str(conn, "consumerKey");
        let cs = cred_str(conn, "consumerSecret");
        let limit = opt_i64_input(ctx, "perPage").unwrap_or(10);
        let url = format!("{store_url}/wp-json/wc/v3/products?per_page={limit}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(ck, cs)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            let msg = reply
                .json
                .as_ref()
                .and_then(|j| prop(j, "message").or_else(|| prop(j, "error")))
                .map(message_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("WooCommerce API error: {}", reply.status));
            return Err(http_status_error(
                VENDOR,
                reply.status,
                redact_wc(&msg),
                &reply.headers,
                ctx.now_ms(),
                None,
            ));
        }
        let data = require_json_reply(VENDOR, "WooCommerce", false, false, &reply)?;
        let products: Vec<Value> = list_in(VENDOR, "WooCommerce", Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({ "products": products }))
    })
}

fn create_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["WOOCOMMERCE_API_KEY"])?;
        let store_url = normalize_base_url(cred_str(conn, "storeUrl"));
        let ck = cred_str(conn, "consumerKey");
        let cs = cred_str(conn, "consumerSecret");

        let line_items_str = req_str_input(ctx, "lineItems");
        let mut parsed_items: Value = serde_json::from_str(line_items_str).map_err(|_| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Line Items must be a valid JSON array (e.g. [{\"product_id\": 93, \"quantity\": 2}])",
            )
        })?;
        crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed_items);
        if !parsed_items.is_array() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Line Items must be a JSON array",
            ));
        }

        let mut body = Map::new();
        body.insert("line_items".to_string(), parsed_items);
        if let Some(pm) = opt_nonempty_str(ctx, "paymentMethod") {
            body.insert("payment_method".to_string(), Value::String(pm.to_string()));
        }
        if let Some(billing_str) = ctx
            .inputs
            .get("billing")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let mut parsed_billing: Value = crate::raw_json::parse_json_slice_js(billing_str.as_bytes()).map_err(|_| {
                ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Billing Address must be a valid JSON object",
                )
            })?;
            crate::connectors::groups::g6a::common::normalize_js_numbers(&mut parsed_billing);
            body.insert("billing".to_string(), parsed_billing);
        }

        let url = format!("{store_url}/wp-json/wc/v3/orders");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[basic_auth(ck, cs)],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            let msg = reply
                .json
                .as_ref()
                .and_then(|j| prop(j, "message").or_else(|| prop(j, "error")))
                .map(message_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("WooCommerce API error: {}", reply.status));
            return Err(http_status_error(
                VENDOR,
                reply.status,
                redact_wc(&msg),
                &reply.headers,
                ctx.now_ms(),
                Some(false),
            ));
        }
        let data = require_json_reply(VENDOR, "WooCommerce", true, true, &reply)?;
        let order = if data.is_object() { data } else { json!({}) };
        let _ = written_id(VENDOR, "WooCommerce", prop(&order, "id"))?;
        Ok(json!({ "order": order }))
    })
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn list_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["WOOCOMMERCE_API_KEY"])?;
        let store_url = normalize_base_url(cred_str(conn, "storeUrl"));
        let ck = cred_str(conn, "consumerKey");
        let cs = cred_str(conn, "consumerSecret");

        let limit = opt_i64_input(ctx, "perPage").unwrap_or(10);
        let order_status = opt_str_input(ctx, "status").unwrap_or("any");
        let encoded_status = encode_uri_component(order_status);

        let url = format!("{store_url}/wp-json/wc/v3/orders?per_page={limit}&status={encoded_status}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(ck, cs)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            let msg = reply
                .json
                .as_ref()
                .and_then(|j| prop(j, "message").or_else(|| prop(j, "error")))
                .map(message_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("WooCommerce API error: {}", reply.status));
            return Err(http_status_error(
                VENDOR,
                reply.status,
                redact_wc(&msg),
                &reply.headers,
                ctx.now_ms(),
                None,
            ));
        }
        let data = require_json_reply(VENDOR, "WooCommerce", false, false, &reply)?;
        let orders: Vec<Value> = list_in(VENDOR, "WooCommerce", Some(&data))?
            .iter()
            .map(|i| Value::Object(as_record(i).clone()))
            .collect();
        Ok(json!({ "orders": orders }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("woocommerce.woocommerce_api_request", 1, api_request),
        action_entry(
            "woocommerce.woocommerce_create_order",
            1,
            RepeatSafety::Unsafe,
            create_order,
        ),
        action_entry(
            "woocommerce.woocommerce_list_orders",
            1,
            RepeatSafety::ReadOnly,
            list_orders,
        ),
        action_entry(
            "woocommerce.woocommerce_list_products",
            1,
            RepeatSafety::ReadOnly,
            list_products,
        ),
    ]
}
