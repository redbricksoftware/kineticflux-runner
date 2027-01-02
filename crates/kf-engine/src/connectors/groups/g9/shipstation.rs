//! Group G9: ShipStation (5 actions).

use serde_json::{json, Value};

use crate::connectors::decimal::{decimal_text, ParseDecimalOptions};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    basic_auth, basic_auth_header, opt_js_num_or_null, opt_js_str_or_null, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "shipstation";
const NAME: &str = "ShipStation";
const BASE: &str = "https://ssapi.shipstation.com";

async fn ss_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), cred_str(conn, "apiSecret"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| {
                non_empty_str(prop(d, "ExceptionMessage"))
                    .or_else(|| non_empty_str(prop(d, "message")))
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("ShipStation API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            msg,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            true,
            true,
            None,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), cred_str(conn, "apiSecret"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_get_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let oid = path_seg(VENDOR, "orderId", req_str_input(ctx, "orderId"))?;
        let order = ss_req(ctx, "GET", &format!("/orders/{oid}"), None, false).await?;
        found_id(VENDOR, NAME, prop(&order, "orderId"))?;
        Ok(json!({
            "orderId": opt_js_num_or_null(prop(&order, "orderId")),
            "orderNumber": opt_js_str_or_null(prop(&order, "orderNumber")),
            "orderStatus": opt_js_str_or_null(prop(&order, "orderStatus")),
            "orderDate": opt_js_str_or_null(prop(&order, "orderDate")),
            "orderTotal": opt_js_num_or_null(prop(&order, "orderTotal")),
            "amountPaid": opt_js_num_or_null(prop(&order, "amountPaid")),
            "shipTo": prop(&order, "shipTo").cloned().unwrap_or(Value::Null),
            "items": prop(&order, "items").cloned().unwrap_or_else(|| json!([])),
            "rawOrder": order,
        }))
    })
}

fn run_get_rates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_weight = req_str_input(ctx, "weightValue");
        let w_text = decimal_text(
            raw_weight,
            &ParseDecimalOptions {
                vendor: VENDOR,
                field: "Weight Value",
                positive: true,
                non_negative: false,
                exact: false,
            },
        )?;
        let w_num: f64 = w_text.parse().unwrap_or(0.0);
        let body = json!({
            "carrierCode": req_str_input(ctx, "carrierCode"),
            "fromPostalCode": req_str_input(ctx, "fromPostalCode"),
            "toPostalCode": req_str_input(ctx, "toPostalCode"),
            "toCountry": req_str_input(ctx, "toCountry"),
            "weight": {
                "value": crate::connectors::groups::g6a::common::f64_to_json(w_num),
                "units": opt_str_input(ctx, "weightUnits").unwrap_or("ounces"),
            },
        });
        let data = ss_req(ctx, "POST", "/shipments/getrates", Some(&body), false).await?;
        let rates: Vec<Value> = list_in(VENDOR, NAME, Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({ "rates": rates }))
    })
}

fn run_list_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(100);
        let p = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[("pageSize", ps.to_string()), ("page", p.to_string())]);
        let data = ss_req(ctx, "GET", &format!("/orders?{qs}"), None, false).await?;
        let orders: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "orders"))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({
            "orders": orders,
            "total": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "total"), 0.0)),
            "page": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "page"), 1.0)),
            "pages": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "pages"), 1.0)),
        }))
    })
}

fn run_list_shipments<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(100);
        let p = opt_i64_input(ctx, "page").unwrap_or(1);
        let qs = build_query(&[("pageSize", ps.to_string()), ("page", p.to_string())]);
        let data = ss_req(ctx, "GET", &format!("/shipments?{qs}"), None, false).await?;
        let shipments: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "shipments"))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({
            "shipments": shipments,
            "total": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "total"), 0.0)),
            "page": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "page"), 1.0)),
            "pages": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "pages"), 1.0)),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("shipstation.shipstation_api_request", 1, run_api_request),
        action_entry("shipstation.shipstation_get_order", 1, RepeatSafety::ReadOnly, run_get_order),
        action_entry("shipstation.shipstation_get_rates", 2, RepeatSafety::ReadOnly, run_get_rates),
        action_entry("shipstation.shipstation_list_orders", 1, RepeatSafety::ReadOnly, run_list_orders),
        action_entry("shipstation.shipstation_list_shipments", 1, RepeatSafety::ReadOnly, run_list_shipments),
    ]
}
