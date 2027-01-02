//! Chargebee native G6a actions:
//! - `chargebee.chargebee_create_subscription@2`
//! - `chargebee.chargebee_get_subscription@2`
//! - `chargebee.chargebee_list_customers@1`
//! - `chargebee.chargebee_list_subscriptions@1`

use bytes::Bytes;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, http_status_error, redact_basic_bearer, redact_json_field,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorError};
use crate::connectors::idempotency::idempotency_key_up_to;
use crate::connectors::object_access::{as_array, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "chargebee";
const TIMEOUT_MS: u64 = 30_000;

fn redact_cb(s: &str) -> String {
    let s = redact_basic_bearer(s);
    redact_json_field(&s, "apiKey")
}

fn cb_host(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let site = cred_str(conn, "site");
    let api_key = cred_str(conn, "apiKey");
    let host = CheckedHost::from_subdomain(VENDOR, site, ".chargebee.com")?;
    Ok((format!("{}/api/v2", host.as_str()), api_key.to_string()))
}

fn cb_status_error(
    reply_status: u16,
    json_body: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
    retryable_override: Option<bool>,
) -> ConnectorError {
    let msg = json_body
        .and_then(|j| prop(j, "message"))
        .map(message_text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Chargebee API error: {reply_status}"));
    http_status_error(
        VENDOR,
        reply_status,
        redact_cb(&msg),
        headers,
        now_ms,
        retryable_override,
    )
}

fn num_or_zero(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Number(n)) => Value::Number(n.clone()),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .map(|n| {
                if n.fract() == 0.0 && n.abs() < (i64::MAX as f64) {
                    json!(n as i64)
                } else {
                    json!(n)
                }
            })
            .unwrap_or_else(|| json!(0)),
        _ => json!(0),
    }
}

fn next_offset(data: &Value) -> Value {
    match prop(data, "next_offset") {
        None | Some(Value::Null) => Value::Null,
        Some(v) => Value::String(str_val(Some(v), "")),
    }
}

fn non_empty(v: Option<&str>) -> Option<&str> {
    v.filter(|s| !s.is_empty())
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = cb_host(ctx)?;
        let basic = format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("{api_key}:").as_bytes()));
        run_dynamic_passthrough(
            VENDOR,
            "Chargebee API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[
                ("Accept", "application/json"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            ctx,
        )
        .await
    })
}

fn create_subscription<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let plan_id = non_empty(opt_str_input(ctx, "plan_id"));
        let item_price_id = non_empty(opt_str_input(ctx, "item_price_id"));
        let customer_id = non_empty(opt_str_input(ctx, "customer_id"));
        let customer_email = non_empty(opt_str_input(ctx, "customer_email"));
        let customer_first_name = non_empty(opt_str_input(ctx, "customer_first_name"));
        let customer_last_name = non_empty(opt_str_input(ctx, "customer_last_name"));
        let has_new_customer = customer_email.is_some()
            || customer_first_name.is_some()
            || customer_last_name.is_some();

        let (base_url, api_key) = cb_host(ctx)?;

        let (path, form_body) = {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            let path = if let (Some(pid), None, None) = (plan_id, item_price_id, customer_id) {
                ser.append_pair("plan_id", pid);
                "/subscriptions".to_string()
            } else if let (Some(ipid), Some(cid), None, false) =
                (item_price_id, customer_id, plan_id, has_new_customer)
            {
                ser.append_pair("subscription_items[item_price_id][0]", ipid);
                let cid_seg = path_seg(VENDOR, "customerId", cid)?;
                format!("/customers/{cid_seg}/subscription_for_items")
            } else {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Chargebee Create Subscription needs either Plan ID (Product Catalog 1.0, with the email and name of the new customer) or Item Price ID and Customer ID (Product Catalog 2.0, for a customer that exists), but not both.",
                ));
            };

            if let Some(e) = customer_email {
                ser.append_pair("customer[email]", e);
            }
            if let Some(f) = customer_first_name {
                ser.append_pair("customer[first_name]", f);
            }
            if let Some(l) = customer_last_name {
                ser.append_pair("customer[last_name]", l);
            }
            (path, ser.finish())
        };

        let idem_key = idempotency_key_up_to(100, &ctx.idempotency_context());
        let mut extra_headers: Vec<(&str, &str)> =
            vec![("content-type", "application/x-www-form-urlencoded")];
        if !idem_key.is_empty() {
            extra_headers.push(("chargebee-idempotency-key", &idem_key));
        }

        let url = format!("{base_url}{path}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[basic_auth(&api_key, "")],
            &extra_headers,
            None,
            Some(Bytes::from(form_body.into_bytes())),
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;

        if !(200..300).contains(&reply.status) {
            let override_retry = if reply.status >= 500 {
                Some(false)
            } else {
                None
            };
            return Err(cb_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
                override_retry,
            ));
        }

        let data = require_json_reply(VENDOR, "Chargebee", true, false, &reply)?;
        let sub = prop(&data, "subscription")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let cust = prop(&data, "customer")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let sub_id = written_id(VENDOR, "Chargebee", prop(&sub, "id"))?;
        Ok(json!({
            "subscription": sub,
            "customer": cust,
            "subscription_id": str_val(Some(&sub_id), ""),
            "subscription_status": str_val(prop(&sub, "status"), ""),
            "customer_id": str_val(prop(&cust, "id"), ""),
        }))
    })
}

fn get_subscription<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = cb_host(ctx)?;
        let sub_id = req_str_input(ctx, "subscriptionId");
        let seg = path_seg(VENDOR, "subscriptionId", sub_id)?;
        let url = format!("{base_url}/subscriptions/{seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cb_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
                None,
            ));
        }
        let data = require_json_reply(VENDOR, "Chargebee", false, false, &reply)?;
        let sub = prop(&data, "subscription")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let _ = found_id(VENDOR, "Chargebee", prop(&sub, "id"))?;
        let item_price_id = prop(&sub, "subscription_items")
            .map(as_array)
            .unwrap_or(&[])
            .iter()
            .find(|item| prop(item, "item_type").and_then(Value::as_str) == Some("plan"))
            .and_then(|item| prop(item, "item_price_id"))
            .map(|v| str_val(Some(v), ""))
            .unwrap_or_default();
        Ok(json!({
            "id": str_val(prop(&sub, "id"), ""),
            "plan_id": str_val(prop(&sub, "plan_id"), ""),
            "item_price_id": item_price_id,
            "status": str_val(prop(&sub, "status"), ""),
            "customer_id": str_val(prop(&sub, "customer_id"), ""),
            "created_at": num_or_zero(prop(&sub, "created_at")),
            "updated_at": num_or_zero(prop(&sub, "updated_at")),
            "subscription": sub,
        }))
    })
}

fn list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = cb_host(ctx)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(off) = non_empty(opt_str_input(ctx, "offset")) {
            pairs.push(("offset", off.to_string()));
        }
        let url = format!("{base_url}/customers?{}", build_query(&pairs));
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cb_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
                None,
            ));
        }
        let data = require_json_reply(VENDOR, "Chargebee", false, false, &reply)?;
        let raw_list = list_in(VENDOR, "Chargebee", prop(&data, "list"))?;
        let customers: Vec<Value> = raw_list
            .iter()
            .map(|entry| {
                prop(entry, "customer")
                    .filter(|v| !v.is_null())
                    .cloned()
                    .unwrap_or_else(|| json!({}))
            })
            .collect();
        Ok(json!({
            "customers": customers,
            "nextOffset": next_offset(&data),
        }))
    })
}

fn list_subscriptions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = cb_host(ctx)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(off) = non_empty(opt_str_input(ctx, "offset")) {
            pairs.push(("offset", off.to_string()));
        }
        let url = format!("{base_url}/subscriptions?{}", build_query(&pairs));
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[basic_auth(&api_key, "")],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(cb_status_error(
                reply.status,
                reply.json.as_ref(),
                &reply.headers,
                ctx.now_ms(),
                None,
            ));
        }
        let data = require_json_reply(VENDOR, "Chargebee", false, false, &reply)?;
        let raw_list = list_in(VENDOR, "Chargebee", prop(&data, "list"))?;
        let subscriptions: Vec<Value> = raw_list
            .iter()
            .map(|entry| {
                prop(entry, "subscription")
                    .filter(|v| !v.is_null())
                    .cloned()
                    .unwrap_or_else(|| json!({}))
            })
            .collect();
        Ok(json!({
            "subscriptions": subscriptions,
            "nextOffset": next_offset(&data),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("chargebee.chargebee_api_request", 3, api_request),
        action_entry(
            "chargebee.chargebee_create_subscription",
            2,
            RepeatSafety::IdempotentForMinutes,
            create_subscription,
        ),
        action_entry(
            "chargebee.chargebee_get_subscription",
            2,
            RepeatSafety::ReadOnly,
            get_subscription,
        ),
        action_entry(
            "chargebee.chargebee_list_customers",
            1,
            RepeatSafety::ReadOnly,
            list_customers,
        ),
        action_entry(
            "chargebee.chargebee_list_subscriptions",
            1,
            RepeatSafety::ReadOnly,
            list_subscriptions,
        ),
    ]
}
