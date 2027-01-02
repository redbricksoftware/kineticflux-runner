//! Group G3: Stripe (7 actions, replacing `stripe` SDK over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, found_id, opt_bool_input, opt_i64_input, opt_nonempty_str,
    path_seg, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::common::{
    g3_arr, g3_transport_err, resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::idempotency::run_idempotency_key;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::rate_limit_wait::{is_without_answer, sleep_retry_cancellable};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "stripe";
const DISPLAY: &str = "Stripe";
const BASE: &str = "https://api.stripe.com";
const STRIPE_VERSION: &str = "2026-12-16.endive";
const EXPECTED_AUTH: &[&str] = &["API_KEY"];

fn apply_stripe_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

const STRIPE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Stripe API Request",
    base_url: BASE,
    auth_types: EXPECTED_AUTH,
    default_headers: &[
        ("Accept", "application/json"),
        ("Content-Type", "application/x-www-form-urlencoded"),
    ],
    path_allow_pattern: None,
    apply_auth: apply_stripe_auth,
};

fn is_valid_key(k: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(sk|rk)_(test|live)_").unwrap()).is_match(k)
}

fn redact_stripe(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(sk|rk|pk|whsec)_(test|live)_[A-Za-z0-9]+").unwrap())
        .replace_all(s, "[redacted-stripe-key]")
        .into_owned()
}

fn require_stripe_key<'a>(ctx: &'a ConnectorContext<'_>) -> Result<&'a str, ConnectorError> {
    let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
    let key = cred_str(conn, "apiKey");
    if !is_valid_key(key) {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Stripe API key must start with sk_test_, sk_live_, rk_test_, or rk_live_.",
        ));
    }
    Ok(key)
}

fn wrap_stripe_http(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let err_obj = parsed.as_ref().and_then(|v| v.get("error")).and_then(Value::as_object);
    let mut err = if let Some(eo) = err_obj {
        let msg = eo
            .get("message")
            .and_then(Value::as_str)
            .map(redact_stripe)
            .unwrap_or_default();
        match status {
            401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
            429 => {
                let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
                e.retryable = true;
                e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
                e
            }
            409 | 500..=599 => {
                let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
                e.retryable = true;
                e
            }
            _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        }
    } else if status == 409 || status >= 500 {
        let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, "");
        e.retryable = true;
        e
    } else {
        ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, "")
    };
    err.status = Some(status);
    err
}

async fn stripe_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    url: &str,
    form_body: Option<String>,
    idempotency_key: Option<String>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let auth = ConnectorAuth::Bearer(api_key.to_string());
    let max_retries = 2usize;
    // `_getSleepTimeInMS`: its backoff for these two tries is never longer than its shortest wait.
    let wait = || async { sleep_retry_cancellable(ctx, 500).await.map_err(|e| g3_transport_err(VENDOR, e, writes)) };
    for attempt in 0..=max_retries {
        let mut hdrs = HashMap::new();
        hdrs.insert("Accept".to_string(), "application/json".to_string());
        hdrs.insert("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string());
        hdrs.insert("Stripe-Version".to_string(), STRIPE_VERSION.to_string());
        if let Some(ref ik) = idempotency_key {
            hdrs.insert("Idempotency-Key".to_string(), ik.clone());
        }
        let body_bytes = form_body.as_ref().map(|s| Bytes::from(s.as_bytes().to_vec()));
        // The SDK repeats a lost request as well: each POST has an idempotency key.
        let reply = match send_g3_http(ctx, method, url, hdrs, body_bytes, Some(&auth)).await {
            Err(e) if is_without_answer(&e) && attempt < max_retries && (!writes || idempotency_key.is_some()) => {
                wait().await?;
                continue;
            }
            answer => answer.map_err(|e| g3_transport_err(VENDOR, e, writes))?,
        };
        if reply.status >= 400 {
            let should_retry = match reply.headers.get("stripe-should-retry").map(String::as_str) {
                Some("true") => true,
                Some("false") => false,
                _ => reply.status == 409 || reply.status >= 500,
            };
            if should_retry && attempt < max_retries {
                wait().await?;
                continue;
            }
            return Err(wrap_stripe_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
        }
        if reply.body.is_empty() {
            return Err(unreadable_answer(VENDOR, DISPLAY, writes, writes));
        }
        return serde_json::from_slice::<Value>(&reply.body)
            .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false));
    }
    Err(unreadable_answer(VENDOR, DISPLAY, writes, false))
}

fn push_metadata(pairs: &mut Vec<(&str, String)>, ctx: &ConnectorContext<'_>) -> Vec<(String, String)> {
    let _ = pairs;
    let mut owned = Vec::new();
    if let Some(meta) = ctx.inputs.get("metadata").and_then(Value::as_object) {
        for (k, v) in meta {
            if let Some(s) = v.as_str() {
                owned.push((format!("metadata[{k}]"), s.to_string()));
            } else if !v.is_null() {
                owned.push((format!("metadata[{k}]"), v.to_string()));
            }
        }
    }
    owned
}

fn encode_form_raw(pairs: &[(String, String)]) -> String {
    use crate::connectors::passthrough::encode_uri_component_rfc3986;
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        let enc_k = encode_uri_component_rfc3986(k)
            .replace("%5B", "[")
            .replace("%5D", "]");
        out.push_str(&enc_k);
        out.push('=');
        let enc = encode_uri_component_rfc3986(v)
            .replace("%5B", "[")
            .replace("%5D", "]");
        out.push_str(&enc);
    }
    out
}

fn idem_key(ctx: &ConnectorContext<'_>) -> String {
    run_idempotency_key(&ctx.idempotency_context())
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&STRIPE_PT, ctx).await })
}

fn run_create_charge<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let key = require_stripe_key(ctx)?;
        let mut pairs = vec![
            ("amount".to_string(), opt_i64_input(ctx, "amount").unwrap_or(0).to_string()),
            ("currency".to_string(), req_str_input(ctx, "currency").to_string()),
        ];
        if let Some(v) = opt_nonempty_str(ctx, "customerId").or_else(|| opt_nonempty_str(ctx, "customer")) {
            pairs.push(("customer".to_string(), v.to_string()));
        }
        if let Some(v) = opt_nonempty_str(ctx, "paymentMethodId").or_else(|| opt_nonempty_str(ctx, "paymentMethod")) {
            pairs.push(("payment_method".to_string(), v.to_string()));
        }
        if let Some(v) = opt_nonempty_str(ctx, "description") {
            pairs.push(("description".to_string(), v.to_string()));
        }
        let confirm = opt_bool_input(ctx, "confirm").unwrap_or(true);
        pairs.push(("confirm".to_string(), confirm.to_string()));
        if confirm {
            pairs.push(("automatic_payment_methods[enabled]".to_string(), "true".to_string()));
            pairs.push(("automatic_payment_methods[allow_redirects]".to_string(), "never".to_string()));
        }
        pairs.extend(push_metadata(&mut vec![], ctx));
        let data = stripe_fetch(ctx, key, "POST", &format!("{BASE}/v1/payment_intents"), Some(encode_form_raw(&pairs)), Some(idem_key(ctx)), true).await?;
        let Some(id) = data.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        };
        Ok(json!({
            "paymentIntentId": id,
            "status": data.get("status").cloned().unwrap_or(Value::Null),
            "amount": data.get("amount").cloned().unwrap_or(Value::Null),
            "currency": data.get("currency").cloned().unwrap_or(Value::Null),
            "clientSecret": data.get("client_secret").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_create_customer<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let key = require_stripe_key(ctx)?;
        let mut pairs = Vec::new();
        for (inp, field) in [
            ("email", "email"),
            ("name", "name"),
            ("phone", "phone"),
            ("description", "description"),
        ] {
            if let Some(v) = opt_nonempty_str(ctx, inp) {
                pairs.push((field.to_string(), v.to_string()));
            }
        }
        pairs.extend(push_metadata(&mut vec![], ctx));
        let data = stripe_fetch(ctx, key, "POST", &format!("{BASE}/v1/customers"), Some(encode_form_raw(&pairs)), Some(idem_key(ctx)), true).await?;
        let Some(id) = data.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        };
        Ok(json!({
            "customerId": id,
            "email": data.get("email").cloned().unwrap_or(Value::Null),
            "created": data.get("created").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_create_subscription<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let key = require_stripe_key(ctx)?;
        let qty = opt_i64_input(ctx, "quantity").unwrap_or(1);
        let cust = opt_nonempty_str(ctx, "customerId").unwrap_or_else(|| req_str_input(ctx, "customer"));
        let mut pairs = vec![
            ("customer".to_string(), cust.to_string()),
            ("items[0][price]".to_string(), req_str_input(ctx, "priceId").to_string()),
            ("items[0][quantity]".to_string(), qty.to_string()),
        ];
        if let Some(td) = opt_i64_input(ctx, "trialPeriodDays") {
            pairs.push(("trial_period_days".to_string(), td.to_string()));
        }
        pairs.extend(push_metadata(&mut vec![], ctx));
        let data = stripe_fetch(ctx, key, "POST", &format!("{BASE}/v1/subscriptions"), Some(encode_form_raw(&pairs)), Some(idem_key(ctx)), true).await?;
        let Some(id) = data.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        };
        let cpe = match prop(&data, "items") {
            Some(i) if !i.is_null() => g3_arr(prop(i, "data"))
                .and_then(|a| a.first())
                .and_then(|it| it.get("current_period_end"))
                .cloned()
                .unwrap_or(json!(0)),
            _ => return Err(unreadable_answer(VENDOR, DISPLAY, true, false)),
        };
        Ok(json!({
            "subscriptionId": id,
            "status": data.get("status").cloned().unwrap_or(Value::Null),
            "currentPeriodEnd": cpe,
        }))
    })
}

fn run_get_customer<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let key = require_stripe_key(ctx)?;
        let cid = path_seg(VENDOR, "customerId", req_str_input(ctx, "customerId"))?;
        let data = stripe_fetch(ctx, key, "GET", &format!("{BASE}/v1/customers/{cid}"), None, None, false).await?;
        found_id(VENDOR, DISPLAY, data.get("id"))?;
        let deleted = data.get("deleted").and_then(Value::as_bool) == Some(true);
        Ok(json!({ "customer": data, "deleted": deleted }))
    })
}

fn run_list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let key = require_stripe_key(ctx)?;
        let mut pairs = Vec::new();
        if let Some(v) = opt_nonempty_str(ctx, "email") {
            pairs.push(("email", v.to_string()));
        }
        if let Some(l) = opt_i64_input(ctx, "limit") {
            pairs.push(("limit", l.to_string()));
        }
        if let Some(sa) = opt_nonempty_str(ctx, "startingAfter") {
            pairs.push(("starting_after", sa.to_string()));
        }
        let url = if pairs.is_empty() {
            format!("{BASE}/v1/customers")
        } else {
            let owned: Vec<(String, String)> = pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            format!("{BASE}/v1/customers?{}", encode_form_raw(&owned))
        };
        let data = stripe_fetch(ctx, key, "GET", &url, None, None, false).await?;
        let items = g3_arr(prop(&data, "data"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?
            .clone();
        let count = items.len();
        let mut out = serde_json::Map::new();
        out.insert("items".to_string(), Value::Array(items));
        if let Some(hm) = data.get("has_more") {
            out.insert("hasMore".to_string(), hm.clone());
        }
        out.insert("count".to_string(), json!(count));
        Ok(Value::Object(out))
    })
}

fn run_refund<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pi = opt_nonempty_str(ctx, "paymentIntentId");
        let ch = opt_nonempty_str(ctx, "chargeId");
        if pi.is_none() && ch.is_none() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Provide either paymentIntentId or chargeId",
            ));
        }
        let key = require_stripe_key(ctx)?;
        let mut pairs = Vec::new();
        if let Some(v) = pi {
            pairs.push(("payment_intent".to_string(), v.to_string()));
        }
        if let Some(v) = ch {
            pairs.push(("charge".to_string(), v.to_string()));
        }
        if let Some(a) = opt_i64_input(ctx, "amount") {
            pairs.push(("amount".to_string(), a.to_string()));
        }
        if let Some(r) = opt_nonempty_str(ctx, "reason") {
            pairs.push(("reason".to_string(), r.to_string()));
        }
        let data = stripe_fetch(ctx, key, "POST", &format!("{BASE}/v1/refunds"), Some(encode_form_raw(&pairs)), Some(idem_key(ctx)), true).await?;
        let Some(id) = data.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return Err(unreadable_answer(VENDOR, DISPLAY, true, false));
        };
        Ok(json!({
            "refundId": id,
            "status": data.get("status").and_then(Value::as_str).unwrap_or("unknown"),
            "amount": data.get("amount").cloned().unwrap_or(Value::Null),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("stripe.stripe_api_request", 1, run_api_request),
        action_entry("stripe.stripe_create_charge", 3, RepeatSafety::Idempotent, run_create_charge),
        action_entry("stripe.stripe_create_customer", 1, RepeatSafety::Idempotent, run_create_customer),
        action_entry("stripe.stripe_create_subscription", 1, RepeatSafety::Idempotent, run_create_subscription),
        action_entry("stripe.stripe_get_customer", 1, RepeatSafety::ReadOnly, run_get_customer),
        action_entry("stripe.stripe_list_customers", 1, RepeatSafety::ReadOnly, run_list_customers),
        action_entry("stripe.stripe_refund", 1, RepeatSafety::Idempotent, run_refund),
    ]
}
