//! PayPal connector (G12, 5 steps).
//! Port of `runner/src/connectors/paypal/*`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use super::common::{numeric_retry_after_ms, redact_auth_tokens};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_nonempty_str, path_seg, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::idempotency::run_idempotency_key;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "paypal";
const NAME: &str = "PayPal";
const TIMEOUT_MS: u64 = 30_000;

fn paypal_base(env: &str) -> &'static str {
    if env == "live" {
        "https://api-m.paypal.com"
    } else {
        "https://api-m.sandbox.paypal.com"
    }
}

fn format_paypal_amount(amount: &str, currency_code: &str) -> Result<String, ConnectorError> {
    let norm_cur = currency_code.to_ascii_uppercase();
    let decimals: usize = match norm_cur.as_str() {
        "HUF" | "JPY" | "TWD" => 0,
        _ => 2,
    };
    static RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = crate::input_schema::js_trim(amount);
    let Some(cap) = RE
        .get_or_init(|| Regex::new(r"^(\d+)(?:\.(\d+))?$").unwrap())
        .captures(trimmed)
    else {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Invalid amount \"{amount}\": must be a positive decimal number such as \"10.99\" (no scientific notation, currency symbols, or thousands separators)"
            ),
        ));
    };
    let int_part = cap.get(1).map(|m| m.as_str()).unwrap_or("");
    let frac_part = cap.get(2).map(|m| m.as_str()).unwrap_or("");
    if frac_part.len() > decimals && frac_part[decimals..].chars().any(|c| c != '0' && c.is_ascii_digit()) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Invalid amount \"{amount}\": {norm_cur} allows at most {decimals} decimal place(s), and the extra digits are not zero"
            ),
        ));
    }
    if int_part.bytes().all(|b| b == b'0') && !frac_part.bytes().any(|b| b != b'0') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Invalid amount \"{amount}\": must be greater than zero"),
        ));
    }
    let norm_int = {
        let stripped = int_part.trim_start_matches('0');
        if stripped.is_empty() { "0" } else { stripped }
    };
    if decimals == 0 {
        return Ok(norm_int.to_string());
    }
    let mut frac: String = frac_part.chars().take(decimals).collect();
    while frac.len() < decimals {
        frac.push('0');
    }
    Ok(format!("{norm_int}.{frac}"))
}

fn extract_msg(body: Option<&Value>) -> String {
    let Some(b) = body.filter(|v| v.is_object()) else {
        return "PayPal request failed".to_string();
    };
    if let Some(s) = prop(b, "error_description").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return redact_auth_tokens(s);
    }
    if let Some(s) = prop(b, "message").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let mut msg = redact_auth_tokens(s);
        if let Some(desc) = prop(b, "details")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|f| prop(f, "description"))
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
        {
            msg = format!("{msg}: {desc}");
        }
        return msg;
    }
    if let Some(s) = prop(b, "name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return redact_auth_tokens(s);
    }
    "PayPal request failed".to_string()
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let msg = extract_msg(body);
    let (code, final_msg, retryable, ra) = match status {
        401 => (
            "CONNECTOR_AUTH_FAILED",
            format!("PayPal authentication failed — check that the client ID and secret are valid and match the chosen environment. {msg}").trim().to_string(),
            false,
            None,
        ),
        403 => (
            "CONNECTOR_AUTH_FAILED",
            format!("PayPal access denied — the application may lack required permissions. {msg}").trim().to_string(),
            false,
            None,
        ),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            msg,
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", msg, true, None),
        _ => ("CONNECTOR_API_ERROR", msg, false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, final_msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn pp_req(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    idem_key: Option<&str>,
) -> Result<Value, ConnectorError> {
    let writes = method != "GET";
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let mut extra: Vec<(&str, &str)> = vec![
        ("content-type", "application/json"),
        ("prefer", "return=representation"),
    ];
    if let Some(ik) = idem_key {
        extra.push(("paypal-request-id", ik));
    }
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &extra,
        body,
        None,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))
}

fn idem_key(ctx: &ConnectorContext<'_>) -> String {
    run_idempotency_key(&ctx.idempotency_context())
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYPAL_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = paypal_base(cred_str(conn, "environment"));
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "PayPal API Request",
            base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn create_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYPAL_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = paypal_base(cred_str(conn, "environment"));
        let amount = req_str_input(ctx, "amount");
        let currency_code = req_str_input(ctx, "currencyCode");
        let intent = opt_nonempty_str(ctx, "intent").unwrap_or("CAPTURE");
        let norm_cur = currency_code.to_ascii_uppercase();
        let formatted = format_paypal_amount(amount, &norm_cur)?;
        let body = json!({
            "intent": intent,
            "purchase_units": [{
                "amount": {
                    "currency_code": norm_cur,
                    "value": formatted,
                }
            }]
        });
        let ik = idem_key(ctx);
        let order = pp_req(
            ctx,
            base,
            token,
            "POST",
            "/v2/checkout/orders",
            Some(&body),
            Some(&ik),
        )
        .await?;
        let order_id = written_id(VENDOR, NAME, prop(&order, "id"))?;
        let status = prop(&order, "status")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(""));
        Ok(json!({
            "order": order,
            "orderId": order_id,
            "status": status,
        }))
    })
}

fn capture_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYPAL_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = paypal_base(cred_str(conn, "environment"));
        let order_id = req_str_input(ctx, "orderId");
        let seg = path_seg(VENDOR, "orderId", order_id)?;
        let ik = idem_key(ctx);
        let result = pp_req(
            ctx,
            base,
            token,
            "POST",
            &format!("/v2/checkout/orders/{seg}/capture"),
            Some(&json!({})),
            Some(&ik),
        )
        .await?;
        let capture_id = prop(&result, "purchase_units")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|u| prop(u, "payments"))
            .and_then(|p| prop(p, "captures"))
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .and_then(|c| prop(c, "id"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(""));
        written_id(VENDOR, NAME, prop(&result, "status"))?;
        let status = prop(&result, "status")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(""));
        Ok(json!({
            "result": result,
            "status": status,
            "captureId": capture_id,
        }))
    })
}

fn get_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYPAL_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = paypal_base(cred_str(conn, "environment"));
        let order_id = req_str_input(ctx, "orderId");
        let seg = path_seg(VENDOR, "orderId", order_id)?;
        let order = pp_req(
            ctx,
            base,
            token,
            "GET",
            &format!("/v2/checkout/orders/{seg}"),
            None,
            None,
        )
        .await?;
        found_id(VENDOR, NAME, prop(&order, "id"))?;
        Ok(json!({ "order": order }))
    })
}

fn list_captures<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["PAYPAL_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = paypal_base(cred_str(conn, "environment"));
        let capture_id = req_str_input(ctx, "captureId");
        let seg = path_seg(VENDOR, "captureId", capture_id)?;
        let capture = pp_req(
            ctx,
            base,
            token,
            "GET",
            &format!("/v2/payments/captures/{seg}"),
            None,
            None,
        )
        .await?;
        found_id(VENDOR, NAME, prop(&capture, "id"))?;
        Ok(json!({ "capture": capture }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("paypal.paypal_api_request", 1, api_request),
        action_entry("paypal.paypal-create-order", 2, RepeatSafety::Idempotent, create_order),
        action_entry("paypal.paypal-capture-order", 1, RepeatSafety::Idempotent, capture_order),
        action_entry("paypal.paypal-get-order", 1, RepeatSafety::ReadOnly, get_order),
        action_entry("paypal.paypal-list-captures", 2, RepeatSafety::ReadOnly, list_captures),
    ]
}
