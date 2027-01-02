//! Coupa connector (G12, 5 steps).
//! Port of `runner/src/connectors/coupa/*`.

use serde_json::{json, Value};

use super::common::{
    assert_subdomain, build_qs, numeric_retry_after_ms, redact_auth_tokens,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, opt_nonempty_str,
    path_seg, unreadable_answer,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "coupa";
const NAME: &str = "Coupa";
const TIMEOUT_MS: u64 = 30_000;

fn base_url(instance: &str) -> Result<String, ConnectorError> {
    let sub = assert_subdomain(VENDOR, "instanceName", instance)?;
    Ok(format!("https://{sub}.coupahost.com/api"))
}

fn extract_msg(body: Option<&Value>) -> Option<String> {
    let b = body?;
    if let Some(arr) = b.as_array()
        && let Some(first) = arr.first()
    {
        for k in ["message", "error"] {
            if let Some(s) = prop(first, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return Some(redact_auth_tokens(s));
            }
        }
    }
    if b.is_object() {
        for k in ["message", "error_description", "error"] {
            if let Some(s) = prop(b, k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                return Some(redact_auth_tokens(s));
            }
        }
    }
    None
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let extracted = extract_msg(body);
    let (code, msg, retryable, ra) = match status {
        401 | 403 => {
            let m = extracted.unwrap_or_else(|| "Coupa authentication failed".to_string());
            (
                "CONNECTOR_AUTH_FAILED",
                format!("Coupa access denied (HTTP {status}) — the credentials may be invalid or lack required scope. {m}").trim().to_string(),
                false,
                None,
            )
        }
        404 => (
            "CONNECTOR_API_ERROR",
            extracted.unwrap_or_else(|| "Coupa resource not found (HTTP 404)".to_string()),
            false,
            None,
        ),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            extracted.unwrap_or_else(|| "Coupa rate limit exceeded".to_string()),
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => (
            "CONNECTOR_NETWORK_ERROR",
            extracted.unwrap_or_else(|| "Coupa server error".to_string()),
            true,
            None,
        ),
        _ => (
            "CONNECTOR_API_ERROR",
            extracted.unwrap_or_else(|| format!("Coupa request failed (HTTP {status})")),
            false,
            None,
        ),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn coupa_get(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[("content-type", "application/json")],
        None,
        None,
        TIMEOUT_MS,
        false,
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
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["COUPA_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "instanceName"))?;
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Coupa API Request",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn list_purchase_orders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["COUPA_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "instanceName"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50).to_string();
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0).to_string();
        let mut pairs = vec![("limit", limit.as_str()), ("offset", offset.as_str())];
        if let Some(st) = opt_nonempty_str(ctx, "status") {
            pairs.push(("status", st));
        }
        let qs = build_qs(&pairs);
        let resp = coupa_get(ctx, &base, token, &format!("/purchase_orders?{qs}")).await?;
        let pos = list_in(VENDOR, NAME, Some(&resp))?;
        Ok(json!({ "purchaseOrders": pos }))
    })
}

fn get_purchase_order<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["COUPA_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "instanceName"))?;
        let id = super::common::val_to_str(ctx.inputs.get("id"));
        let seg = path_seg(VENDOR, "id", &id)?;
        let po = coupa_get(ctx, &base, token, &format!("/purchase_orders/{seg}")).await?;
        found_id(VENDOR, NAME, prop(&po, "id"))?;
        Ok(json!({ "purchaseOrder": po }))
    })
}

fn list_invoices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["COUPA_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "instanceName"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50).to_string();
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0).to_string();
        let mut pairs = vec![("limit", limit.as_str()), ("offset", offset.as_str())];
        if let Some(st) = opt_nonempty_str(ctx, "status") {
            pairs.push(("status", st));
        }
        let qs = build_qs(&pairs);
        let resp = coupa_get(ctx, &base, token, &format!("/invoices?{qs}")).await?;
        let invoices = list_in(VENDOR, NAME, Some(&resp))?;
        Ok(json!({ "invoices": invoices }))
    })
}

fn list_suppliers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["COUPA_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = base_url(cred_str(conn, "instanceName"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50).to_string();
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0).to_string();
        let qs = build_qs(&[("limit", limit.as_str()), ("offset", offset.as_str())]);
        let resp = coupa_get(ctx, &base, token, &format!("/suppliers?{qs}")).await?;
        let suppliers = list_in(VENDOR, NAME, Some(&resp))?;
        Ok(json!({ "suppliers": suppliers }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("coupa.coupa_api_request", 1, api_request),
        action_entry("coupa.coupa-list-purchase-orders", 2, RepeatSafety::ReadOnly, list_purchase_orders),
        action_entry("coupa.coupa-get-purchase-order", 1, RepeatSafety::ReadOnly, get_purchase_order),
        action_entry("coupa.coupa-list-invoices", 2, RepeatSafety::ReadOnly, list_invoices),
        action_entry("coupa.coupa-list-suppliers", 2, RepeatSafety::ReadOnly, list_suppliers),
    ]
}
