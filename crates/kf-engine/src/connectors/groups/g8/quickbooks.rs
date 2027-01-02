//! Group G8: QuickBooks (5 actions).
//! - `quickbooks.quickbooks-create-invoice@1`
//! - `quickbooks.quickbooks-get-customer@1`
//! - `quickbooks.quickbooks-list-customers@1`
//! - `quickbooks.quickbooks-list-invoices@1`
//! - `quickbooks.quickbooks_api_request@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, opt_i64_input, path_seg,
    req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, retry_after_num_only,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::idempotency::{idempotency_key_base32hex, run_idempotency_key};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "quickbooks";
const NAME: &str = "QuickBooks";
const QB_MINOR_VERSION: &str = "70";

fn validate_realm_id(realm_id: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !RE
        .get_or_init(|| Regex::new(r"^[0-9]{6,20}$").unwrap())
        .is_match(realm_id)
    {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Invalid QuickBooks realmId {realm_id:?}. Must be 6–20 digits."),
        ));
    }
    Ok(realm_id.to_string())
}

fn extract_qb_fault_message(body: Option<&Value>) -> Option<String> {
    let first = body
        .and_then(|b| prop(b, "Fault"))
        .and_then(|f| prop(f, "Error"))
        .map(as_array)
        .and_then(|arr| arr.first())?;
    let m = non_empty_str(prop(first, "Message"));
    let d = non_empty_str(prop(first, "Detail"));
    match (m, d) {
        (Some(msg), Some(det)) if det != msg => Some(format!("{msg} — {det}")),
        (Some(msg), _) => Some(msg.to_string()),
        (None, Some(det)) => Some(det.to_string()),
        (None, None) => None,
    }
}

fn wrap_qb_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
) -> ConnectorError {
    let qb_msg = extract_qb_fault_message(data);
    match status {
        401 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            qb_msg.unwrap_or_else(|| {
                "QuickBooks authentication failed. The access token may have expired — reconnect via OAuth."
                    .to_string()
            }),
            Some(status),
            false,
            None,
        ),
        403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            qb_msg.unwrap_or_else(|| {
                "QuickBooks access denied. Verify that the connected account has the required permissions."
                    .to_string()
            }),
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = retry_after_num_only(headers.get("retry-after").map(String::as_str));
            make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                qb_msg.unwrap_or_else(|| "QuickBooks rate limit reached. Retry shortly.".to_string()),
                Some(status),
                true,
                ra,
            )
        }
        s if s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            qb_msg.unwrap_or_else(|| {
                format!(
                    "QuickBooks server error (HTTP {status}). The service may be temporarily unavailable."
                )
            }),
            Some(status),
            true,
            None,
        ),
        _ => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            qb_msg.unwrap_or_else(|| format!("QuickBooks request failed (HTTP {status}).")),
            Some(status),
            false,
            None,
        ),
    }
}

async fn qb_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    params: &[(&str, String)],
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["QUICKBOOKS_OAUTH2"])?;
    let realm_id = validate_realm_id(cred_str(conn, "realmId"))?;
    let tok = cred_str(conn, "accessToken").to_string();
    let mut all_params = vec![("minorversion", QB_MINOR_VERSION.to_string())];
    all_params.extend(params.iter().map(|(k, v)| (*k, v.clone())));
    let url = format!(
        "https://quickbooks.api.intuit.com/v3/company/{realm_id}/{path}?{}",
        build_query(&all_params)
    );
    let auth = [ConnectorAuth::Bearer(tok)];
    let writes = method != "GET";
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
        writes,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_qb_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_create_invoice<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let customer_id = req_str_input(ctx, "customerId");
        let items = ctx
            .inputs
            .get("lineItems")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let line: Vec<Value> = items
            .iter()
            .map(|item| {
                let mut m = Map::new();
                m.insert(
                    "Amount".to_string(),
                    prop(item, "amount").cloned().unwrap_or(json!(0)),
                );
                m.insert("DetailType".to_string(), json!("SalesItemLineDetail"));
                let item_id = prop(item, "itemId")
                    .and_then(Value::as_str)
                    .unwrap_or("1");
                m.insert(
                    "SalesItemLineDetail".to_string(),
                    json!({ "ItemRef": { "value": item_id } }),
                );
                if let Some(desc) = prop(item, "description")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    m.insert("Description".to_string(), json!(desc));
                }
                Value::Object(m)
            })
            .collect();
        let body = json!({
            "CustomerRef": { "value": customer_id },
            "Line": line,
        });
        let raw_key = run_idempotency_key(&ctx.idempotency_context());
        let req_id = idempotency_key_base32hex(&raw_key, 32);
        let data = qb_fetch(
            ctx,
            "POST",
            "invoice",
            &[("requestid", req_id)],
            Some(&body),
        )
        .await?;
        let invoice = prop(&data, "Invoice")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(data);
        written_id(VENDOR, NAME, prop(&invoice, "Id"))?;
        Ok(json!({ "invoice": invoice }))
    })
}

fn run_get_customer<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cid = path_seg(VENDOR, "customerId", req_str_input(ctx, "customerId"))?;
        let data = qb_fetch(ctx, "GET", &format!("customer/{cid}"), &[], None).await?;
        let cust_field = prop(&data, "Customer");
        found_id(VENDOR, "QuickBooks Online", cust_field.and_then(|c| prop(c, "Id")))?;
        let customer = cust_field
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(data);
        Ok(json!({ "customer": customer }))
    })
}

fn run_list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let max_results = opt_i64_input(ctx, "maxResults").unwrap_or(100);
        let q = format!("select * from Customer maxresults {max_results}");
        let data = qb_fetch(ctx, "GET", "query", &[("query", q)], None).await?;
        let qr = prop(&data, "QueryResponse");
        // Match Node: `foundId(..., data?.QueryResponse).Customer ?? []`
        match qr {
            Some(Value::Object(_)) | Some(Value::Number(_)) | Some(Value::Bool(_)) | Some(Value::Array(_)) => {}
            Some(Value::String(s)) if !s.is_empty() => {}
            _ => {
                found_id(VENDOR, "QuickBooks Online", qr)?;
            }
        }
        let customers = qr
            .and_then(|v| prop(v, "Customer"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]));
        Ok(json!({ "customers": customers }))
    })
}

fn run_list_invoices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let max_results = opt_i64_input(ctx, "maxResults").unwrap_or(100);
        let q = format!("select * from Invoice maxresults {max_results}");
        let data = qb_fetch(ctx, "GET", "query", &[("query", q)], None).await?;
        let qr = prop(&data, "QueryResponse");
        match qr {
            Some(Value::Object(_)) | Some(Value::Number(_)) | Some(Value::Bool(_)) | Some(Value::Array(_)) => {}
            Some(Value::String(s)) if !s.is_empty() => {}
            _ => {
                found_id(VENDOR, "QuickBooks Online", qr)?;
            }
        }
        let invoices = qr
            .and_then(|v| prop(v, "Invoice"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!([]));
        Ok(json!({ "invoices": invoices }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["QUICKBOOKS_OAUTH2"])?;
        let realm_id = validate_realm_id(cred_str(conn, "realmId"))?;
        let tok = cred_str(conn, "accessToken").to_string();
        let realm_seg = path_seg(VENDOR, "realmId", &realm_id)?;
        let base = format!("https://quickbooks.api.intuit.com/v3/company/{realm_seg}");
        g8_passthrough(
            ctx,
            VENDOR,
            "QuickBooks Online",
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            vec![("minorversion".to_string(), QB_MINOR_VERSION.to_string())],
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "quickbooks.quickbooks-create-invoice",
            1,
            RepeatSafety::IdempotentForMinutes,
            run_create_invoice,
        ),
        action_entry(
            "quickbooks.quickbooks-get-customer",
            1,
            RepeatSafety::ReadOnly,
            run_get_customer,
        ),
        action_entry(
            "quickbooks.quickbooks-list-customers",
            1,
            RepeatSafety::ReadOnly,
            run_list_customers,
        ),
        action_entry(
            "quickbooks.quickbooks-list-invoices",
            1,
            RepeatSafety::ReadOnly,
            run_list_invoices,
        ),
        passthrough_entry("quickbooks.quickbooks_api_request", 1, run_api_request),
    ]
}
