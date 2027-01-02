//! Braintree connector (G13, 4 steps).
//! Port of `runner/src/connectors/braintree/*`.

use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, list_in, opt_i64_input, opt_nonempty_str, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "braintree";
const NAME: &str = "Braintree";
const PROD_BASE: &str = "https://payments.braintree-api.com";
const SANDBOX_BASE: &str = "https://payments.sandbox.braintree-api.com";
const BRAINTREE_VERSION: &str = "2024-08-01";
const TIMEOUT_MS: u64 = 30_000;

fn redact_braintree_creds(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]")
        .into_owned()
}

fn graphql_endpoint(environment: &str) -> Result<&'static str, ConnectorError> {
    match environment {
        "production" => Ok("https://payments.braintree-api.com/graphql"),
        "sandbox" => Ok("https://payments.sandbox.braintree-api.com/graphql"),
        other => Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Invalid Braintree environment \"{other}\" — expected exactly \"sandbox\" or \"production\"."
            ),
        )),
    }
}

fn status_of_error_class(class: &str) -> u16 {
    match crate::input_schema::js_trim(class).to_ascii_uppercase().as_str() {
        "RESOURCE_LIMIT" | "TOO_MANY_REQUESTS" => 429,
        "AUTHENTICATION" => 401,
        "AUTHORIZATION" => 403,
        "NOT_FOUND" => 404,
        "INTERNAL" => 500,
        "SERVICE_AVAILABILITY" => 503,
        _ => 400,
    }
}

fn wrap_braintree_error(
    status: u16,
    raw_msg: &str,
    retry_after: Option<&str>,
    now_ms: i64,
    vendor_error: Option<String>,
) -> ConnectorError {
    let msg = redact_braintree_creds(raw_msg);
    let (code, retryable, ra) = match status {
        401 | 403 => ("CONNECTOR_AUTH_FAILED", false, None),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            true,
            parse_retry_after_ms_at(retry_after, now_ms),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", true, None),
        _ => ("CONNECTOR_API_ERROR", false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, msg);
    err.status = Some(status);
    err.retryable = retryable;
    err.retry_after_ms = ra;
    err.vendor_error = vendor_error;
    err
}

async fn braintree_fetch(
    ctx: &ConnectorContext<'_>,
    env: &str,
    public_key: &str,
    private_key: &str,
    query: &str,
    variables: Value,
) -> Result<Value, ConnectorError> {
    let url = graphql_endpoint(env)?;
    let b64 = STANDARD.encode(format!("{public_key}:{private_key}"));
    let auth = [ConnectorAuth::prefixed_authorization("Basic", &b64)];
    let body = json!({ "query": query, "variables": variables });
    let reply = fetch_url(
        VENDOR,
        ctx,
        url,
        "POST",
        &auth,
        &[("braintree-version", BRAINTREE_VERSION)],
        Some(&body),
        None,
        TIMEOUT_MS,
        true,
        true,
    )
    .await?;
    let retry_after = reply.headers.get("retry-after").map(String::as_str);
    if !(200..300).contains(&reply.status) {
        let fb = format!("Braintree API error: HTTP {}", reply.status);
        let ve = reply
            .json
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok())
            .or_else(|| (!reply.text.is_empty()).then(|| reply.text.clone()));
        return Err(wrap_braintree_error(
            reply.status,
            &fb,
            retry_after,
            ctx.now_ms(),
            ve,
        ));
    }
    if reply.status == 204 {
        return Err(unreadable_answer(VENDOR, NAME, false, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    let parsed = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))?;
    if let Some(errs) = prop(&parsed, "errors").and_then(Value::as_array)
        && !errs.is_empty()
    {
        let statuses: Vec<u16> = errs
            .iter()
            .map(|e| {
                prop(e, "extensions")
                    .and_then(|x| prop(x, "errorClass"))
                    .and_then(Value::as_str)
                    .map(status_of_error_class)
                    .unwrap_or(400)
            })
            .collect();
        let status = if statuses.contains(&429) {
            429
        } else {
            statuses[0]
        };
        let first_msg = prop(&errs[0], "message")
            .and_then(Value::as_str)
            .unwrap_or("Braintree GraphQL error");
        let ve = serde_json::to_string(&json!({ "errors": errs })).ok();
        return Err(wrap_braintree_error(
            status,
            first_msg,
            retry_after,
            ctx.now_ms(),
            ve,
        ));
    }
    Ok(prop(&parsed, "data").cloned().unwrap_or(Value::Null))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let env = cred_str(conn, "environment");
        let base = if env == "production" {
            PROD_BASE
        } else {
            SANDBOX_BASE
        };
        let b64 = STANDARD.encode(format!(
            "{}:{}",
            cred_str(conn, "publicKey"),
            cred_str(conn, "privateKey")
        ));
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Braintree API Request",
            base,
            &[
                ("Accept", "application/json"),
                ("Braintree-Version", BRAINTREE_VERSION),
            ],
            None,
            vec![("Authorization".to_string(), format!("Basic {b64}"))],
            vec![],
        )
        .await
    })
}

fn get_transaction<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let tx_id = req_str_input(ctx, "transactionId");
        let query = "\n      query GetTransaction($id: ID!) {\n        node(id: $id) {\n          ... on Transaction {\n            id\n            amount { value currencyCode }\n            status\n            createdAt\n            customer { email firstName lastName }\n            paymentMethodSnapshot {\n              ... on CreditCardDetails {\n                last4\n                brandCode\n              }\n            }\n          }\n        }\n      }\n    ";
        let res = braintree_fetch(
            ctx,
            cred_str(conn, "environment"),
            cred_str(conn, "publicKey"),
            cred_str(conn, "privateKey"),
            query,
            json!({ "id": tx_id }),
        )
        .await;
        let data = match res {
            Ok(d) => d,
            Err(e) if e.status == Some(404) && e.vendor_error.is_some() => {
                return Ok(json!({
                    "id": Value::Null,
                    "amount": Value::Null,
                    "status": Value::Null,
                    "createdAt": Value::Null,
                    "customer": Value::Null,
                    "paymentMethodSnapshot": Value::Null,
                    "found": false,
                }));
            }
            Err(e) => return Err(e),
        };
        let Some(node) = prop(&data, "node") else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        if node.is_null() {
            return Ok(json!({
                "id": Value::Null,
                "amount": Value::Null,
                "status": Value::Null,
                "createdAt": Value::Null,
                "customer": Value::Null,
                "paymentMethodSnapshot": Value::Null,
                "found": false,
            }));
        }
        let pm = prop(node, "paymentMethodSnapshot")
            .filter(|v| !v.is_null())
            .map(|p| {
                json!({
                    "last4": prop(p, "last4").cloned().unwrap_or(Value::Null),
                    "brandCode": prop(p, "brandCode").cloned().unwrap_or(Value::Null),
                })
            })
            .unwrap_or(Value::Null);
        Ok(json!({
            "id": prop(node, "id").cloned().unwrap_or(Value::Null),
            "amount": prop(node, "amount").cloned().unwrap_or(Value::Null),
            "status": prop(node, "status").cloned().unwrap_or(Value::Null),
            "createdAt": prop(node, "createdAt").cloned().unwrap_or(Value::Null),
            "customer": prop(node, "customer").cloned().unwrap_or(Value::Null),
            "paymentMethodSnapshot": pm,
            "found": true,
        }))
    })
}

fn list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let after = ctx.inputs.get("after").and_then(Value::as_str);
        let query = "\n      query SearchCustomers($first: Int!, $after: String) {\n        search {\n          customers(input: {}, first: $first, after: $after) {\n            pageInfo { hasNextPage endCursor }\n            edges {\n              node {\n                id\n                firstName\n                lastName\n                email\n                createdAt\n              }\n            }\n          }\n        }\n      }\n    ";
        let mut vars = serde_json::Map::new();
        vars.insert("first".into(), json!(limit));
        if let Some(a) = after {
            vars.insert("after".into(), json!(a));
        }
        let data = braintree_fetch(
            ctx,
            cred_str(conn, "environment"),
            cred_str(conn, "publicKey"),
            cred_str(conn, "privateKey"),
            query,
            Value::Object(vars),
        )
        .await?;
        let conn_obj = prop(&data, "search").and_then(|s| prop(s, "customers"));
        let edges = list_in(VENDOR, NAME, conn_obj.and_then(|c| prop(c, "edges")))?;
        let customers: Vec<Value> = edges
            .iter()
            .map(|e| prop(e, "node").cloned().unwrap_or(Value::Null))
            .collect();
        let page_info = conn_obj.and_then(|c| prop(c, "pageInfo"));
        let has_next_page = page_info
            .and_then(|p| prop(p, "hasNextPage"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let end_cursor = page_info
            .and_then(|p| prop(p, "endCursor"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
        let count = customers.len();
        Ok(json!({
            "customers": customers,
            "count": count,
            "hasNextPage": has_next_page,
            "endCursor": end_cursor,
        }))
    })
}

fn search_transactions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let after = ctx.inputs.get("after").and_then(Value::as_str);
        let status = opt_nonempty_str(ctx, "status");
        let min_amount = ctx.inputs.get("minAmount").filter(|v| v.is_number());
        let max_amount = ctx.inputs.get("maxAmount").filter(|v| v.is_number());
        let query = "\n      query SearchTransactions($input: TransactionSearchInput!, $first: Int!, $after: String) {\n        search {\n          transactions(input: $input, first: $first, after: $after) {\n            pageInfo { hasNextPage endCursor }\n            edges {\n              node {\n                id\n                amount { value currencyCode }\n                status\n                createdAt\n                customer { email firstName lastName }\n              }\n            }\n          }\n        }\n      }\n    ";
        let mut input = serde_json::Map::new();
        if let Some(st) = status {
            input.insert("status".into(), json!({ "in": [st] }));
        }
        if min_amount.is_some() || max_amount.is_some() {
            let mut range = serde_json::Map::new();
            if let Some(v) = min_amount {
                range.insert(
                    "greaterThanOrEqualTo".into(),
                    Value::String(super::super::g12::common::val_to_str(Some(v))),
                );
            }
            if let Some(v) = max_amount {
                range.insert(
                    "lessThanOrEqualTo".into(),
                    Value::String(super::super::g12::common::val_to_str(Some(v))),
                );
            }
            input.insert("amount".into(), json!({ "value": Value::Object(range) }));
        }
        let mut vars = serde_json::Map::new();
        vars.insert("input".into(), Value::Object(input));
        vars.insert("first".into(), json!(limit));
        if let Some(a) = after {
            vars.insert("after".into(), json!(a));
        }
        let data = braintree_fetch(
            ctx,
            cred_str(conn, "environment"),
            cred_str(conn, "publicKey"),
            cred_str(conn, "privateKey"),
            query,
            Value::Object(vars),
        )
        .await?;
        let conn_obj = prop(&data, "search").and_then(|s| prop(s, "transactions"));
        let edges = list_in(VENDOR, NAME, conn_obj.and_then(|c| prop(c, "edges")))?;
        let transactions: Vec<Value> = edges
            .iter()
            .map(|e| prop(e, "node").cloned().unwrap_or(Value::Null))
            .collect();
        let page_info = conn_obj.and_then(|c| prop(c, "pageInfo"));
        let has_next_page = page_info
            .and_then(|p| prop(p, "hasNextPage"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let end_cursor = page_info
            .and_then(|p| prop(p, "endCursor"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
        let count = transactions.len();
        Ok(json!({
            "transactions": transactions,
            "count": count,
            "hasNextPage": has_next_page,
            "endCursor": end_cursor,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("braintree.braintree_api_request", 1, api_request),
        action_entry(
            "braintree.braintree_get_transaction",
            2,
            RepeatSafety::ReadOnly,
            get_transaction,
        ),
        action_entry(
            "braintree.braintree_list_customers",
            1,
            RepeatSafety::ReadOnly,
            list_customers,
        ),
        action_entry(
            "braintree.braintree_search_transactions",
            2,
            RepeatSafety::ReadOnly,
            search_transactions,
        ),
    ]
}
