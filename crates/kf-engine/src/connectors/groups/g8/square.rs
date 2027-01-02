//! Group G8: Square (5 actions).
//! - `square.square-create-customer@1`
//! - `square.square-create-payment-link@2`
//! - `square.square-list-customers@1`
//! - `square.square-list-payments@2`
//! - `square.square_api_request@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, opt_str_input, opt_truthy_str,
    req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::redact_basic_bearer;
use crate::connectors::groups::g8::common::{
    assert_no_dot_segments, fetch_g8, g8_passthrough, js_str, list_or_left_out, make_err,
    read_json_g8, retry_after_num_only, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::idempotency::{idempotency_key_base32hex, run_idempotency_key};
use crate::connectors::object_access::{as_array, as_record, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "square";
const NAME: &str = "Square";
const SQUARE_VERSION: &str = "2026-07-15";

fn square_base_url(environment: &str) -> &'static str {
    if environment == "sandbox" {
        "https://connect.squareupsandbox.com"
    } else {
        "https://connect.squareup.com"
    }
}

fn redact_square(s: &str) -> String {
    static RE_SQ: OnceLock<Regex> = OnceLock::new();
    let s1 = redact_basic_bearer(s);
    RE_SQ
        .get_or_init(|| Regex::new(r"\bE[AQ]AA[A-Za-z0-9_-]{10,}").unwrap())
        .replace_all(&s1, "[REDACTED]")
        .into_owned()
}

fn summarise_square_errors(body: Option<&Value>) -> (String, Vec<String>) {
    let Some(b) = body else {
        return ("Square request failed".to_string(), Vec::new());
    };
    let errs = prop(b, "errors").map(as_array).unwrap_or(&[]);
    if errs.is_empty() {
        return ("Square request failed".to_string(), Vec::new());
    }
    let mut categories = Vec::new();
    let mut parts = Vec::new();
    for item in errs {
        if let Some(cat) = prop(item, "category").and_then(Value::as_str) {
            categories.push(cat.to_string());
        }
        let field = prop(item, "field").and_then(Value::as_str).unwrap_or("");
        let detail = prop(item, "detail")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| prop(item, "code").and_then(Value::as_str))
            .unwrap_or("");
        if !field.is_empty() || !detail.is_empty() {
            let p = if !field.is_empty() {
                format!("{field}: {detail}")
            } else {
                detail.to_string()
            };
            parts.push(p);
        }
    }
    let msg = if parts.is_empty() {
        "Square request failed".to_string()
    } else {
        redact_square(&parts.join("; "))
    };
    (msg, categories)
}

fn wrap_square_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
) -> ConnectorError {
    let (msg, categories) = summarise_square_errors(data);
    if categories.iter().any(|c| c == "RATE_LIMIT_ERROR") || status == 429 {
        let ra = retry_after_num_only(headers.get("retry-after").map(String::as_str));
        return make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra);
    }
    if categories.iter().any(|c| c == "AUTHENTICATION_ERROR") || status == 401 {
        return make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Square authentication failed — the access token is expired or revoked. Reconnect the Square connection. {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        );
    }
    match status {
        403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Square access denied — the connection is missing a required OAuth scope (for example PAYMENTS_READ or CUSTOMERS_WRITE). {msg}"
            )
            .trim()
            .to_string(),
            Some(status),
            false,
            None,
        ),
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Square resource not found. {msg}")
                .trim()
                .to_string(),
            Some(status),
            false,
            None,
        ),
        s if s >= 500 => make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            msg,
            Some(status),
            true,
            None,
        ),
        _ => {
            let (code, retryable) = status_failure_code(status);
            make_err(code, VENDOR, msg, Some(status), retryable, None)
        }
    }
}

fn created_by_square(answer: &Value, field: &str) -> Result<Value, ConnectorError> {
    let made = as_record(prop(answer, field).unwrap_or(&Value::Null));
    let id = js_str(made.get("id"));
    if id.is_empty() {
        let label = field.replace('_', " ");
        return Err(make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!(
                "Square accepted the request, but its answer has no {label}. Look in Square before you run this step again."
            ),
            None,
            false,
            None,
        ));
    }
    Ok(Value::Object(made.clone()))
}

fn square_idempotency_key(ctx: &ConnectorContext<'_>) -> String {
    let key = run_idempotency_key(&ctx.idempotency_context());
    idempotency_key_base32hex(&key, 26)
}

async fn square_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["SQUARE_OAUTH2"])?;
    let base = square_base_url(cred_str(conn, "environment"));
    let tok = cred_str(conn, "accessToken").to_string();
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    assert_no_dot_segments(VENDOR, &clean_path)?;
    let url = format!("{base}{clean_path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let writes = method != "GET";
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[("square-version", SQUARE_VERSION)],
        Some("application/json"),
        body,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_square_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_create_customer<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let _ = auth_conn(VENDOR, ctx, &["SQUARE_OAUTH2"])?;
        let given = opt_truthy_str(ctx, "givenName");
        let family = opt_truthy_str(ctx, "familyName");
        let company = opt_truthy_str(ctx, "companyName");
        let email = opt_truthy_str(ctx, "emailAddress");
        let phone = opt_truthy_str(ctx, "phoneNumber");
        if given.is_none()
            && family.is_none()
            && company.is_none()
            && email.is_none()
            && phone.is_none()
        {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Square requires at least one of Given Name, Family Name, Company Name, Email Address or Phone Number to create a customer.",
            ));
        }
        let mut body = Map::new();
        body.insert(
            "idempotency_key".to_string(),
            json!(square_idempotency_key(ctx)),
        );
        if let Some(v) = given {
            body.insert("given_name".to_string(), json!(v));
        }
        if let Some(v) = family {
            body.insert("family_name".to_string(), json!(v));
        }
        if let Some(v) = company {
            body.insert("company_name".to_string(), json!(v));
        }
        if let Some(v) = email {
            body.insert("email_address".to_string(), json!(v));
        }
        if let Some(v) = phone {
            body.insert("phone_number".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "referenceId") {
            body.insert("reference_id".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "note") {
            body.insert("note".to_string(), json!(v));
        }
        let resp = square_fetch(ctx, "POST", "/v2/customers", Some(&Value::Object(body))).await?;
        let customer = created_by_square(&resp, "customer")?;
        let cid = written_id(VENDOR, NAME, Some(&Value::String(js_str(prop(&customer, "id")))))?;
        let created_at = js_str(prop(&customer, "created_at"));
        Ok(json!({
            "customer": customer,
            "customerId": cid,
            "createdAt": created_at,
        }))
    })
}

fn run_create_payment_link<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SQUARE_OAUTH2"])?;
        let eff_loc = opt_str_input(ctx, "locationId")
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cred_str(conn, "locationId"));
        if eff_loc.is_empty() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Square requires a location for a payment link. Set the Location ID input, or reconnect the Square connection so its primary location is discovered.",
            ));
        }
        let name = req_str_input(ctx, "name");
        let amount = opt_i64_input(ctx, "amount").unwrap_or(0);
        let currency = opt_str_input(ctx, "currency")
            .unwrap_or("USD")
            .to_uppercase();
        let mut body = Map::new();
        body.insert(
            "idempotency_key".to_string(),
            json!(square_idempotency_key(ctx)),
        );
        body.insert(
            "quick_pay".to_string(),
            json!({
                "name": name,
                "price_money": {
                    "amount": amount,
                    "currency": currency,
                },
                "location_id": eff_loc,
            }),
        );
        if let Some(desc) = opt_truthy_str(ctx, "description") {
            body.insert("description".to_string(), json!(desc));
        }
        let resp = square_fetch(
            ctx,
            "POST",
            "/v2/online-checkout/payment-links",
            Some(&Value::Object(body)),
        )
        .await?;
        let pl = created_by_square(&resp, "payment_link")?;
        let id = written_id(VENDOR, NAME, Some(&Value::String(js_str(prop(&pl, "id")))))?;
        let url = js_str(prop(&pl, "url"));
        let long_url = js_str(prop(&pl, "long_url"));
        let order_id = js_str(prop(&pl, "order_id"));
        Ok(json!({
            "paymentLink": pl,
            "id": id,
            "url": url,
            "longUrl": long_url,
            "orderId": order_id,
        }))
    })
}

fn run_list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sort_field = opt_str_input(ctx, "sortField").unwrap_or("DEFAULT");
        let sort_order = opt_str_input(ctx, "sortOrder").unwrap_or("DESC");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(100);
        let mut pairs = vec![
            ("sort_field", sort_field.to_string()),
            ("sort_order", sort_order.to_string()),
            ("limit", limit.to_string()),
        ];
        if let Some(cur) = opt_truthy_str(ctx, "cursor") {
            pairs.push(("cursor", cur.to_string()));
        }
        let resp = square_fetch(
            ctx,
            "GET",
            &format!("/v2/customers?{}", build_query(&pairs)),
            None,
        )
        .await?;
        let customers =
            list_or_left_out(VENDOR, NAME, &resp, "customers", &["cursor", "errors"], true)?
                .to_vec();
        let count = customers.len();
        let cursor = js_str(prop(&resp, "cursor"));
        Ok(json!({
            "customers": customers,
            "count": count,
            "cursor": cursor,
        }))
    })
}

fn run_list_payments<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SQUARE_OAUTH2"])?;
        let sort_order = opt_str_input(ctx, "sortOrder").unwrap_or("DESC");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(100);
        let eff_loc = opt_str_input(ctx, "locationId")
            .map(js_trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cred_str(conn, "locationId"));
        let mut pairs = vec![
            ("sort_order", sort_order.to_string()),
            ("limit", limit.to_string()),
        ];
        if !eff_loc.is_empty() {
            pairs.push(("location_id", eff_loc.to_string()));
        }
        if let Some(bt) = opt_truthy_str(ctx, "beginTime") {
            pairs.push(("begin_time", bt.to_string()));
        }
        if let Some(et) = opt_truthy_str(ctx, "endTime") {
            pairs.push(("end_time", et.to_string()));
        }
        if let Some(cur) = opt_truthy_str(ctx, "cursor") {
            pairs.push(("cursor", cur.to_string()));
        }
        let resp = square_fetch(
            ctx,
            "GET",
            &format!("/v2/payments?{}", build_query(&pairs)),
            None,
        )
        .await?;
        let payments =
            list_or_left_out(VENDOR, NAME, &resp, "payments", &["cursor", "errors"], true)?
                .to_vec();
        let count = payments.len();
        let cursor = js_str(prop(&resp, "cursor"));
        Ok(json!({
            "payments": payments,
            "count": count,
            "cursor": cursor,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["SQUARE_OAUTH2"])?;
        let base = square_base_url(cred_str(conn, "environment"));
        let tok = cred_str(conn, "accessToken").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[
                ("Accept", "application/json"),
                ("Square-Version", SQUARE_VERSION),
            ],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "square.square-create-customer",
            1,
            RepeatSafety::Idempotent,
            run_create_customer,
        ),
        action_entry(
            "square.square-create-payment-link",
            2,
            RepeatSafety::Idempotent,
            run_create_payment_link,
        ),
        action_entry(
            "square.square-list-customers",
            1,
            RepeatSafety::ReadOnly,
            run_list_customers,
        ),
        action_entry(
            "square.square-list-payments",
            2,
            RepeatSafety::ReadOnly,
            run_list_payments,
        ),
        passthrough_entry("square.square_api_request", 1, run_api_request),
    ]
}
