//! Group G8: Zuora (4 actions).
//! - `zuora.zuora_get_account@3`
//! - `zuora.zuora_list_invoices@4`
//! - `zuora.zuora_list_subscriptions@3`
//! - `zuora.zuora_api_request@1`

use std::collections::HashSet;

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_truthy_str, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::{f64_to_json, js_num_val, normalize_base_url};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, make_err, read_json_g8, redact_meta_creds,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, as_record, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "zuora";
const NAME: &str = "Zuora";
const SUBSCRIPTIONS_PER_PAGE: usize = 40;
const MAX_SUBSCRIPTIONS: usize = 1_000;
const MAX_PAGES: usize = 200;

fn amount_of(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Number(n)) if n.as_f64().is_some_and(f64::is_finite) => {
            f64_to_json(n.as_f64().unwrap())
        }
        Some(Value::String(s)) => {
            let t = crate::input_schema::js_trim(s);
            if t.is_empty() {
                Value::Null
            } else {
                t.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(f64_to_json)
                    .unwrap_or(Value::Null)
            }
        }
        _ => Value::Null,
    }
}

fn js_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Null) | None => false,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn wrap_zuora_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| prop(d, "message").or_else(|| prop(d, "error")))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let msg = redact_meta_creds(&raw_msg);
    match status {
        401 | 403 => make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            msg,
            Some(status),
            false,
            None,
        ),
        404 => make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            msg,
            Some(status),
            false,
            None,
        ),
        429 => {
            let ra = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            make_err("CONNECTOR_RATE_LIMITED", VENDOR, msg, Some(status), true, ra)
        }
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

async fn zuora_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = normalize_base_url(cred_str(conn, "baseUrl"));
    let tok = cred_str(conn, "accessToken").to_string();
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        return Err(wrap_zuora_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
        ));
    }
    let answer = read_json_g8(VENDOR, NAME, false, true, &reply)?;
    if prop(&answer, "success") == Some(&Value::Bool(false)) {
        let reasons: Vec<String> = prop(&answer, "reasons")
            .map(as_array)
            .unwrap_or(&[])
            .iter()
            .map(|r| format!("{} ({})", js_str(prop(r, "message")), js_str(prop(r, "code"))))
            .collect();
        let text = if reasons.is_empty() {
            "no reason given".to_string()
        } else {
            redact_meta_creds(&reasons.join("; "))
        };
        return Err(make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Zuora refused the request: {text}"),
            None,
            false,
            None,
        ));
    }
    Ok(answer)
}

fn map_contact(v: &Value) -> Value {
    let c = as_record(v);
    let email = c
        .get("workEmail")
        .filter(|e| !e.is_null())
        .or_else(|| c.get("email").filter(|e| !e.is_null()));
    json!({
        "firstName": js_str(c.get("firstName")),
        "lastName": js_str(c.get("lastName")),
        "email": js_str(email),
    })
}

fn is_js_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn run_get_account<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let aid = path_seg(VENDOR, "accountId", req_str_input(ctx, "accountId"))?;
        let data = zuora_get(ctx, &format!("/v1/accounts/{aid}")).await?;
        let basic = as_record(prop(&data, "basicInfo").filter(|v| !v.is_null()).unwrap_or(&data));
        let billing = as_record(prop(&data, "billingAndPayment").unwrap_or(&Value::Null));
        let metrics = as_record(prop(&data, "metrics").unwrap_or(&Value::Null));
        let id = js_str(
            basic
                .get("id")
                .filter(|v| !v.is_null())
                .or_else(|| prop(&data, "id")),
        );
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        let mut account = Map::new();
        account.insert("id".to_string(), json!(id));
        account.insert(
            "accountNumber".to_string(),
            json!(js_str(
                basic
                    .get("accountNumber")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "accountNumber"))
            )),
        );
        account.insert(
            "name".to_string(),
            json!(js_str(
                basic
                    .get("name")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "name"))
            )),
        );
        account.insert(
            "status".to_string(),
            json!(js_str(
                basic
                    .get("status")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "status"))
            )),
        );
        account.insert(
            "currency".to_string(),
            json!(js_str(
                billing
                    .get("currency")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "currency"))
            )),
        );
        account.insert(
            "balance".to_string(),
            amount_of(
                metrics
                    .get("balance")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "balance")),
            ),
        );
        account.insert(
            "creditBalance".to_string(),
            amount_of(
                metrics
                    .get("creditBalance")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "creditBalance")),
            ),
        );
        account.insert(
            "totalInvoiceBalance".to_string(),
            amount_of(
                metrics
                    .get("totalInvoiceBalance")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "totalInvoiceBalance")),
            ),
        );
        if let Some(st) = prop(&data, "soldToContact").filter(|v| is_js_truthy(Some(v))) {
            account.insert("soldToContact".to_string(), map_contact(st));
        }
        if let Some(bt) = prop(&data, "billToContact").filter(|v| is_js_truthy(Some(v))) {
            account.insert("billToContact".to_string(), map_contact(bt));
        }
        account.insert(
            "createdDate".to_string(),
            json!(js_str(
                basic
                    .get("createdDate")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "createdDate"))
            )),
        );
        account.insert(
            "updatedDate".to_string(),
            json!(js_str(
                basic
                    .get("updatedDate")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&data, "updatedDate"))
            )),
        );
        Ok(json!({ "account": account }))
    })
}

fn run_list_invoices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = Vec::new();
        if let Some(ps) = opt_i64_input(ctx, "pageSize") {
            pairs.push(("pageSize", ps.to_string()));
        }
        if let Some(cur) = opt_truthy_str(ctx, "cursor") {
            pairs.push(("cursor", cur.to_string()));
        }
        let path = if pairs.is_empty() {
            "/object-query/invoices".to_string()
        } else {
            format!("/object-query/invoices?{}", build_query(&pairs))
        };
        let data = zuora_get(ctx, &path).await?;
        let raw_items = list_in(VENDOR, NAME, prop(&data, "data"))?;
        let invoices: Vec<Value> = raw_items
            .iter()
            .map(|inv| {
                json!({
                    "id": js_str(prop(inv, "id")),
                    "invoiceNumber": js_str(prop(inv, "invoiceNumber")),
                    "accountId": js_str(prop(inv, "accountId")),
                    "amount": amount_of(prop(inv, "amount")),
                    "amountWithoutTax": amount_of(prop(inv, "amountWithoutTax")),
                    "balance": amount_of(prop(inv, "balance")),
                    "status": js_str(prop(inv, "status")),
                    "invoiceDate": js_str(prop(inv, "invoiceDate")),
                    "dueDate": js_str(prop(inv, "dueDate")),
                    "targetDate": js_str(prop(inv, "targetDate")),
                })
            })
            .collect();
        let count = invoices.len();
        let mut out = Map::new();
        out.insert("invoices".to_string(), Value::Array(invoices));
        out.insert("count".to_string(), json!(count));
        if let Some(np) = prop(&data, "nextPage").and_then(Value::as_str) {
            out.insert("nextPage".to_string(), json!(np));
        }
        Ok(Value::Object(out))
    })
}

fn run_list_subscriptions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let aid = path_seg(VENDOR, "accountId", req_str_input(ctx, "accountId"))?;
        let mut items: Vec<Value> = Vec::new();
        let mut seen = HashSet::new();
        let mut page = 1usize;
        let mut pages_fetched = 0usize;
        let mut truncated = false;
        loop {
            seen.insert(page);
            let data = zuora_get(
                ctx,
                &format!(
                    "/v1/subscriptions/accounts/{aid}?pageSize={SUBSCRIPTIONS_PER_PAGE}&page={page}"
                ),
            )
            .await?;
            pages_fetched += 1;
            let raw_subs = list_in(VENDOR, NAME, prop(&data, "subscriptions"))?;
            for sub in raw_subs {
                if items.len() >= MAX_SUBSCRIPTIONS {
                    truncated = true;
                    break;
                }
                items.push(json!({
                    "id": js_str(prop(sub, "id")),
                    "accountId": js_str(prop(sub, "accountId")),
                    "accountName": js_str(prop(sub, "accountName")),
                    "subscriptionNumber": js_str(prop(sub, "subscriptionNumber")),
                    "status": js_str(prop(sub, "status")),
                    "termType": js_str(prop(sub, "termType")),
                    "contractEffectiveDate": js_str(prop(sub, "contractEffectiveDate")),
                    "serviceActivationDate": js_str(prop(sub, "serviceActivationDate")),
                    "customerAcceptanceDate": js_str(prop(sub, "customerAcceptanceDate")),
                    "subscriptionStartDate": js_str(prop(sub, "subscriptionStartDate")),
                    "subscriptionEndDate": js_str(prop(sub, "subscriptionEndDate")),
                    "autoRenew": js_bool(prop(sub, "autoRenew")),
                    "currentTerm": js_num_val(prop(sub, "currentTerm")),
                    "currentTermPeriodType": js_str(prop(sub, "currentTermPeriodType")),
                }));
            }
            if truncated {
                break;
            }
            let has_next = !js_str(prop(&data, "nextPage")).is_empty();
            if !has_next {
                break;
            }
            let next_page = page + 1;
            if pages_fetched >= MAX_PAGES || seen.contains(&next_page) {
                truncated = true;
                break;
            }
            page = next_page;
        }
        let count = items.len();
        Ok(json!({
            "subscriptions": items,
            "count": count,
            "truncated": truncated,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = normalize_base_url(cred_str(conn, "baseUrl"));
        let tok = cred_str(conn, "accessToken").to_string();
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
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
            "zuora.zuora_get_account",
            3,
            RepeatSafety::ReadOnly,
            run_get_account,
        ),
        action_entry(
            "zuora.zuora_list_invoices",
            4,
            RepeatSafety::ReadOnly,
            run_list_invoices,
        ),
        action_entry(
            "zuora.zuora_list_subscriptions",
            3,
            RepeatSafety::ReadOnly,
            run_list_subscriptions,
        ),
        passthrough_entry("zuora.zuora_api_request", 1, run_api_request),
    ]
}
