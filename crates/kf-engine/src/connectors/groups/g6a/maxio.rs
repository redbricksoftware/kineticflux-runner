//! Maxio (Chargify) native G6a actions:
//! - `maxio.maxio_list_customers@1`
//! - `maxio.maxio_list_subscriptions@1`

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{action_entry, auth_conn, cred_str, list_in, opt_i64_input};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, http_status_error, js_as_record, redact_basic_bearer,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "maxio";
const TIMEOUT_MS: u64 = 30_000;

async fn fetch_maxio_json(
    ctx: &ConnectorContext<'_>,
    endpoint: &str,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let subdomain = cred_str(conn, "subdomain");
    let api_key = cred_str(conn, "apiKey");
    let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".chargify.com")?;
    let page = opt_i64_input(ctx, "page").unwrap_or(1);
    let per_page = opt_i64_input(ctx, "perPage").unwrap_or(200);
    let url = format!("{}{endpoint}?page={page}&per_page={per_page}", host.as_str());
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[basic_auth(api_key, "x")],
        &[],
        None,
        None,
        TIMEOUT_MS,
        false,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| {
                if let Some(s) = prop(j, "error").and_then(Value::as_str) {
                    return Some(s.to_string());
                }
                prop(j, "errors")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .map(message_text)
            })
            .unwrap_or_else(|| format!("Maxio API error: {}", reply.status));
        return Err(http_status_error(
            VENDOR,
            reply.status,
            redact_basic_bearer(&msg),
            &reply.headers,
            ctx.now_ms(),
            None,
        ));
    }
    require_json_reply(VENDOR, "Maxio", false, false, &reply)
}

async fn fetch_maxio_list(
    ctx: &ConnectorContext<'_>,
    endpoint: &str,
    unwrap_key: &str,
) -> Result<Vec<Value>, ConnectorError> {
    let data = fetch_maxio_json(ctx, endpoint).await?;
    Ok(list_in(VENDOR, "Maxio", Some(&data))?
        .iter()
        .map(|item| js_as_record(prop(item, unwrap_key).filter(|v| !v.is_null()).unwrap_or(item)))
        .collect())
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let subdomain = cred_str(conn, "subdomain");
        let api_key = cred_str(conn, "apiKey");
        let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".chargify.com")?;
        let basic = format!("Basic {}", B64_STD.encode(format!("{api_key}:x").as_bytes()));
        run_dynamic_passthrough(
            VENDOR,
            "Maxio API Request",
            host.as_str(),
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn list_invoices<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = fetch_maxio_json(ctx, "/invoices.json").await?;
        let raw_source = prop(&data, "invoices").unwrap_or(&data);
        let invoices: Vec<Value> = list_in(VENDOR, "Maxio", Some(raw_source))?
            .iter()
            .map(js_as_record)
            .collect();
        let count = invoices.len();
        Ok(json!({ "invoices": invoices, "count": count }))
    })
}

fn list_customers<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let customers = fetch_maxio_list(ctx, "/customers.json", "customer").await?;
        let count = customers.len();
        Ok(json!({ "customers": customers, "count": count }))
    })
}

fn list_subscriptions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let subscriptions = fetch_maxio_list(ctx, "/subscriptions.json", "subscription").await?;
        let count = subscriptions.len();
        Ok(json!({ "subscriptions": subscriptions, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("maxio.maxio_api_request", 1, api_request),
        action_entry(
            "maxio.maxio_list_customers",
            1,
            RepeatSafety::ReadOnly,
            list_customers,
        ),
        action_entry(
            "maxio.maxio_list_invoices",
            1,
            RepeatSafety::ReadOnly,
            list_invoices,
        ),
        action_entry(
            "maxio.maxio_list_subscriptions",
            1,
            RepeatSafety::ReadOnly,
            list_subscriptions,
        ),
    ]
}
