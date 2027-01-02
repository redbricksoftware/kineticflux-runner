//! Freshservice native G6a actions:
//! - `freshservice.freshservice_list_assets@2`
//! - `freshservice.freshservice_list_tickets@2`

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{action_entry, auth_conn, cred_str, list_in, opt_i64_input};
use crate::connectors::groups::g6a::common::{
    basic_auth, fetch_url, fresh_message, http_status_error, js_num_val, redact_basic_bearer,
    redact_json_field, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::CheckedHost;
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::pagination::cursor_of_header;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "freshservice";
const TIMEOUT_MS: u64 = 30_000;

fn redact_fs(s: &str) -> String {
    let s = redact_basic_bearer(s);
    redact_json_field(&s, "apiKey")
}

async fn get_page(
    ctx: &ConnectorContext<'_>,
    path: &str,
) -> Result<(Value, bool), crate::connectors::helpers::ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let domain = cred_str(conn, "domain");
    let api_key = cred_str(conn, "apiKey");
    let host = CheckedHost::from_subdomain(VENDOR, domain, ".freshservice.com")?;
    let per_page = opt_i64_input(ctx, "perPage").unwrap_or(30);
    let page = opt_i64_input(ctx, "page");
    let query = match page {
        Some(p) if p > 0 => format!("per_page={per_page}&page={p}"),
        _ => format!("per_page={per_page}"),
    };
    let url = format!("{}/api/v2{path}?{query}", host.as_str());
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[basic_auth(api_key, "X")],
        &[],
        None,
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = fresh_message(reply.json.as_ref())
            .unwrap_or_else(|| format!("Freshservice API error: {}", reply.status));
        return Err(http_status_error(
            VENDOR,
            reply.status,
            redact_fs(&msg),
            &reply.headers,
            ctx.now_ms(),
            None,
        ));
    }
    let has_more = cursor_of_header(
        VENDOR,
        reply.headers.get("link").map(String::as_str),
        Some(&query),
    )?
    .is_empty()
    .eq(&false);
    let data = require_json_reply(VENDOR, "Freshservice", false, true, &reply)?;
    Ok((data, has_more))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let domain = cred_str(conn, "domain");
        let api_key = cred_str(conn, "apiKey");
        let host = CheckedHost::from_subdomain(VENDOR, domain, ".freshservice.com")?;
        let base_url = format!("{}/api/v2", host.as_str());
        let basic = format!("Basic {}", B64_STD.encode(format!("{api_key}:X").as_bytes()));
        run_dynamic_passthrough(
            VENDOR,
            "Freshservice API Request",
            &base_url,
            vec![("Authorization".to_string(), basic)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn list_assets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (data, has_more) = get_page(ctx, "/assets").await?;
        let assets: Vec<Value> = list_in(VENDOR, "Freshservice", prop(&data, "assets"))?
            .iter()
            .map(crate::connectors::groups::g6a::common::js_as_record)
            .collect();
        Ok(json!({ "assets": assets, "hasMore": has_more }))
    })
}

fn list_tickets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (data, has_more) = get_page(ctx, "/tickets").await?;
        let tickets: Vec<Value> = list_in(VENDOR, "Freshservice", prop(&data, "tickets"))?
            .iter()
            .map(|t| {
                json!({
                    "id": js_num_val(prop(t, "id")),
                    "subject": str_val(prop(t, "subject"), ""),
                    "status": js_num_val(prop(t, "status")),
                    "priority": js_num_val(prop(t, "priority")),
                    "createdAt": str_val(prop(t, "created_at"), ""),
                })
            })
            .collect();
        Ok(json!({ "tickets": tickets, "hasMore": has_more }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("freshservice.freshservice_api_request", 1, api_request),
        action_entry(
            "freshservice.freshservice_list_assets",
            2,
            RepeatSafety::ReadOnly,
            list_assets,
        ),
        action_entry(
            "freshservice.freshservice_list_tickets",
            2,
            RepeatSafety::ReadOnly,
            list_tickets,
        ),
    ]
}
