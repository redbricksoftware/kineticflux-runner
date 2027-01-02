//! Group G9: Recurly (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, path_seg, req_str_input,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{basic_auth, basic_auth_header, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "recurly";
const NAME: &str = "Recurly";
const BASE: &str = "https://v3.recurly.com";
const ACCEPT: &str = "application/vnd.recurly.v2021-02-25";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE_KEY
        .get_or_init(|| Regex::new(r#""apiKey"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""apiKey": "[REDACTED]""#)
        .into_owned()
}

async fn rec_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        "GET",
        &auth,
        &[],
        Some(ACCEPT),
        None,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| {
                non_empty_str(prop(d, "message")).or_else(|| match prop(d, "error") {
                    Some(Value::Object(_)) => prop(d, "error").and_then(|e| {
                        non_empty_str(prop(e, "message")).or_else(|| non_empty_str(prop(e, "type")))
                    }),
                    other => non_empty_str(other),
                })
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Recurly API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, true, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), "");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", ACCEPT)],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_get_account<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let aid = path_seg(VENDOR, "accountId", req_str_input(ctx, "accountId"))?;
        let account = rec_get(ctx, &format!("/accounts/{aid}")).await?;
        found_id(VENDOR, NAME, prop(&account, "id"))?;
        Ok(json!({ "account": account }))
    })
}

fn run_list_accounts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let data = rec_get(ctx, &format!("/accounts?limit={limit}")).await?;
        let accounts: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({ "accounts": accounts }))
    })
}

fn run_list_subscriptions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let data = rec_get(ctx, &format!("/subscriptions?limit={limit}")).await?;
        let subscriptions: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "data"))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({ "subscriptions": subscriptions }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("recurly.recurly_api_request", 1, run_api_request),
        action_entry("recurly.recurly_get_account", 1, RepeatSafety::ReadOnly, run_get_account),
        action_entry("recurly.recurly_list_accounts", 1, RepeatSafety::ReadOnly, run_list_accounts),
        action_entry("recurly.recurly_list_subscriptions", 1, RepeatSafety::ReadOnly, run_list_subscriptions),
    ]
}
