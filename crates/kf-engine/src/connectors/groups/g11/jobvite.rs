//! Group G11: Jobvite (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::list_in_owned;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "jobvite";
const NAME: &str = "Jobvite";
const BASE: &str = "https://api.jobvite.com/api/v2";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)\bapi=[^&\s]+").unwrap())
        .replace_all(s, "api=[REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)\bsc=[^&\s]+").unwrap())
        .replace_all(&s1, "sc=[REDACTED]")
        .into_owned()
}

async fn jv_get(
    ctx: &ConnectorContext<'_>,
    path: &str,
    extra_params: &[(&str, String)],
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    // Jobvite typed client puts `api` and `sc` FIRST in query params.
    let mut params = Vec::with_capacity(2 + extra_params.len());
    params.push(("api", cred_str(conn, "apiKey").to_string()));
    params.push(("sc", cred_str(conn, "apiSecret").to_string()));
    params.extend(extra_params.iter().cloned());
    let url = format!("{BASE}{path}?{}", build_query(&params));
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[],
        &[],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        // Jobvite typed error mapper ignores JSON error message and uses numeric-only Retry-After.
        let msg = redact(&format!("Jobvite API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            msg,
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            true,
            false,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            Vec::new(),
            vec![
                ("api".to_string(), cred_str(conn, "apiKey").to_string()),
                ("sc".to_string(), cred_str(conn, "apiSecret").to_string()),
            ],
        )
        .await
    })
}

fn run_get_candidate<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let cid = req_str_input(ctx, "candidateId");
        let raw = jv_get(ctx, "/candidate", &[("candidateId", cid.to_string())]).await?;
        if raw.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'candidates')",
            ));
        }
        let mut found = None;
        for c in list_in_owned(VENDOR, NAME, prop(&raw, "candidates"))? {
            if c.is_null() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Cannot read properties of null (reading 'eId')",
                ));
            }
            if prop(&c, "eId").and_then(Value::as_str) == Some(cid) {
                found = Some(c);
                break;
            }
        }
        Ok(json!({ "candidate": found.unwrap_or(Value::Null) }))
    })
}

fn run_list_candidates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let count = opt_i64_input(ctx, "count").unwrap_or(25);
        let start = opt_i64_input(ctx, "start").unwrap_or(1).max(1);
        let raw = jv_get(
            ctx,
            "/candidate",
            &[("count", count.to_string()), ("start", start.to_string())],
        )
        .await?;
        if raw.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'candidates')",
            ));
        }
        let candidates = list_in_owned(VENDOR, NAME, prop(&raw, "candidates"))?;
        let total = match prop(&raw, "total").filter(|v| !v.is_null()) {
            Some(v) => v.clone(),
            None => json!(0),
        };
        Ok(json!({ "candidates": candidates, "total": total }))
    })
}

fn run_list_requisitions<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let count = opt_i64_input(ctx, "count").unwrap_or(25);
        let start = opt_i64_input(ctx, "start").unwrap_or(1).max(1);
        let raw = jv_get(
            ctx,
            "/job",
            &[("count", count.to_string()), ("start", start.to_string())],
        )
        .await?;
        if raw.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'requisitions')",
            ));
        }
        let requisitions = list_in_owned(VENDOR, NAME, prop(&raw, "requisitions"))?;
        let total = match prop(&raw, "total").filter(|v| !v.is_null()) {
            Some(v) => v.clone(),
            None => json!(0),
        };
        Ok(json!({ "requisitions": requisitions, "total": total }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("jobvite.jobvite_api_request", 1, run_api_request),
        action_entry("jobvite.jobvite_get_candidate", 2, RepeatSafety::ReadOnly, run_get_candidate),
        action_entry("jobvite.jobvite_list_candidates", 2, RepeatSafety::ReadOnly, run_list_candidates),
        action_entry("jobvite.jobvite_list_requisitions", 3, RepeatSafety::ReadOnly, run_list_requisitions),
    ]
}
