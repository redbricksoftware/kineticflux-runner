//! Group G10: Pendo (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::list_in_owned;
use crate::connectors::groups::g2::common::{action_entry, auth_conn, cred_str};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, read_json_g8, status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, retry_after_header_or_date};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "pendo";
const NAME: &str = "Pendo";
const BASE: &str = "https://app.pendo.io/api/v1";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)x-pendo-integration-key:\s*\S+").unwrap())
        .replace_all(s, "x-pendo-integration-key: [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)integrationKey=\S+").unwrap())
        .replace_all(&s1, "integrationKey=[REDACTED]")
        .into_owned()
}

async fn pendo_list(ctx: &ConnectorContext<'_>, path: &str, out_key: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header(
        "x-pendo-integration-key",
        cred_str(conn, "integrationKey"),
    )];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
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
        // Pendo error mapper does NOT inspect response.data.message/error.
        let msg = redact(&format!("Pendo API error: HTTP {}", reply.status));
        let err = match reply.status {
            401 | 403 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, msg, Some(reply.status), false, None),
            429 => make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                msg,
                Some(429),
                true,
                retry_after_header_or_date(reply.headers.get("retry-after").map(String::as_str), ctx.now_ms()),
            ),
            s if s >= 500 => make_err("CONNECTOR_NETWORK_ERROR", VENDOR, msg, Some(s), true, None),
            s => {
                let (code, r) = status_failure_code(s);
                make_err(code, VENDOR, msg, Some(s), r, None)
            }
        };
        return Err(err);
    }
    let data = read_json_g8(VENDOR, NAME, false, false, &reply)?;
    if reply.status == 204 || reply.status == 205 {
        return Err(crate::connectors::groups::g2::common::unreadable_answer(
            VENDOR, NAME, false, false,
        ));
    }
    let mut items = Vec::new();
    for v in list_in_owned(VENDOR, NAME, Some(&data))? {
        if v.is_array() {
            return Err(crate::connectors::groups::g2::common::unreadable_answer(
                VENDOR, NAME, false, false,
            ));
        }
        items.push(as_obj_or_empty(Some(&v)));
    }
    let count = items.len();
    Ok(json!({ out_key: items, "count": count }))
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
            vec![(
                "x-pendo-integration-key".to_string(),
                cred_str(conn, "integrationKey").to_string(),
            )],
            Vec::new(),
        )
        .await
    })
}

fn run_list_features<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { pendo_list(ctx, "/feature?expand=*", "features").await })
}

fn run_list_guides<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { pendo_list(ctx, "/guide?expand=*", "guides").await })
}

fn run_list_pages<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { pendo_list(ctx, "/page?expand=*", "pages").await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("pendo.pendo_api_request", 1, run_api_request),
        action_entry("pendo.pendo_list_features", 2, RepeatSafety::ReadOnly, run_list_features),
        action_entry("pendo.pendo_list_guides", 2, RepeatSafety::ReadOnly, run_list_guides),
        action_entry("pendo.pendo_list_pages", 2, RepeatSafety::ReadOnly, run_list_pages),
    ]
}
