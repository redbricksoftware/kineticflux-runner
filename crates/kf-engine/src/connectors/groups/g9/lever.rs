//! Group G9: Lever (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, opt_str_input, path_seg,
    req_str_input,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    basic_auth, basic_auth_header, new_cursor, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "lever";
const NAME: &str = "Lever";
const BASE: &str = "https://api.lever.co/v1";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+\S+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    RE_KEY
        .get_or_init(|| Regex::new(r"(?i)apiKey=[^&\s]+").unwrap())
        .replace_all(&s1, "apiKey=[REDACTED]")
        .into_owned()
}

async fn lever_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        &[],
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
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Lever API error: HTTP {}", reply.status));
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
    read_json_g8(VENDOR, NAME, writes, false, &reply)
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
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_list_opportunities<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let asked = opt_str_input(ctx, "cursor");
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(c) = asked.filter(|s| !s.is_empty()) {
            pairs.push(("offset", c.to_string()));
        }
        let data = lever_req(
            ctx,
            "GET",
            &format!("/opportunities?{}", build_query(&pairs)),
            None,
            false,
        )
        .await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'data')",
            ));
        }
        let has_next = prop(&data, "hasNext").and_then(Value::as_bool).unwrap_or(false);
        let next_raw = if has_next {
            prop(&data, "next").and_then(Value::as_str)
        } else {
            None
        };
        let next_cursor = new_cursor(VENDOR, next_raw, asked)?.unwrap_or_default();
        Ok(json!({
            "opportunities": prop(&data, "data").cloned().unwrap_or(Value::Null),
            "hasNext": prop(&data, "hasNext").cloned().unwrap_or(Value::Null),
            "nextCursor": next_cursor,
        }))
    })
}

fn run_get_opportunity<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let oid = path_seg(VENDOR, "opportunityId", req_str_input(ctx, "opportunityId"))?;
        let res = lever_req(ctx, "GET", &format!("/opportunities/{oid}"), None, false).await?;
        let Some(opp) = prop(&res, "data").filter(|v| !v.is_null()) else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "missing data in opportunity response",
            ));
        };
        let stage = match prop(opp, "stage") {
            Some(Value::Object(_)) => prop(opp, "stage")
                .and_then(|s| prop(s, "text").or_else(|| prop(s, "id")))
                .cloned()
                .unwrap_or(Value::Null),
            Some(v) if !v.is_null() => v.clone(),
            _ => Value::Null,
        };
        Ok(json!({
            "id": prop(opp, "id").cloned().unwrap_or(Value::Null),
            "name": prop(opp, "name").cloned().unwrap_or(Value::Null),
            "headline": prop(opp, "headline").cloned().unwrap_or(Value::Null),
            "stage": stage,
            "origin": prop(opp, "origin").cloned().unwrap_or(Value::Null),
            "createdAt": prop(opp, "createdAt").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_postings<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let asked = opt_str_input(ctx, "cursor");
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(c) = asked.filter(|s| !s.is_empty()) {
            pairs.push(("offset", c.to_string()));
        }
        let data = lever_req(
            ctx,
            "GET",
            &format!("/postings?{}", build_query(&pairs)),
            None,
            false,
        )
        .await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'data')",
            ));
        }
        let has_next = prop(&data, "hasNext").and_then(Value::as_bool).unwrap_or(false);
        let next_raw = if has_next {
            prop(&data, "next").and_then(Value::as_str)
        } else {
            None
        };
        let next_cursor = new_cursor(VENDOR, next_raw, asked)?.unwrap_or_default();
        Ok(json!({
            "postings": prop(&data, "data").cloned().unwrap_or(Value::Null),
            "hasNext": prop(&data, "hasNext").cloned().unwrap_or(Value::Null),
            "nextCursor": next_cursor,
        }))
    })
}

fn run_create_note<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let oid = path_seg(VENDOR, "opportunityId", req_str_input(ctx, "opportunityId"))?;
        let val = req_str_input(ctx, "value");
        let body = json!({ "value": val });
        let res = lever_req(
            ctx,
            "POST",
            &format!("/opportunities/{oid}/notes"),
            Some(&body),
            true,
        )
        .await?;
        let Some(note_id) = prop(&res, "data").and_then(|d| prop(d, "noteId")) else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "missing data in create-note response",
            ));
        };
        Ok(json!({
            "id": note_id,
            "value": val,
            "createdAt": Value::Null,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("lever.lever_api_request", 1, run_api_request),
        action_entry("lever.lever_list_opportunities", 2, RepeatSafety::ReadOnly, run_list_opportunities),
        action_entry("lever.lever_get_opportunity", 1, RepeatSafety::ReadOnly, run_get_opportunity),
        action_entry("lever.lever_list_postings", 2, RepeatSafety::ReadOnly, run_list_postings),
        action_entry("lever.lever_create_note", 2, RepeatSafety::Unsafe, run_create_note),
    ]
}
