//! Group G9: Segment (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_truthy_str, req_str_input,
};
use crate::connectors::groups::g8::common::{
    assert_done, fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{basic_auth, basic_auth_header, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "segment";
const NAME: &str = "Segment";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_WK: OnceLock<Regex> = OnceLock::new();
    static RE_AT: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    let s4 = RE_WK
        .get_or_init(|| Regex::new(r#""writeKey"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""writeKey": "[REDACTED]""#);
    RE_AT
        .get_or_init(|| Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s4, r#""accessToken": "[REDACTED]""#)
        .into_owned()
}

fn tracking_base(region: &str) -> Result<&'static str, ConnectorError> {
    let r = if region.is_empty() { "us" } else { region };
    match r {
        "us" => Ok("https://api.segment.io/v1"),
        "eu" => Ok("https://events.eu1.segmentapis.com/v1"),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            r#"The region of this Segment connection must be "us" or "eu"."#,
        )),
    }
}

async fn seg_post(
    ctx: &ConnectorContext<'_>,
    path: &str,
    body: &Value,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = tracking_base(cred_str(conn, "region"))?;
    let auth = [basic_auth(cred_str(conn, "writeKey"), "")];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
        "POST",
        &auth,
        &[],
        Some("application/json"),
        Some(body),
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        true,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Segment API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            true,
            false,
            None,
        ));
    }
    let data = read_json_g8(VENDOR, NAME, true, false, &reply)?;
    let success = prop(&data, "success");
    if matches!(success, Some(Value::Bool(false))) {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Segment did not take the event.",
        ));
    }
    assert_done(VENDOR, NAME, matches!(success, Some(Value::Bool(true))))?;
    Ok(json!({ "result": { "success": true } }))
}

fn parse_opt_json(
    ctx: &ConnectorContext<'_>,
    field: &str,
    err_msg: &str,
) -> Result<Option<Value>, ConnectorError> {
    let Some(s) = opt_truthy_str(ctx, field) else {
        return Ok(None);
    };
    let mut val: Value = serde_json::from_str(s)
        .map_err(|_| ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, err_msg))?;
    crate::connectors::groups::g6a::common::normalize_js_numbers(&mut val);
    Ok(Some(val))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = tracking_base(cred_str(conn, "region"))?;
        let hdr = basic_auth_header(cred_str(conn, "writeKey"), "");
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_track_event<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("userId".to_string(), json!(req_str_input(ctx, "userId")));
        body.insert("event".to_string(), json!(req_str_input(ctx, "event")));
        if let Some(p) = parse_opt_json(ctx, "properties", "Properties must be a valid JSON object")? {
            body.insert("properties".to_string(), p);
        }
        seg_post(ctx, "/track", &Value::Object(body)).await
    })
}

fn run_identify_user<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("userId".to_string(), json!(req_str_input(ctx, "userId")));
        if let Some(t) = parse_opt_json(ctx, "traits", "Traits must be a valid JSON object")? {
            body.insert("traits".to_string(), t);
        }
        seg_post(ctx, "/identify", &Value::Object(body)).await
    })
}

fn run_group<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("userId".to_string(), json!(req_str_input(ctx, "userId")));
        body.insert("groupId".to_string(), json!(req_str_input(ctx, "groupId")));
        if let Some(t) = parse_opt_json(ctx, "traits", "Traits must be a valid JSON object")? {
            body.insert("traits".to_string(), t);
        }
        seg_post(ctx, "/group", &Value::Object(body)).await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("segment.segment_api_request", 1, run_api_request),
        action_entry("segment.segment_track_event", 1, RepeatSafety::Unsafe, run_track_event),
        action_entry("segment.segment_identify_user", 1, RepeatSafety::Unsafe, run_identify_user),
        action_entry("segment.segment_group", 1, RepeatSafety::Unsafe, run_group),
    ]
}
