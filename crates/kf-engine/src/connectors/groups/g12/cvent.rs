//! Cvent connector (G12, 5 steps).
//! Port of `runner/src/connectors/cvent/*`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use super::common::{
    build_qs, extract_oauth_message, numeric_retry_after_ms, opt_str_nonempty,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, path_seg, req_str_input,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough_dynamic};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "cvent";
const NAME: &str = "Cvent";
const TIMEOUT_MS: u64 = 30_000;

fn cvent_base(region: &str) -> Result<&'static str, ConnectorError> {
    match if region.is_empty() { "na" } else { region } {
        "na" => Ok("https://api-platform.cvent.com/ea"),
        "eu" => Ok("https://api-platform-eur.cvent.com/ea"),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "The region of this Cvent connection must be \"na\" or \"eu\".",
        )),
    }
}

fn of_cvent_event(event_id: &str) -> Result<String, ConnectorError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    if RE
        .get_or_init(|| Regex::new(r"(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$").unwrap())
        .is_match(event_id)
    {
        Ok(format!("event.id eq '{event_id}'"))
    } else {
        Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Event ID must be the ID of a Cvent event, such as 04ca6ae2-0dc3-487b-953e-86d6abbdf7d3",
        ))
    }
}

fn wrap_error(status: u16, body: Option<&Value>, retry_after: Option<&str>) -> ConnectorError {
    let msg = extract_oauth_message(body, "Cvent request failed");
    let is_invalid_grant = body
        .and_then(|b| prop(b, "error"))
        .and_then(Value::as_str)
        == Some("invalid_grant");
    let (code, final_msg, retryable, ra) = match status {
        400 if is_invalid_grant => (
            "CONNECTOR_AUTH_FAILED",
            format!("Cvent authentication failed — verify the Client ID and Client Secret are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        401 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Cvent authentication failed — verify the Client ID and Client Secret are correct. {msg}").trim().to_string(),
            false,
            None,
        ),
        403 => (
            "CONNECTOR_AUTH_FAILED",
            format!("Cvent access denied — the application may lack required permissions. {msg}").trim().to_string(),
            false,
            None,
        ),
        404 => (
            "CONNECTOR_API_ERROR",
            format!("Cvent resource not found. {msg}").trim().to_string(),
            false,
            None,
        ),
        429 => (
            "CONNECTOR_RATE_LIMITED",
            msg,
            true,
            numeric_retry_after_ms(retry_after),
        ),
        500..=599 => ("CONNECTOR_NETWORK_ERROR", msg, true, None),
        _ => ("CONNECTOR_API_ERROR", msg, false, None),
    };
    let mut err = ConnectorError::plain(code, VENDOR, final_msg);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err
}

async fn cvent_get(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let url = format!("{base}{path}");
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &auth,
        &[("content-type", "application/json")],
        None,
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wrap_error(
            reply.status,
            reply.json.as_ref(),
            reply.headers.get("retry-after").map(String::as_str),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, false, true));
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, false, false))
}

async fn list_page(
    ctx: &ConnectorContext<'_>,
    base: &str,
    token: &str,
    path: &str,
    filter: Option<&str>,
) -> Result<(Vec<Value>, Value), ConnectorError> {
    let limit = opt_i64_input(ctx, "limit").unwrap_or(50).to_string();
    let mut pairs = vec![("limit", limit.as_str())];
    if let Some(f) = filter {
        pairs.push(("filter", f));
    }
    if let Some(c) = opt_str_nonempty(ctx, "after") {
        pairs.push(("token", c));
    }
    let qs = build_qs(&pairs);
    let page = cvent_get(ctx, base, token, &format!("/{path}?{qs}")).await?;
    let Some(items) = prop(&page, "data").and_then(Value::as_array) else {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Cvent answered without a list of {path}"),
        ));
    };
    let next_cursor = prop(&page, "paging")
        .and_then(|p| prop(p, "nextToken"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);
    Ok((items.clone(), next_cursor))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["CVENT_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = cvent_base(cred_str(conn, "region"))?;
        run_passthrough_dynamic(
            ctx,
            VENDOR,
            "Cvent API Request",
            base,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            vec![],
        )
        .await
    })
}

fn get_event<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["CVENT_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = cvent_base(cred_str(conn, "region"))?;
        let event_id = req_str_input(ctx, "eventId");
        let seg = path_seg(VENDOR, "eventId", event_id)?;
        let event = cvent_get(ctx, base, token, &format!("/events/{seg}")).await?;
        super::common::found_id_any(VENDOR, NAME, prop(&event, "id"))?;
        Ok(json!({ "event": event }))
    })
}

fn list_events<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["CVENT_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = cvent_base(cred_str(conn, "region"))?;
        let (items, next_cursor) = list_page(ctx, base, token, "events", None).await?;
        Ok(json!({ "events": items, "nextCursor": next_cursor }))
    })
}

fn list_attendees<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["CVENT_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = cvent_base(cred_str(conn, "region"))?;
        let event_id = req_str_input(ctx, "eventId");
        let filter = of_cvent_event(event_id)?;
        let (items, next_cursor) = list_page(ctx, base, token, "attendees", Some(&filter)).await?;
        Ok(json!({ "attendees": items, "nextCursor": next_cursor }))
    })
}

fn list_registrations<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["CVENT_OAUTH2"])?;
        let token = cred_str(conn, "accessToken");
        let base = cvent_base(cred_str(conn, "region"))?;
        let event_id = req_str_input(ctx, "eventId");
        let filter = format!("{} and status eq 'Accepted'", of_cvent_event(event_id)?);
        let (items, next_cursor) = list_page(ctx, base, token, "attendees", Some(&filter)).await?;
        Ok(json!({ "registrations": items, "nextCursor": next_cursor }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("cvent.cvent_api_request", 1, api_request),
        action_entry("cvent.cvent-get-event", 1, RepeatSafety::ReadOnly, get_event),
        action_entry("cvent.cvent-list-events", 2, RepeatSafety::ReadOnly, list_events),
        action_entry("cvent.cvent-list-attendees", 2, RepeatSafety::ReadOnly, list_attendees),
        action_entry("cvent.cvent-list-registrations", 2, RepeatSafety::ReadOnly, list_registrations),
    ]
}
