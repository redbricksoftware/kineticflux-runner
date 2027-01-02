//! Calendly G2 actions (5 steps).

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, opt_bool_input,
    opt_i64_input, opt_nonempty_str, opt_str_input, path_seg, req_str_input, unreadable_answer,
    written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "calendly";
const BASE_URL: &str = "https://api.calendly.com";

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static CALENDLY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Calendly API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

async fn calendly_fetch(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ConnectorError> {
    if token.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Calendly accessToken is required",
        ));
    }
    let auth = [ConnectorAuth::Bearer(token.to_string())];
    let reply = fetch_raw(VENDOR, ctx, BASE_URL, method, path, &auth, &[], body, 30_000, method != "GET").await?;
    if reply.status < 200 || reply.status >= 300 {
        let vendor_msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "message"))
            .map(|m| str_val(Some(m), ""))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| reply.text.chars().take(200).collect());
        let (code, retryable) = match reply.status {
            401 | 403 => ("CONNECTOR_AUTH_FAILED", false),
            429 => ("CONNECTOR_RATE_LIMITED", true),
            500..=599 => ("CONNECTOR_NETWORK_ERROR", true),
            _ => ("CONNECTOR_API_ERROR", false),
        };
        let mut err = ConnectorError::plain(code, VENDOR, format!("http_{}: {vendor_msg}", reply.status));
        err.retryable = retryable;
        err.status = Some(reply.status);
        return Err(err);
    }
    reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, "Calendly", method != "GET", reply.text.trim().is_empty()))
}

fn run_list_event_types<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let mut pairs = vec![
            ("user", req_str_input(ctx, "userUri").to_string()),
            ("count", opt_i64_input(ctx, "count").unwrap_or(20).to_string()),
        ];
        if opt_bool_input(ctx, "active") == Some(true) {
            pairs.push(("active", "true".to_string()));
        }
        if let Some(pt) = opt_nonempty_str(ctx, "pageToken") {
            pairs.push(("page_token", crate::input_schema::js_trim(pt).to_string()));
        }
        let resp = calendly_fetch(ctx, &token, "GET", &format!("/event_types?{}", build_query(&pairs)), None).await?;
        let items = prop(&resp, "collection")
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable_answer(VENDOR, "Calendly", false, false))?
            .to_vec();
        let next = prop(&resp, "pagination").and_then(|p| prop(p, "next_page_token")).cloned().unwrap_or(Value::Null);
        let count = items.len();
        Ok(json!({ "items": items, "count": count, "nextPageToken": next }))
    })
}

fn run_list_scheduled_events<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let mut pairs = vec![
            ("user", req_str_input(ctx, "userUri").to_string()),
            ("count", opt_i64_input(ctx, "count").unwrap_or(20).to_string()),
        ];
        for (in_k, q_k) in [
            ("status", "status"),
            ("minStartTime", "min_start_time"),
            ("maxStartTime", "max_start_time"),
        ] {
            if let Some(v) = opt_str_input(ctx, in_k).filter(|s| !s.is_empty()) {
                pairs.push((q_k, v.to_string()));
            }
        }
        if let Some(pt) = opt_nonempty_str(ctx, "pageToken") {
            pairs.push(("page_token", crate::input_schema::js_trim(pt).to_string()));
        }
        let resp = calendly_fetch(ctx, &token, "GET", &format!("/scheduled_events?{}", build_query(&pairs)), None).await?;
        let items = prop(&resp, "collection")
            .and_then(Value::as_array)
            .ok_or_else(|| unreadable_answer(VENDOR, "Calendly", false, false))?
            .to_vec();
        let next = prop(&resp, "pagination").and_then(|p| prop(p, "next_page_token")).cloned().unwrap_or(Value::Null);
        let count = items.len();
        Ok(json!({ "items": items, "count": count, "nextPageToken": next }))
    })
}

fn run_cancel_event<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let raw_uuid = req_str_input(ctx, "eventUuid").to_string();
        let seg = path_seg(VENDOR, "eventUuid", &raw_uuid)?;
        let mut body = Map::new();
        if let Some(r) = opt_str_input(ctx, "reason") {
            body.insert("reason".to_string(), json!(r));
        }
        let body_val = Value::Object(body);
        let resp = calendly_fetch(
            ctx,
            &token,
            "POST",
            &format!("/scheduled_events/{seg}/cancellation"),
            Some(&body_val),
        )
        .await?;
        let resource = prop(&resp, "resource");
        written_id(VENDOR, "Calendly", resource)?;
        let canceled_at = resource.and_then(|r| prop(r, "created_at")).cloned().unwrap_or(Value::Null);
        Ok(json!({
            "uri": format!("{BASE_URL}/scheduled_events/{raw_uuid}"),
            "canceledAt": canceled_at,
        }))
    })
}

fn run_create_single_use_link<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let body = json!({
            "owner": req_str_input(ctx, "eventTypeUri"),
            "owner_type": "EventType",
            "max_event_count": opt_i64_input(ctx, "maxEventCount").unwrap_or(1),
        });
        let resp = calendly_fetch(ctx, &token, "POST", "/scheduling_links", Some(&body)).await?;
        let booking_url = written_id(VENDOR, "Calendly", prop(&resp, "resource").and_then(|r| prop(r, "booking_url")))?;
        Ok(json!({ "bookingUrl": booking_url }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&CALENDLY_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("calendly.calendly_api_request", 1, run_api_request),
        action_entry("calendly.calendly_cancel_event", 2, RepeatSafety::Idempotent, run_cancel_event),
        action_entry("calendly.calendly_create_single_use_link", 1, RepeatSafety::Unsafe, run_create_single_use_link),
        action_entry("calendly.calendly_list_event_types", 3, RepeatSafety::ReadOnly, run_list_event_types),
        action_entry("calendly.calendly_list_scheduled_events", 2, RepeatSafety::ReadOnly, run_list_scheduled_events),
    ]
}
