//! Eventbrite connector (G7, 4 steps).
//! Port of `runner/src/connectors/eventbrite/*`.

use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id, list_in,
    opt_i64_input, opt_str_input, path_seg, req_str_input, standard_http_error,
    unreadable_answer,
};
use crate::connectors::groups::g6a::common::{js_as_record, js_num_val};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "eventbrite";
const NAME: &str = "Eventbrite";
const BASE: &str = "https://www.eventbriteapi.com/v3";
const TIMEOUT_MS: u64 = 30_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> super::PtAuthResult {
    let token = cred_str(conn, "accessToken");
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {token}"))],
        vec![],
    ))
}

const EB_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Eventbrite API Request",
    base_url: BASE,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_eb(s: &str) -> String {
    crate::connectors::groups::g6a::common::redact_basic_bearer(s)
}

async fn eb_get(
    ctx: &ConnectorContext<'_>,
    token: &str,
    path: &str,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::prefixed_authorization("Bearer", token)];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE,
        "GET",
        path,
        &auth,
        &[],
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        let msg = reply
            .json
            .as_ref()
            .and_then(|v| {
                prop(v, "error_description")
                    .or_else(|| prop(v, "message"))
                    .and_then(Value::as_str)
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Eventbrite API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact_eb),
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

fn api_request<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&EB_PT, ctx).await })
}

fn list_events<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let org_id = req_str_input(ctx, "organizationId");
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(50);
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let seg = path_seg(VENDOR, "organizationId", org_id)?;
        let qs = build_query(&[
            ("page_size", page_size.to_string()),
            ("page", page.to_string()),
        ]);
        let data = eb_get(ctx, token, &format!("/organizations/{seg}/events/?{qs}")).await?;
        let events: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "events"))?
            .iter()
            .map(|e| {
                json!({
                    "id": str_val(prop(e, "id"), ""),
                    "name": str_val(prop(e, "name").and_then(|n| prop(n, "text")).or_else(|| prop(e, "name")), ""),
                    "url": str_val(prop(e, "url"), ""),
                    "start": str_val(prop(e, "start").and_then(|s| prop(s, "utc")), ""),
                    "end": str_val(prop(e, "end").and_then(|s| prop(s, "utc")), ""),
                    "status": str_val(prop(e, "status"), ""),
                })
            })
            .collect();
        let pag = prop(&data, "pagination");
        let total = pag
            .and_then(|p| prop(p, "object_count"))
            .filter(|v| !v.is_null())
            .map(|v| js_num_val(Some(v)))
            .unwrap_or_else(|| json!(0));
        let page_count = pag
            .and_then(|p| prop(p, "page_count"))
            .filter(|v| !v.is_null())
            .map(|v| js_num_val(Some(v)))
            .unwrap_or_else(|| json!(1));
        Ok(json!({
            "events": events,
            "totalCount": total,
            "pageCount": page_count,
        }))
    })
}

fn get_event<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let event_id = req_str_input(ctx, "eventId");
        let seg = path_seg(VENDOR, "eventId", event_id)?;
        let data = eb_get(ctx, token, &format!("/events/{seg}/")).await?;
        let id = str_val(prop(&data, "id"), "");
        found_id(VENDOR, NAME, Some(&Value::String(id.clone())))?;
        let capacity = prop(&data, "capacity")
            .filter(|v| !v.is_null())
            .map(|v| js_num_val(Some(v)))
            .unwrap_or(Value::Null);
        Ok(json!({
            "id": id,
            "name": str_val(prop(&data, "name").and_then(|n| prop(n, "text")).or_else(|| prop(&data, "name")), ""),
            "description": str_val(prop(&data, "description").and_then(|d| prop(d, "text")).or_else(|| prop(&data, "description")), ""),
            "url": str_val(prop(&data, "url"), ""),
            "startUtc": str_val(prop(&data, "start").and_then(|s| prop(s, "utc")), ""),
            "endUtc": str_val(prop(&data, "end").and_then(|s| prop(s, "utc")), ""),
            "status": str_val(prop(&data, "status"), ""),
            "capacity": capacity,
        }))
    })
}

fn list_attendees<'a>(
    ctx: &'a ConnectorContext<'a>,
) -> crate::connectors::registry::BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "accessToken");
        let event_id = req_str_input(ctx, "eventId");
        let cont = opt_str_input(ctx, "continuation").filter(|s| !s.is_empty());
        let seg = path_seg(VENDOR, "eventId", event_id)?;
        let path = match cont {
            Some(c) => format!("/events/{seg}/attendees/?{}", build_query(&[("continuation", c.to_string())])),
            None => format!("/events/{seg}/attendees/"),
        };
        let data = eb_get(ctx, token, &path).await?;
        let attendees: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "attendees"))?
            .iter()
            .map(|a| {
                let mut rec = js_as_record(a);
                let id = str_val(prop(a, "id"), "");
                if let Some(m) = rec.as_object_mut() {
                    m.insert("id".into(), Value::String(id));
                }
                rec
            })
            .collect();
        let pag = prop(&data, "pagination");
        let total = pag
            .and_then(|p| prop(p, "object_count"))
            .filter(|v| !v.is_null())
            .map(|v| js_num_val(Some(v)))
            .unwrap_or_else(|| json!(attendees.len()));
        let continuation = if pag.and_then(|p| prop(p, "has_more_items")) == Some(&Value::Bool(false)) {
            Value::Null
        } else {
            pag.and_then(|p| prop(p, "continuation"))
                .and_then(Value::as_str)
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null)
        };
        Ok(json!({
            "attendees": attendees,
            "totalCount": total,
            "continuation": continuation,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("eventbrite.eventbrite_api_request", 1, api_request),
        action_entry("eventbrite.eventbrite_list_events", 1, RepeatSafety::ReadOnly, list_events),
        action_entry("eventbrite.eventbrite_get_event", 1, RepeatSafety::ReadOnly, get_event),
        action_entry("eventbrite.eventbrite_list_attendees", 2, RepeatSafety::ReadOnly, list_attendees),
    ]
}
