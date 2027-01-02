//! Group G3: HubSpot (7 actions, replacing `@hubspot/api-client` over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, build_query, cred_str, opt_i64_input, opt_truthy_str, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::common::{
    resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "hubspot";
const DISPLAY: &str = "HubSpot";
const BASE: &str = "https://api.hubapi.com";
const EXPECTED_AUTH: &[&str] = &["API_KEY"];

fn apply_hs_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

const HS_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "HubSpot API Request",
    base_url: BASE,
    auth_types: EXPECTED_AUTH,
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_hs_auth,
};

fn redact_hs(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1.get_or_init(|| Regex::new(r"pat-(na1|eu1|au1)-[A-Za-z0-9-]+").unwrap()).replace_all(s, "[redacted-hubspot-pat]");
    RE2.get_or_init(|| Regex::new(r"Bearer [A-Za-z0-9._-]+").unwrap()).replace_all(&s1, "Bearer [redacted]").into_owned()
}

fn wrap_hs_http(status: u16, headers: &HashMap<String, String>, body: &[u8]) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let vendor_err = parsed.as_ref().and_then(|v| {
        v.get("message")
            .and_then(Value::as_str)
            .map(redact_hs)
            .or_else(|| serde_json::to_string(v).ok().map(|s| redact_hs(&s)))
    });
    let mut err = match status {
        401 | 403 => ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("HubSpot auth error ({status}): {}", vendor_err.as_deref().unwrap_or("unauthorized")),
        ),
        429 => {
            let mut e = ConnectorError::plain(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                vendor_err.unwrap_or_else(|| "Too Many Requests".to_string()),
            );
            e.retryable = true;
            e.retry_after_ms = headers
                .get("retry-after")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|&n| n >= 0)
                .map(|n| n as u64 * 1000);
            e
        }
        s if s >= 500 => {
            let mut e = ConnectorError::plain(
                "CONNECTOR_NETWORK_ERROR",
                VENDOR,
                format!("HubSpot server error ({status}): {}", vendor_err.as_deref().unwrap_or("unknown")),
            );
            e.retryable = true;
            e
        }
        _ => ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("HubSpot API error ({status}): {}", vendor_err.as_deref().unwrap_or("unknown")),
        ),
    };
    err.status = Some(status);
    err
}

async fn hs_fetch(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let auth = ConnectorAuth::Bearer(token.to_string());
    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".to_string(), "application/json, */*;q=0.8".to_string());
    if body.is_some() {
        hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    }
    let reply = send_g3_http(ctx, method, url, hdrs, body, Some(&auth))
        .await
        .map_err(|e| {
            let mut err = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, redact_hs(&e.to_string()));
            err.retryable = true;
            err
        })?;
    if reply.status >= 400 {
        return Err(wrap_hs_http(reply.status, &reply.headers, &reply.body));
    }
    if reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, writes));
    }
    serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))
}

fn merge_extra_props(props: &mut Map<String, Value>, ctx: &ConnectorContext<'_>) {
    if let Some(extra) = ctx.inputs.get("properties").and_then(Value::as_object) {
        for (k, v) in extra {
            props.insert(k.clone(), v.clone());
        }
    }
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&HS_PT, ctx).await })
}

fn parse_js_date_string(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis() as f64);
    }
    // ISO date-only YYYY-MM-DD with JS day rollover (e.g. "2024-02-30" -> "2024-03-01T00:00:00.000Z").
    if trimmed.len() == 10 {
        let bytes = trimmed.as_bytes();
        if bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes[..4].iter().all(u8::is_ascii_digit)
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[8..10].iter().all(u8::is_ascii_digit)
        {
            let y: i32 = trimmed[..4].parse().ok()?;
            let m: u32 = trimmed[5..7].parse().ok()?;
            let d: i64 = trimmed[8..10].parse().ok()?;
            if (1..=12).contains(&m) && (1..=31).contains(&d) {
                let first = chrono::NaiveDate::from_ymd_opt(y, m, 1)?;
                let rolled = first.checked_add_signed(chrono::Duration::days(d - 1))?;
                let dt = rolled.and_hms_opt(0, 0, 0)?.and_utc();
                return Some(dt.timestamp_millis() as f64);
            }
        }
    }
    // V8 legacy single-integer-token fallback (e.g. "50%" -> 1950-01-01 local, "0" -> 2000-01-01, "-1" -> 2001-01-01).
    let stripped_lead = trimmed.strip_prefix('-').unwrap_or(trimmed);
    let core = stripped_lead.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    if !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = core.parse::<i32>() {
            if (0..=9999).contains(&n) {
                let year = match n {
                    0..=49 => 2000 + n,
                    50..=99 => 1900 + n,
                    _ => n,
                };
                use chrono::TimeZone as _;
                let local_dt = chrono::Local.with_ymd_and_hms(year, 1, 1, 0, 0, 0).earliest()?;
                return Some(local_dt.timestamp_millis() as f64);
            }
        }
    }
    None
}

fn js_date_to_iso(val: Option<&Value>, vendor: &str, display: &str) -> Result<String, ConnectorError> {
    let ms: f64 = match val {
        None | Some(Value::Null) => return Err(unreadable_answer(vendor, display, true, false)),
        Some(Value::Bool(b)) => if *b { 1.0 } else { 0.0 },
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => {
            parse_js_date_string(s).ok_or_else(|| unreadable_answer(vendor, display, true, false))?
        }
        _ => return Err(unreadable_answer(vendor, display, true, false)),
    };
    if !ms.is_finite() || ms.abs() > 8.64e15 {
        return Err(unreadable_answer(vendor, display, true, false));
    }
    let trunc = ms.trunc() as i64;
    let Some(dt) = chrono::DateTime::from_timestamp_millis(trunc) else {
        return Err(unreadable_answer(vendor, display, true, false));
    };
    Ok(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

fn run_create_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let mut props = Map::new();
        props.insert("email".to_string(), json!(req_str_input(ctx, "email")));
        if let Some(v) = opt_truthy_str(ctx, "firstName") {
            props.insert("firstname".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "lastName") {
            props.insert("lastname".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "phone") {
            props.insert("phone".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "company") {
            props.insert("company".to_string(), json!(v));
        }
        merge_extra_props(&mut props, ctx);
        let payload = json!({ "properties": Value::Object(props), "associations": [] });
        let data = hs_fetch(
            ctx,
            cred_str(conn, "apiKey"),
            "POST",
            &format!("{BASE}/crm/v3/objects/contacts"),
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
        )
        .await?;
        let id = crate::connectors::groups::g2::common::written_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        let created_at = js_date_to_iso(prop(&data, "createdAt"), VENDOR, DISPLAY)?;
        Ok(json!({
            "contactId": id,
            "createdAt": created_at,
        }))
    })
}

fn run_update_contact<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let cid = path_seg(VENDOR, "contactId", req_str_input(ctx, "contactId"))?;
        let props = ctx.inputs.get("properties").cloned().unwrap_or_else(|| json!({}));
        let payload = json!({ "properties": props });
        let data = hs_fetch(
            ctx,
            cred_str(conn, "apiKey"),
            "PATCH",
            &format!("{BASE}/crm/v3/objects/contacts/{cid}"),
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
        )
        .await?;
        let id = crate::connectors::groups::g2::common::written_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        let updated_at = js_date_to_iso(prop(&data, "updatedAt"), VENDOR, DISPLAY)?;
        Ok(json!({
            "contactId": id,
            "updatedAt": updated_at,
        }))
    })
}

fn run_search_contacts<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10);
        let payload = json!({
            "query": req_str_input(ctx, "query"),
            "limit": limit,
            "filterGroups": [],
            "sorts": [],
            "properties": ["email", "firstname", "lastname", "phone", "company"],
            "after": "0",
        });
        let data = hs_fetch(
            ctx,
            cred_str(conn, "apiKey"),
            "POST",
            &format!("{BASE}/crm/v3/objects/contacts/search"),
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            false,
        )
        .await?;
        let raw_results = match prop(&data, "results") {
            Some(Value::String(s)) => {
                // JS `for (const item of "false")` iterates characters -> `{}` per char.
                let items: Vec<Value> = s.chars().map(|_| json!({})).collect();
                return Ok(json!({
                    "items": items,
                    "total": data.get("total").cloned().unwrap_or(Value::Null),
                }));
            }
            v => crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, v)?,
        };
        let items: Vec<Value> = raw_results
            .iter()
            .map(|item| {
                if item.is_null() {
                    return Value::Null;
                }
                let mut obj = item.as_object().cloned().unwrap_or_default();
                if obj.contains_key("createdAt") {
                    obj.insert("createdAt".to_string(), json!({}));
                }
                if obj.contains_key("updatedAt") {
                    obj.insert("updatedAt".to_string(), json!({}));
                }
                Value::Object(obj)
            })
            .collect();
        Ok(json!({
            "items": items,
            "total": data.get("total").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_create_deal<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let mut props = Map::new();
        props.insert("dealname".to_string(), json!(req_str_input(ctx, "dealName")));
        if let Some(a) = ctx.inputs.get("amount") {
            match a {
                Value::String(s) if !crate::input_schema::js_trim(s).is_empty() => {
                    let dec = crate::connectors::decimal::decimal_text(
                        s,
                        &crate::connectors::decimal::ParseDecimalOptions {
                            vendor: VENDOR,
                            field: "Amount",
                            positive: false,
                            non_negative: false,
                            exact: false,
                        },
                    )?;
                    props.insert("amount".to_string(), json!(dec));
                }
                Value::Number(n) => {
                    props.insert("amount".to_string(), json!(n.to_string()));
                }
                _ => {}
            }
        }
        if let Some(v) = opt_truthy_str(ctx, "pipeline") {
            props.insert("pipeline".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "dealStage") {
            props.insert("dealstage".to_string(), json!(v));
        }
        if let Some(v) = opt_truthy_str(ctx, "closeDate") {
            props.insert("closedate".to_string(), json!(v));
        }
        merge_extra_props(&mut props, ctx);
        let payload = json!({ "properties": Value::Object(props), "associations": [] });
        let data = hs_fetch(
            ctx,
            cred_str(conn, "apiKey"),
            "POST",
            &format!("{BASE}/crm/v3/objects/deals"),
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
        )
        .await?;
        let id = crate::connectors::groups::g2::common::written_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        let created_at = js_date_to_iso(prop(&data, "createdAt"), VENDOR, DISPLAY)?;
        Ok(json!({
            "dealId": id,
            "createdAt": created_at,
        }))
    })
}

fn run_list_companies<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10);
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(after) = opt_truthy_str(ctx, "after") {
            pairs.push(("after", after.to_string()));
        }
        let url = format!("{BASE}/crm/v3/objects/companies?{}", build_query(&pairs));
        let data = hs_fetch(ctx, cred_str(conn, "apiKey"), "GET", &url, None, false).await?;
        let items: Vec<Value> = match prop(&data, "results") {
            Some(Value::String(s)) => vec![json!({}); s.chars().count()],
            _ => {
                let raw_items = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "results"))?;
                // Match @hubspot/api-client ObjectSerializer output where Date fields serialize as `{}` in getPage.
                raw_items
                    .iter()
                    .map(|item| {
                        if item.is_null() {
                            return Value::Null;
                        }
                        let mut obj = item.as_object().cloned().unwrap_or_default();
                        if let Some(Value::Array(arr)) = obj.get("properties").cloned() {
                            let mut m = Map::with_capacity(arr.len());
                            for (i, v) in arr.into_iter().enumerate() {
                                m.insert(i.to_string(), v);
                            }
                            obj.insert("properties".to_string(), Value::Object(m));
                        }
                        if obj.contains_key("createdAt") {
                            obj.insert("createdAt".to_string(), json!({}));
                        }
                        if obj.contains_key("updatedAt") {
                            obj.insert("updatedAt".to_string(), json!({}));
                        }
                        Value::Object(obj)
                    })
                    .collect()
            }
        };
        let next_cursor = prop(&data, "paging")
            .and_then(|p| prop(p, "next"))
            .and_then(|n| prop(n, "after"))
            .cloned()
            .unwrap_or(Value::Null);
        let count = items.len();
        Ok(json!({
            "items": items,
            "count": count,
            "nextCursor": next_cursor,
        }))
    })
}

fn run_add_note<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let mut assocs = Vec::new();
        if let Some(cid) = opt_truthy_str(ctx, "associatedContactId") {
            assocs.push(json!({
                "to": { "id": cid },
                "types": [{ "associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 202 }],
            }));
        }
        if let Some(did) = opt_truthy_str(ctx, "associatedDealId") {
            assocs.push(json!({
                "to": { "id": did },
                "types": [{ "associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 214 }],
            }));
        }
        let payload = json!({
            "properties": {
                "hs_note_body": req_str_input(ctx, "body"),
                "hs_timestamp": ctx.now_ms().to_string(),
            },
            "associations": assocs,
        });
        let data = hs_fetch(
            ctx,
            cred_str(conn, "apiKey"),
            "POST",
            &format!("{BASE}/crm/v3/objects/notes"),
            Some(Bytes::from(serde_json::to_vec(&payload).unwrap())),
            true,
        )
        .await?;
        let id = crate::connectors::groups::g2::common::written_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        let created_at = js_date_to_iso(prop(&data, "createdAt"), VENDOR, DISPLAY)?;
        Ok(json!({
            "noteId": id,
            "createdAt": created_at,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("hubspot.hubspot_api_request", 1, run_api_request),
        action_entry("hubspot.hubspot_add_note", 1, RepeatSafety::Unsafe, run_add_note),
        action_entry("hubspot.hubspot_create_contact", 1, RepeatSafety::Unsafe, run_create_contact),
        action_entry("hubspot.hubspot_create_deal", 2, RepeatSafety::Unsafe, run_create_deal),
        action_entry("hubspot.hubspot_list_companies", 1, RepeatSafety::ReadOnly, run_list_companies),
        action_entry("hubspot.hubspot_search_contacts", 1, RepeatSafety::ReadOnly, run_search_contacts),
        action_entry("hubspot.hubspot_update_contact", 1, RepeatSafety::Idempotent, run_update_contact),
    ]
}
