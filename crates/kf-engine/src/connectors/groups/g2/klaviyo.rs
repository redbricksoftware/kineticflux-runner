//! Klaviyo G2 actions (5 steps).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "klaviyo";
const BASE_URL: &str = "https://a.klaviyo.com/api";
const REVISION: &str = "2024-10-15";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![(
            "Authorization".to_string(),
            format!("Klaviyo-API-Key {}", cred_str(conn, "apiKey")),
        )],
        Vec::new(),
    ))
}

static KLAVIYO_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Klaviyo API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json"), ("revision", REVISION)],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"pk_[A-Za-z0-9_-]+").unwrap())
        .replace_all(s, "[redacted-klaviyo-key]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"(?i)Klaviyo-API-Key:\s*[^\s,]+").unwrap())
        .replace_all(&s1, "Klaviyo-API-Key: [redacted]");
    RE3.get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)Klaviyo-API-Key\s+\S+").unwrap())
        .replace_all(&s2, "${1}Klaviyo-API-Key [redacted]")
        .into_owned()
}

fn extract_error_msg(json: Option<&Value>, status: u16) -> String {
    if let Some(j) = json {
        if let Some(first) = prop(j, "errors").and_then(Value::as_array).and_then(|a| a.first()) {
            if let Some(d) = prop(first, "detail").and_then(Value::as_str) {
                return d.to_string();
            }
            if let Some(t) = prop(first, "title").and_then(Value::as_str) {
                return t.to_string();
            }
        }
        if let Some(d) = prop(j, "detail").and_then(Value::as_str) {
            return d.to_string();
        }
    }
    format!("Klaviyo API error: HTTP {status}")
}

async fn klaviyo_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes_unsafe: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let api_key = cred_str(conn, "apiKey");
    if api_key.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Klaviyo API key is required.",
        ));
    }
    let auth = [ConnectorAuth::prefixed_authorization(
        "Klaviyo-API-Key",
        api_key,
    )];
    let reply = fetch_raw(
        VENDOR,
        ctx,
        BASE_URL,
        method,
        path,
        &auth,
        &[("revision", REVISION)],
        body,
        TIMEOUT_MS,
        writes_unsafe,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = extract_error_msg(reply.json.as_ref(), reply.status);
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Klaviyo", method != "GET", reply.raw_body.is_empty())
    })
}

fn map_profile(data_obj: Option<&Value>) -> (String, String, String, String, String) {
    let attrs = data_obj.and_then(|d| prop(d, "attributes"));
    (
        str_val(data_obj.and_then(|d| prop(d, "id")), ""),
        str_val(attrs.and_then(|a| prop(a, "email")), ""),
        str_val(attrs.and_then(|a| prop(a, "first_name")), ""),
        str_val(attrs.and_then(|a| prop(a, "last_name")), ""),
        str_val(attrs.and_then(|a| prop(a, "created")), ""),
    )
}

fn run_create_profile<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut attrs = Map::new();
        attrs.insert("email".to_string(), json!(req_str_input(ctx, "email")));
        if let Some(v) = opt_str_input(ctx, "firstName") {
            attrs.insert("first_name".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "lastName") {
            attrs.insert("last_name".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "phoneNumber") {
            attrs.insert("phone_number".to_string(), json!(v));
        }
        if let Some(v) = ctx.inputs.get("properties").filter(|v| !v.is_null()) {
            attrs.insert("properties".to_string(), v.clone());
        }
        let body = json!({ "data": { "type": "profile", "attributes": attrs } });
        let data = klaviyo_req(ctx, "POST", "/profiles", Some(&body), true).await?;
        let (id, email, first_name, last_name, created_at) = map_profile(prop(&data, "data"));
        let checked_id = written_id(VENDOR, "Klaviyo", Some(&Value::String(id)))?;
        Ok(json!({
            "id": checked_id,
            "email": email,
            "firstName": first_name,
            "lastName": last_name,
            "createdAt": created_at,
        }))
    })
}

fn run_update_profile<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_id = req_str_input(ctx, "profileId");
        let seg = path_seg(VENDOR, "profileId", raw_id)?;
        let mut attrs = Map::new();
        if let Some(v) = opt_str_input(ctx, "email").filter(|s| !crate::input_schema::js_trim(s).is_empty()) {
            attrs.insert("email".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "firstName").filter(|s| !crate::input_schema::js_trim(s).is_empty()) {
            attrs.insert("first_name".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "lastName").filter(|s| !crate::input_schema::js_trim(s).is_empty()) {
            attrs.insert("last_name".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "phoneNumber").filter(|s| !crate::input_schema::js_trim(s).is_empty()) {
            attrs.insert("phone_number".to_string(), json!(v));
        }
        if let Some(v) = ctx.inputs.get("properties").filter(|v| !v.is_null()) {
            attrs.insert("properties".to_string(), v.clone());
        }
        let body = json!({
            "data": {
                "type": "profile",
                "id": raw_id,
                "attributes": attrs,
            }
        });
        let data = klaviyo_req(ctx, "PATCH", &format!("/profiles/{seg}"), Some(&body), false).await?;
        let (id, email, first_name, last_name, _created_at) = map_profile(prop(&data, "data"));
        let checked_id = written_id(VENDOR, "Klaviyo", Some(&Value::String(id)))?;
        Ok(json!({
            "id": checked_id,
            "email": email,
            "firstName": first_name,
            "lastName": last_name,
        }))
    })
}

fn run_list_profiles<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(20);
        let mut pairs = vec![("page[size]", page_size.to_string())];
        if let Some(f) = opt_str_input(ctx, "filter").filter(|s| !s.is_empty()) {
            pairs.push(("filter", f.to_string()));
        }
        let qs = build_query(&pairs);
        let data = klaviyo_req(ctx, "GET", &format!("/profiles?{qs}"), None, false).await?;
        let items = list_in(VENDOR, "Klaviyo", prop(&data, "data"))?;
        let profiles: Vec<Value> = items
            .iter()
            .map(|item| {
                let (id, email, first_name, last_name, created_at) = map_profile(Some(item));
                json!({
                    "id": id,
                    "email": email,
                    "firstName": first_name,
                    "lastName": last_name,
                    "createdAt": created_at,
                })
            })
            .collect();
        let count = profiles.len();
        Ok(json!({ "profiles": profiles, "count": count }))
    })
}

fn run_list_segments<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let wanted = opt_i64_input(ctx, "pageSize").unwrap_or(20).max(0) as usize;
        let mut items: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let path = match &cursor {
                None => "/segments".to_string(),
                Some(c) => {
                    let qs = build_query(&[("page[cursor]", c.clone())]);
                    format!("/segments?{qs}")
                }
            };
            let data = klaviyo_req(ctx, "GET", &path, None, false).await?;
            let page = list_in(VENDOR, "Klaviyo", prop(&data, "data"))?;
            let page_len = page.len();
            items.extend_from_slice(page);
            let next_url = str_val(prop(&data, "links").and_then(|l| prop(l, "next")), "");
            cursor = if page_len > 0 {
                url::Url::parse(&next_url).ok().and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == "page[cursor]")
                        .map(|(_, v)| v.into_owned())
                })
            } else {
                None
            };
            if cursor.is_none() || items.len() >= wanted {
                break;
            }
        }
        items.truncate(wanted);
        let segments: Vec<Value> = items
            .iter()
            .map(|item| {
                let attrs = prop(item, "attributes");
                json!({
                    "id": str_val(prop(item, "id"), ""),
                    "name": str_val(attrs.and_then(|a| prop(a, "name")), ""),
                    "createdAt": str_val(attrs.and_then(|a| prop(a, "created")), ""),
                    "updatedAt": str_val(attrs.and_then(|a| prop(a, "updated")), ""),
                })
            })
            .collect();
        let count = segments.len();
        Ok(json!({ "segments": segments, "count": count }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&KLAVIYO_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("klaviyo.klaviyo_api_request", 1, run_api_request),
        action_entry("klaviyo.klaviyo_create_profile", 1, RepeatSafety::Unsafe, run_create_profile),
        action_entry("klaviyo.klaviyo_list_profiles", 1, RepeatSafety::ReadOnly, run_list_profiles),
        action_entry("klaviyo.klaviyo_list_segments", 2, RepeatSafety::ReadOnly, run_list_segments),
        action_entry("klaviyo.klaviyo_update_profile", 2, RepeatSafety::Idempotent, run_update_profile),
    ]
}
