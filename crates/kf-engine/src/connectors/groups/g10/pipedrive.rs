//! Group G10: Pipedrive (7 actions).

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::decimal::{parse_decimal_input, ParseDecimalOptions};
use crate::connectors::groups::g10::common::{
    non_blank_str_input, path_seg_js, val_to_seg_str,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    assert_no_dot_segments, fetch_g8, g8_passthrough, make_err, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{assert_connector_subdomain, retry_after_header_or_date};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "pipedrive";
const NAME: &str = "Pipedrive";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)api_token=[^&\s]+").unwrap())
        .replace_all(s, "api_token=[REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"(?i)x-api-token[:=]\s*[^\s,;]+").unwrap())
        .replace_all(&s1, "x-api-token: [REDACTED]");
    RE3.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s2, "Bearer [REDACTED]")
        .into_owned()
}

fn typed_base(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    if let Some(d) = ctx.inputs.get("domain").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let sub = assert_connector_subdomain(d, "domain")?;
        Ok(format!("https://{sub}.pipedrive.com/api/v2"))
    } else {
        Ok("https://api.pipedrive.com/api/v2".to_string())
    }
}

async fn pd_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(Value, Value), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let api_token = cred_str(conn, "apiKey");
    if api_token.is_empty() {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            "Pipedrive apiToken is required",
        ));
    }
    assert_no_dot_segments(VENDOR, path)?;
    let url = format!("{}{path}", typed_base(ctx)?);
    let writes = method != "GET";
    let auth = [ConnectorAuth::header("x-api-token", api_token)];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await
    .map_err(|mut e| {
        if e.status.is_none() && e.code == "CONNECTOR_NETWORK_ERROR" {
            e.code = "CONNECTOR_API_ERROR".to_string();
            e.retryable = false;
            e.message = format!("pipedrive_request_error: {}", redact(&e.message));
        }
        e
    })?;
    if reply.status >= 400 {
        let vendor_err = reply
            .json
            .as_ref()
            .and_then(|d| prop(d, "error"))
            .map(|e| match e {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let prefix: String = reply.text.chars().take(200).collect();
                if prefix.is_empty() {
                    format!("HTTP {}", reply.status)
                } else {
                    prefix
                }
            });
        let safe = redact(&vendor_err);
        let msg = format!("pipedrive_{}: {safe}", reply.status);
        let err = match reply.status {
            401 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, msg, Some(401), false, None),
            429 => make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                msg,
                Some(429),
                true,
                retry_after_header_or_date(reply.headers.get("retry-after").map(String::as_str), ctx.now_ms()),
            ),
            s => make_err("CONNECTOR_API_ERROR", VENDOR, msg, Some(s), false, None),
        };
        return Err(err);
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let data = reply.json.as_ref().and_then(|j| prop(j, "data")).cloned();
    match data {
        None => Err(unreadable_answer(VENDOR, NAME, writes, empty)),
        Some(Value::Null) if writes => Err(unreadable_answer(VENDOR, NAME, true, empty)),
        Some(d) => Ok((d, reply.json.unwrap_or(Value::Null))),
    }
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let host_key = match non_blank_str_input(ctx, "apiHost").map(crate::input_schema::js_trim) {
            None => "v1",
            Some(s) => s,
        };
        let is_v2 = match host_key {
            "v1" => false,
            "v2" => true,
            other => {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "Unknown API host {}. Choose one of: v1, v2.",
                        crate::hash::format_js_string(other)
                    ),
                ));
            }
        };
        let base = if let Some(d) = conn.creds.get("domain").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let sub = assert_connector_subdomain(d, "domain")?;
            format!("https://{sub}.pipedrive.com/api/{}", if is_v2 { "v2" } else { "v1" })
        } else if is_v2 {
            "https://api.pipedrive.com/api/v2".to_string()
        } else {
            "https://api.pipedrive.com/v1".to_string()
        };
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![("x-api-token".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_add_activity<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("subject".to_string(), json!(req_str_input(ctx, "subject")));
        body.insert(
            "type".to_string(),
            json!(ctx.inputs.get("type").and_then(Value::as_str).unwrap_or("task")),
        );
        if let Some(v) = ctx.inputs.get("dueDate").and_then(Value::as_str) {
            body.insert("due_date".to_string(), json!(v));
        }
        if let Some(v) = ctx.inputs.get("dueTime").and_then(Value::as_str) {
            body.insert("due_time".to_string(), json!(v));
        }
        if let Some(v) = ctx.inputs.get("note").and_then(Value::as_str) {
            body.insert("note".to_string(), json!(v));
        }
        if let Some(pid) = ctx.inputs.get("personId").filter(|v| !v.is_null()) {
            body.insert("participants".to_string(), json!([{ "person_id": pid, "primary": true }]));
        }
        if let Some(did) = ctx.inputs.get("dealId").filter(|v| !v.is_null()) {
            body.insert("deal_id".to_string(), did.clone());
        }
        if let Some(oid) = ctx.inputs.get("orgId").filter(|v| !v.is_null()) {
            body.insert("org_id".to_string(), oid.clone());
        }
        let (data, _) = pd_req(ctx, "POST", "/activities", Some(&Value::Object(body))).await?;
        let id = written_id(VENDOR, NAME, prop(&data, "id"))?;
        Ok(json!({ "activityId": id, "data": data }))
    })
}

fn run_create_deal<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        if let Some(v_str) = non_blank_str_input(ctx, "value") {
            let parsed = parse_decimal_input(
                v_str,
                &ParseDecimalOptions {
                    vendor: VENDOR,
                    field: "Value",
                    positive: false,
                    non_negative: false,
                    exact: true,
                },
            )?;
            body.insert("value".to_string(), f64_to_json(parsed));
        }
        if let Some(c) = ctx.inputs.get("currency").and_then(Value::as_str) {
            body.insert("currency".to_string(), json!(c));
        }
        for (in_k, out_k) in [("personId", "person_id"), ("orgId", "org_id"), ("stageId", "stage_id")] {
            if let Some(v) = ctx.inputs.get(in_k).filter(|v| !v.is_null()) {
                body.insert(out_k.to_string(), v.clone());
            }
        }
        let (data, _) = pd_req(ctx, "POST", "/deals", Some(&Value::Object(body))).await?;
        let id = written_id(VENDOR, NAME, prop(&data, "id"))?;
        Ok(json!({ "dealId": id, "data": data }))
    })
}

fn run_create_person<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        if let Some(e) = non_blank_str_input(ctx, "email") {
            body.insert("emails".to_string(), json!([{ "value": e, "primary": true }]));
        }
        if let Some(p) = ctx.inputs.get("phone").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body.insert("phones".to_string(), json!([{ "value": p, "primary": true }]));
        }
        if let Some(oid) = ctx.inputs.get("orgId").filter(|v| !v.is_null()) {
            body.insert("org_id".to_string(), oid.clone());
        }
        let (data, _) = pd_req(ctx, "POST", "/persons", Some(&Value::Object(body))).await?;
        let id = written_id(VENDOR, NAME, prop(&data, "id"))?;
        Ok(json!({ "personId": id, "data": data }))
    })
}

fn run_list_pipelines<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen = HashSet::new();
        loop {
            let path = match &cursor {
                Some(c) => format!("/pipelines?{}", build_query(&[("limit", "500".to_string()), ("cursor", c.clone())])),
                None => "/pipelines?limit=500".to_string(),
            };
            let (data, full) = pd_req(ctx, "GET", &path, None).await?;
            let found = match data {
                Value::Null => Vec::new(),
                Value::Array(a) => a,
                Value::String(s) => s.chars().map(|c| json!(c.to_string())).collect(),
                _ => return Err(unreadable_answer(VENDOR, NAME, false, false)),
            };
            let found_empty = found.is_empty();
            items.extend(found);
            let next = if found_empty {
                None
            } else {
                prop(&full, "additional_data")
                    .and_then(|a| prop(a, "next_cursor"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            };
            let Some(nc) = next else {
                break;
            };
            if !seen.insert(nc.clone()) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Pipedrive named the same page of /pipelines twice, so the list has no end.",
                ));
            }
            cursor = Some(nc);
        }
        let count = items.len();
        Ok(json!({ "items": items, "count": count }))
    })
}

fn run_search_persons<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let term = req_str_input(ctx, "term");
        let fields = ctx.inputs.get("fields").and_then(Value::as_str).unwrap_or("name,email,phone");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10).max(1) as usize;
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen = HashSet::new();
        while items.len() < limit {
            let page_lim = 100.min(limit - items.len());
            let mut params = vec![
                ("term", term.to_string()),
                ("fields", fields.to_string()),
                ("limit", page_lim.to_string()),
            ];
            if let Some(c) = &cursor {
                params.push(("cursor", c.clone()));
            }
            let (data, full) = pd_req(ctx, "GET", &format!("/persons/search?{}", build_query(&params)), None).await?;
            let found = match prop(&data, "items") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(a)) => a.clone(),
                Some(_) => return Err(unreadable_answer(VENDOR, NAME, false, false)),
            };
            let found_empty = found.is_empty();
            let rem = limit - items.len();
            items.extend(found.into_iter().take(rem));
            if items.len() >= limit || found_empty {
                break;
            }
            let next = prop(&full, "additional_data")
                .and_then(|a| prop(a, "next_cursor"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let Some(nc) = next else {
                break;
            };
            if !seen.insert(nc.clone()) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    "Pipedrive named the same page of /persons/search twice, so the list has no end.",
                ));
            }
            cursor = Some(nc);
        }
        let count = items.len();
        Ok(json!({ "items": items, "count": count }))
    })
}

fn run_update_deal<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let updates = ctx.inputs.get("updates").cloned().unwrap_or(json!({}));
        if let Some(map) = updates.as_object() {
            static HEX40: OnceLock<Regex> = OnceLock::new();
            let re = HEX40.get_or_init(|| Regex::new(r"^[0-9a-f]{40}(_|$)").unwrap());
            let mut advice = Vec::new();
            for key in map.keys() {
                if key == "user_id" {
                    advice.push("use owner_id instead of user_id".to_string());
                } else if key == "label" {
                    advice.push("use label_ids instead of label, with a list of numbers".to_string());
                } else if re.is_match(key) {
                    advice.push(format!("put {key} into custom_fields"));
                }
            }
            if !advice.is_empty() {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Pipedrive API v2 names fields differently: {}.", advice.join("; ")),
                ));
            }
        }
        let deal_id_str = val_to_seg_str(ctx.inputs.get("dealId"));
        let did = path_seg_js(VENDOR, "dealId", &deal_id_str)?;
        let (data, _) = pd_req(ctx, "PATCH", &format!("/deals/{did}"), Some(&updates)).await?;
        let id = written_id(VENDOR, NAME, prop(&data, "id"))?;
        Ok(json!({ "dealId": id, "data": data }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("pipedrive.pipedrive_api_request", 3, run_api_request),
        action_entry("pipedrive.pipedrive_add_activity", 3, RepeatSafety::Unsafe, run_add_activity),
        action_entry("pipedrive.pipedrive_create_deal", 4, RepeatSafety::Unsafe, run_create_deal),
        action_entry("pipedrive.pipedrive_create_person", 4, RepeatSafety::Unsafe, run_create_person),
        action_entry("pipedrive.pipedrive_list_pipelines", 3, RepeatSafety::ReadOnly, run_list_pipelines),
        action_entry("pipedrive.pipedrive_search_persons", 3, RepeatSafety::ReadOnly, run_search_persons),
        action_entry("pipedrive.pipedrive_update_deal", 3, RepeatSafety::Idempotent, run_update_deal),
    ]
}
