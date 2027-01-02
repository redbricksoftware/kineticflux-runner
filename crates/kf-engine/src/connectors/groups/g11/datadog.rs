//! Group G11: Datadog (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::list_in_owned;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, opt_i64_input, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "datadog";
const NAME: &str = "Datadog";

const ALLOWED_SITES: &[&str] = &[
    "datadoghq.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "datadoghq.eu",
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "uk1.datadoghq.com",
    "ddog-gov.com",
    "us2.ddog-gov.com",
];

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)DD-API-KEY:\s*[^\s,]+").unwrap())
        .replace_all(s, "DD-API-KEY: [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)DD-APPLICATION-KEY:\s*[^\s,]+").unwrap())
        .replace_all(&s1, "DD-APPLICATION-KEY: [REDACTED]")
        .into_owned()
}

pub fn dd_base(site: &str) -> Result<String, ConnectorError> {
    let low = site.to_ascii_lowercase();
    if !ALLOWED_SITES.contains(&low.as_str()) {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Invalid site: {} is not a recognised Datadog site. Allowed values: {}.",
                serde_json::to_string(site).unwrap_or_else(|_| format!("{site:?}")),
                ALLOWED_SITES.join(", ")
            ),
        ));
    }
    Ok(format!("https://api.{low}"))
}

fn tag_list_from_input(ctx: &ConnectorContext<'_>) -> Vec<String> {
    match ctx.inputs.get("tagList") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => crate::input_schema::parse_text_list(s),
        _ => Vec::new(),
    }
}

async fn dd_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = dd_base(cred_str(conn, "site"))?;
    let auth = [
        ConnectorAuth::header("DD-API-KEY", cred_str(conn, "apiKey")),
        ConnectorAuth::header("DD-APPLICATION-KEY", cred_str(conn, "appKey")),
    ];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        None,
        writes && retryable_ov != Some(true),
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            if e.code == "CONNECTOR_NETWORK_ERROR" {
                e.retryable = r;
            }
        }
        e
    })?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Datadog API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            retryable_ov,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = dd_base(cred_str(conn, "site"))?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            &base,
            &[("Accept", "application/json")],
            None,
            vec![
                ("DD-API-KEY".to_string(), cred_str(conn, "apiKey").to_string()),
                ("DD-APPLICATION-KEY".to_string(), cred_str(conn, "appKey").to_string()),
            ],
            Vec::new(),
        )
        .await
    })
}

fn run_create_event<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        body.insert("text".to_string(), json!(req_str_input(ctx, "text")));
        body.insert(
            "alert_type".to_string(),
            json!(ctx.inputs.get("alertType").and_then(Value::as_str).unwrap_or("info")),
        );
        body.insert(
            "priority".to_string(),
            json!(ctx.inputs.get("priority").and_then(Value::as_str).unwrap_or("normal")),
        );
        let tags = tag_list_from_input(ctx);
        if !tags.is_empty() {
            body.insert("tags".to_string(), json!(tags));
        }
        let data = dd_req(ctx, "POST", "/api/v1/events", Some(&Value::Object(body)), true, Some(false)).await?;
        let event = prop(&data, "event");
        let id_raw = event
            .and_then(|e| prop(e, "id_str").filter(|v| !v.is_null()).or_else(|| prop(e, "id")));
        let id_str = str_val(id_raw, "");
        written_id(VENDOR, NAME, Some(&Value::String(id_str.clone())))?;
        let status = match prop(&data, "status").filter(|v| !v.is_null()) {
            Some(v) => str_val(Some(v), ""),
            None => "ok".to_string(),
        };
        Ok(json!({
            "id": f64_to_json(num_val(event.and_then(|e| prop(e, "id")), 0.0)),
            "idStr": id_str,
            "url": str_val(event.and_then(|e| prop(e, "url")), ""),
            "status": status,
        }))
    })
}

fn run_list_monitors<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(0);
        let page_size = opt_i64_input(ctx, "pageSize").unwrap_or(20);
        let mut params = vec![
            ("page", page.to_string()),
            ("page_size", page_size.to_string()),
        ];
        if let Some(name) = ctx.inputs.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("name", name.to_string()));
        }
        if let Some(tags) = ctx.inputs.get("tags").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            params.push(("monitor_tags", tags.to_string()));
        }
        let data = dd_req(
            ctx,
            "GET",
            &format!("/api/v1/monitor?{}", build_query(&params)),
            None,
            false,
            None,
        )
        .await?;
        let monitors: Vec<Value> = list_in_owned(VENDOR, NAME, Some(&data))?
            .into_iter()
            .map(|m| {
                let status_v = prop(&m, "overall_state")
                    .filter(|v| !v.is_null())
                    .or_else(|| prop(&m, "status"));
                let tags: Vec<Value> = prop(&m, "tags")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(|t| json!(str_val(Some(t), ""))).collect())
                    .unwrap_or_default();
                json!({
                    "id": f64_to_json(num_val(prop(&m, "id"), 0.0)),
                    "name": str_val(prop(&m, "name"), ""),
                    "type": str_val(prop(&m, "type"), ""),
                    "status": str_val(status_v, ""),
                    "message": str_val(prop(&m, "message"), ""),
                    "tags": tags,
                })
            })
            .collect();
        let count = monitors.len();
        Ok(json!({ "monitors": monitors, "count": count }))
    })
}

fn run_post_metric<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let type_name = ctx.inputs.get("type").and_then(Value::as_str).unwrap_or("gauge");
        let type_code = match type_name {
            "count" => 1,
            "rate" => 2,
            _ => 3,
        };
        let points: Vec<Value> = ctx
            .inputs
            .get("points")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|p| {
                        json!({
                            "timestamp": p.get("timestamp").cloned().unwrap_or(json!(0)),
                            "value": p.get("value").cloned().unwrap_or(json!(0)),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut series_obj = Map::new();
        series_obj.insert("metric".to_string(), json!(req_str_input(ctx, "metric")));
        series_obj.insert("type".to_string(), json!(type_code));
        series_obj.insert("points".to_string(), Value::Array(points));
        let tags = tag_list_from_input(ctx);
        if !tags.is_empty() {
            series_obj.insert("tags".to_string(), json!(tags));
        }
        let body = json!({ "series": [Value::Object(series_obj)] });
        let data = dd_req(ctx, "POST", "/api/v2/series", Some(&body), true, Some(false)).await?;
        let Some(errors) = prop(&data, "errors").and_then(Value::as_array) else {
            return Err(unreadable_answer(VENDOR, NAME, true, false));
        };
        let accepted = errors.is_empty();
        let status_raw = prop(&data, "status")
            .filter(|v| !v.is_null())
            .or_else(|| {
                prop(&data, "payload")
                    .and_then(|p| prop(p, "status"))
                    .filter(|v| !v.is_null())
            });
        let status = match status_raw {
            Some(v) => str_val(Some(v), ""),
            None => if accepted { "ok" } else { "error" }.to_string(),
        };
        Ok(json!({ "status": status, "accepted": accepted }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("datadog.datadog_api_request", 1, run_api_request),
        action_entry("datadog.datadog_create_event", 3, RepeatSafety::Unsafe, run_create_event),
        action_entry("datadog.datadog_list_monitors", 1, RepeatSafety::ReadOnly, run_list_monitors),
        action_entry("datadog.datadog_post_metric", 2, RepeatSafety::Unsafe, run_post_metric),
    ]
}
