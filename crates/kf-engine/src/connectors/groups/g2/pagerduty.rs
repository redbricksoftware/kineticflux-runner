//! PagerDuty G2 actions (5 steps).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_record, num_val, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "pagerduty";
const BASE_URL: &str = "https://api.pagerduty.com";
const ACCEPT: &str = "application/vnd.pagerduty+json;version=2";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![(
            "Authorization".to_string(),
            format!("Token token={}", cred_str(conn, "apiKey")),
        )],
        Vec::new(),
    ))
}

static PAGERDUTY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "PagerDuty API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", ACCEPT)],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Token\s+token=\S+").unwrap())
        .replace_all(s, "Token token=[REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE3
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE4.get_or_init(|| Regex::new(r#""apiKey"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""apiKey": "[REDACTED]""#)
        .into_owned()
}

fn assert_single_line_header(value: &str, field_name: &str) -> Result<(), ConnectorError> {
    if value.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Header field {field_name} contains CR/LF — potential header injection attempt"),
        ));
    }
    Ok(())
}

fn extract_error_msg(json: Option<&Value>, status: u16) -> String {
    if let Some(j) = json {
        if let Some(m) = prop(j, "error")
            .and_then(|e| prop(e, "message"))
            .and_then(Value::as_str)
        {
            return m.to_string();
        }
        if let Some(m) = prop(j, "message").and_then(Value::as_str) {
            return m.to_string();
        }
    }
    format!("PagerDuty API error: HTTP {status}")
}

async fn pd_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    extra_headers: &[(&str, &str)],
    writes_unsafe: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::prefixed_authorization(
        "Token",
        &format!("token={}", cred_str(conn, "apiKey")),
    )];
    let mut headers = vec![("Accept", ACCEPT)];
    headers.extend_from_slice(extra_headers);
    let reply = fetch_raw(
        VENDOR,
        ctx,
        BASE_URL,
        method,
        path,
        &auth,
        &headers,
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
        unreadable_answer(VENDOR, "PagerDuty", method != "GET", reply.raw_body.is_empty())
    })
}

fn map_incident(val: &Value) -> Value {
    let i = as_record(val);
    let svc = i.get("service").map(as_record);
    json!({
        "id": str_val(i.get("id"), ""),
        "title": str_val(i.get("title"), ""),
        "status": str_val(i.get("status"), ""),
        "urgency": str_val(i.get("urgency"), ""),
        "createdAt": str_val(i.get("created_at"), ""),
        "updatedAt": str_val(i.get("updated_at"), ""),
        "htmlUrl": str_val(i.get("html_url"), ""),
        "serviceId": str_val(svc.and_then(|s| s.get("id")), ""),
        "serviceName": str_val(svc.and_then(|s| s.get("summary")), ""),
    })
}

fn is_truthy(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn run_create_incident<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let from_email = req_str_input(ctx, "fromEmail");
        assert_single_line_header(from_email, "fromEmail")?;
        let mut inc = Map::new();
        inc.insert("type".to_string(), json!("incident"));
        inc.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        inc.insert(
            "service".to_string(),
            json!({ "id": req_str_input(ctx, "serviceId"), "type": "service_reference" }),
        );
        if let Some(u) = opt_str_input(ctx, "urgency").filter(|s| !s.is_empty()) {
            inc.insert("urgency".to_string(), json!(u));
        }
        if let Some(d) = opt_str_input(ctx, "details").filter(|s| !s.is_empty()) {
            inc.insert("body".to_string(), json!({ "type": "incident_body", "details": d }));
        }
        let body = json!({ "incident": inc });
        let data = pd_req(ctx, "POST", "/incidents", Some(&body), &[("From", from_email)], true).await?;
        let mapped = map_incident(prop(&data, "incident").unwrap_or(&data));
        written_id(VENDOR, "PagerDuty", prop(&mapped, "id"))?;
        Ok(mapped)
    })
}

fn run_get_incident<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let id = path_seg(VENDOR, "incidentId", req_str_input(ctx, "incidentId"))?;
        let data = pd_req(ctx, "GET", &format!("/incidents/{id}"), None, &[], false).await?;
        let mapped = map_incident(prop(&data, "incident").unwrap_or(&data));
        found_id(VENDOR, "PagerDuty", prop(&mapped, "id"))?;
        Ok(mapped)
    })
}

fn run_list_incidents<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let qs = build_query(&[
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
            ("total", "true".to_string()),
            ("sort_by", "created_at:desc".to_string()),
        ]);
        let data = pd_req(ctx, "GET", &format!("/incidents?{qs}"), None, &[], false).await?;
        let items = list_in(VENDOR, "PagerDuty", prop(&data, "incidents"))?;
        let incidents: Vec<Value> = items
            .iter()
            .map(|value| {
                let i = as_record(value);
                let svc = i.get("service").map(as_record);
                json!({
                    "id": str_val(i.get("id"), ""),
                    "title": str_val(i.get("title"), ""),
                    "status": str_val(i.get("status"), ""),
                    "urgency": str_val(i.get("urgency"), ""),
                    "createdAt": str_val(i.get("created_at"), ""),
                    "serviceId": str_val(svc.and_then(|s| s.get("id")), ""),
                    "serviceName": str_val(svc.and_then(|s| s.get("summary")), ""),
                })
            })
            .collect();
        let total = num_val(prop(&data, "total"), incidents.len() as f64);
        let total_val = if total.fract() == 0.0 && total >= 0.0 && total <= (i64::MAX as f64) {
            json!(total as i64)
        } else {
            json!(total)
        };
        Ok(json!({
            "incidents": incidents,
            "total": total_val,
            "more": is_truthy(prop(&data, "more")),
        }))
    })
}

fn run_list_services<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let qs = build_query(&[
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
            ("total", "true".to_string()),
        ]);
        let data = pd_req(ctx, "GET", &format!("/services?{qs}"), None, &[], false).await?;
        let items = list_in(VENDOR, "PagerDuty", prop(&data, "services"))?;
        let services: Vec<Value> = items
            .iter()
            .map(|value| {
                let s = as_record(value);
                json!({
                    "id": str_val(s.get("id"), ""),
                    "name": str_val(s.get("name"), ""),
                    "status": str_val(s.get("status"), ""),
                    "description": str_val(s.get("description"), ""),
                    "createdAt": str_val(s.get("created_at"), ""),
                    "htmlUrl": str_val(s.get("html_url"), ""),
                })
            })
            .collect();
        let total = num_val(prop(&data, "total"), services.len() as f64);
        let total_val = if total.fract() == 0.0 && total >= 0.0 && total <= (i64::MAX as f64) {
            json!(total as i64)
        } else {
            json!(total)
        };
        Ok(json!({
            "services": services,
            "total": total_val,
            "more": is_truthy(prop(&data, "more")),
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&PAGERDUTY_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("pagerduty.pagerduty_api_request", 1, run_api_request),
        action_entry("pagerduty.pagerduty_create_incident", 1, RepeatSafety::Unsafe, run_create_incident),
        action_entry("pagerduty.pagerduty_get_incident", 1, RepeatSafety::ReadOnly, run_get_incident),
        action_entry("pagerduty.pagerduty_list_incidents", 2, RepeatSafety::ReadOnly, run_list_incidents),
        action_entry("pagerduty.pagerduty_list_services", 2, RepeatSafety::ReadOnly, run_list_services),
    ]
}
