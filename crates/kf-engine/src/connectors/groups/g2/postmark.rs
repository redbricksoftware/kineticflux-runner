//! Postmark G2 actions (4 steps).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, list_in, opt_i64_input,
    opt_str_input, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "postmark";
const BASE_URL: &str = "https://api.postmarkapp.com";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![(
            "X-Postmark-Server-Token".to_string(),
            cred_str(conn, "serverToken").to_string(),
        )],
        Vec::new(),
    ))
}

static POSTMARK_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Postmark API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(X-Postmark-Server-Token\s*:\s*)\S+").unwrap())
        .replace_all(s, "${1}[REDACTED]")
        .into_owned()
}

async fn pm_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes_unsafe: bool,
    retryable_override: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header(
        "X-Postmark-Server-Token",
        cred_str(conn, "serverToken").to_string(),
    )];
    let reply = fetch_raw(
        VENDOR,
        ctx,
        BASE_URL,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        writes_unsafe,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "Message"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Postmark API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            retryable_override,
            Some(redact),
        ));
    }
    if reply.status == 204 {
        return Err(unreadable_answer(VENDOR, "Postmark", method != "GET", false));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Postmark", method != "GET", reply.raw_body.is_empty())
    })
}

fn val_or_null(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(x) if !x.is_null() => x.clone(),
        _ => Value::Null,
    }
}

fn run_get_delivery_stats<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let result = pm_req(ctx, "GET", "/deliverystats", None, false, None).await?;
        let raw_bounces = list_in(VENDOR, "Postmark", prop(&result, "Bounces"))?;
        let mut all_count: Option<Value> = None;
        let mut sum_i64: f64 = 0.0;
        let mut bounces = Vec::with_capacity(raw_bounces.len());
        for b in raw_bounces {
            if b.is_null() {
                return Err(unreadable_answer(VENDOR, "Postmark", false, false));
            }
            let ty = val_or_null(b, "Type");
            let name = val_or_null(b, "Name");
            let count = val_or_null(b, "Count");
            if ty.is_null() && name.as_str() == Some("All") && !count.is_null() {
                all_count = Some(count.clone());
            }
            if let Some(n) = count.as_f64() {
                sum_i64 += n;
            }
            bounces.push(json!({ "type": ty, "name": name, "count": count }));
        }
        let total_bounced = all_count.unwrap_or_else(|| {
            crate::connectors::groups::g6a::common::f64_to_json(sum_i64)
        });
        Ok(json!({
            "inactiveMails": val_or_null(&result, "InactiveMails"),
            "bounces": bounces,
            "sent": Value::Null,
            "bounced": total_bounced,
        }))
    })
}

fn run_list_templates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let count = opt_i64_input(ctx, "count").unwrap_or(50);
        let offset = opt_i64_input(ctx, "offset").unwrap_or(0);
        let qs = build_query(&[("count", count.to_string()), ("offset", offset.to_string())]);
        let result = pm_req(ctx, "GET", &format!("/templates?{qs}"), None, false, None).await?;
        let raw_templates = list_in(VENDOR, "Postmark", prop(&result, "Templates"))?;
        let mut templates = Vec::with_capacity(raw_templates.len());
        for t in raw_templates {
            if t.is_null() {
                return Err(unreadable_answer(VENDOR, "Postmark", false, false));
            }
            templates.push(json!({
                "templateId": val_or_null(t, "TemplateId"),
                "name": val_or_null(t, "Name"),
                "subject": val_or_null(t, "Subject"),
                "active": val_or_null(t, "Active"),
            }));
        }
        let total_count = prop(&result, "TotalCount")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(0));
        Ok(json!({ "templates": templates, "totalCount": total_count }))
    })
}

fn run_send_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("From".to_string(), json!(req_str_input(ctx, "from")));
        body.insert("To".to_string(), json!(req_str_input(ctx, "to")));
        body.insert("Subject".to_string(), json!(req_str_input(ctx, "subject")));
        if let Some(t) = opt_str_input(ctx, "textBody") {
            body.insert("TextBody".to_string(), json!(t));
        }
        if let Some(h) = opt_str_input(ctx, "htmlBody") {
            body.insert("HtmlBody".to_string(), json!(h));
        }
        let body_val = Value::Object(body);
        let result = pm_req(ctx, "POST", "/email", Some(&body_val), true, Some(false)).await?;
        let msg_id = written_id(VENDOR, "Postmark", prop(&result, "MessageID"))?;
        Ok(json!({
            "messageId": msg_id,
            "to": val_or_null(&result, "To"),
            "submittedAt": val_or_null(&result, "SubmittedAt"),
            "errorCode": val_or_null(&result, "ErrorCode"),
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&POSTMARK_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("postmark.postmark_api_request", 1, run_api_request),
        action_entry("postmark.postmark_get_delivery_stats", 2, RepeatSafety::ReadOnly, run_get_delivery_stats),
        action_entry("postmark.postmark_list_templates", 1, RepeatSafety::ReadOnly, run_list_templates),
        action_entry("postmark.postmark_send_email", 1, RepeatSafety::Unsafe, run_send_email),
    ]
}
