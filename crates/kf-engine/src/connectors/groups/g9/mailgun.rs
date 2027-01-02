//! Group G9: Mailgun (4 actions).

use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_i64_input, opt_truthy_str,
    path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{basic_auth, basic_auth_header, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "mailgun";
const NAME: &str = "Mailgun";

fn redact(s: &str) -> String {
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_KEY
        .get_or_init(|| Regex::new(r"key-[A-Za-z0-9]+").unwrap())
        .replace_all(s, "[redacted-mailgun-key]");
    let s2 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(&s1, "Basic [REDACTED]");
    RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]")
        .into_owned()
}

fn base_url(region: &str) -> Result<&'static str, ConnectorError> {
    let r = if region.is_empty() { "us" } else { region };
    match r {
        "us" => Ok("https://api.mailgun.net/v3"),
        "eu" => Ok("https://api.eu.mailgun.net/v3"),
        _ => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            r#"The region of this Mailgun connection must be "us" or "eu"."#,
        )),
    }
}

async fn mg_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    raw_body: Option<Bytes>,
    writes: bool,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base = base_url(cred_str(conn, "region"))?;
    let auth = [basic_auth("api", cred_str(conn, "apiKey"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{base}{path}"),
        method,
        &auth,
        extra_headers,
        Some("application/json"),
        None,
        raw_body,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await
    .map_err(|mut e| {
        if let Some(r) = retryable_ov {
            e.retryable = r;
        }
        e.message = redact(&e.message);
        e
    })?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Mailgun API error: HTTP {}", reply.status));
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
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = base_url(cred_str(conn, "region"))?;
        let hdr = basic_auth_header("api", cred_str(conn, "apiKey"));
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

fn run_send_email<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dom = path_seg(VENDOR, "domain", req_str_input(ctx, "domain"))?;
        let mut pairs = vec![
            ("from", req_str_input(ctx, "from").to_string()),
            ("to", req_str_input(ctx, "to").to_string()),
            ("subject", req_str_input(ctx, "subject").to_string()),
        ];
        if let Some(t) = opt_truthy_str(ctx, "text") {
            pairs.push(("text", t.to_string()));
        }
        if let Some(h) = opt_truthy_str(ctx, "html") {
            pairs.push(("html", h.to_string()));
        }
        let body = build_query(&pairs);
        let data = mg_req(
            ctx,
            "POST",
            &format!("/{dom}/messages"),
            &[("content-type", "application/x-www-form-urlencoded")],
            Some(Bytes::from(body)),
            true,
            Some(false),
        )
        .await?;
        let id_str = js_str(prop(&data, "id"));
        let id = written_id(VENDOR, NAME, Some(&Value::String(id_str)))?;
        Ok(json!({
            "id": id,
            "message": js_str(prop(&data, "message")),
        }))
    })
}

fn run_list_domains<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(10);
        let skip = opt_i64_input(ctx, "skip").unwrap_or(0);
        let qs = build_query(&[("limit", limit.to_string()), ("skip", skip.to_string())]);
        let data = mg_req(ctx, "GET", &format!("/domains?{qs}"), &[], None, false, None).await?;
        let domains: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "items"))?
            .iter()
            .map(|d| {
                json!({
                    "name": js_str(prop(d, "name")),
                    "state": js_str(prop(d, "state")),
                    "type": js_str(prop(d, "type")),
                    "createdAt": js_str(prop(d, "created_at")),
                })
            })
            .collect();
        let count_def = domains.len() as f64;
        Ok(json!({
            "domains": domains,
            "totalCount": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(&data, "total_count"), count_def)),
        }))
    })
}

fn run_list_events<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let dom = path_seg(VENDOR, "domain", req_str_input(ctx, "domain"))?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(ev) = opt_truthy_str(ctx, "event") {
            if ev == "bounced" {
                pairs.push(("event", "failed".to_string()));
                pairs.push(("severity", "permanent".to_string()));
            } else {
                pairs.push(("event", ev.to_string()));
            }
        }
        let qs = build_query(&pairs);
        let data = mg_req(ctx, "GET", &format!("/{dom}/events?{qs}"), &[], None, false, None).await?;
        let events: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "items"))?
            .iter()
            .map(|e| {
                json!({
                    "id": js_str(prop(e, "id")),
                    "event": js_str(prop(e, "event")),
                    "timestamp": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(e, "timestamp"), 0.0)),
                    "recipient": js_str(prop(e, "recipient").or_else(|| prop(e, "envelope").and_then(|env| prop(env, "targets")))),
                    "subject": js_str(prop(e, "message").and_then(|m| prop(m, "headers")).and_then(|h| prop(h, "subject"))),
                })
            })
            .collect();
        let count = events.len();
        Ok(json!({ "events": events, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("mailgun.mailgun_api_request", 1, run_api_request),
        action_entry("mailgun.mailgun_send_email", 1, RepeatSafety::Unsafe, run_send_email),
        action_entry("mailgun.mailgun_list_domains", 1, RepeatSafety::ReadOnly, run_list_domains),
        action_entry("mailgun.mailgun_list_events", 2, RepeatSafety::ReadOnly, run_list_events),
    ]
}
