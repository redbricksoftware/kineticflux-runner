//! Group G3: Confluence (5 actions, all `JIRA_API_TOKEN` HTTP Basic over `*.atlassian.net`).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, build_query, cred_str, opt_i64_input, opt_nonempty_str, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g3::common::{
    basic_auth, dynamic_entry, g3_str, g3_transport_err, missing_found_id,
    missing_written_id, num_or, resolve_g3_conn, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_repeat_safety;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "confluence";
const DISPLAY: &str = "Confluence";
const EXPECTED_AUTH: &[&str] = &["JIRA_API_TOKEN"];

pub fn is_valid_domain(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net$").unwrap()
    })
    .is_match(s)
}

fn redact_token(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]")
        .into_owned()
}

fn strip_hl(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"@@@(?:end)?hl@@@").unwrap())
        .replace_all(s, "")
        .into_owned()
}

fn pt_repeat_safety(inputs: &Value) -> RepeatSafety {
    passthrough_repeat_safety(inputs)
}

fn wrap_http_error(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
    retryable_5xx: bool,
) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let raw_msg = parsed
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let msg = redact_token(&raw_msg);
    let mut err = match status {
        401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            e.retry_after_ms =
                parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            e
        }
        400 | 404 => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        s if s >= 500 => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = retryable_5xx;
            e.repeat_unsafe = !retryable_5xx;
            e
        }
        _ => {
            let mut e = ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg);
            e.retryable = false;
            e
        }
    };
    err.status = Some(status);
    err
}

async fn confluence_fetch(
    ctx: &ConnectorContext<'_>,
    domain: &str,
    email: &str,
    api_token: &str,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
    retryable_5xx: bool,
) -> Result<Value, ConnectorError> {
    let _ = domain;
    let auth = basic_auth(email, api_token);
    let mut hdrs = HashMap::new();
    hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    hdrs.insert("Accept".to_string(), "application/json".to_string());
    let reply = send_g3_http(ctx, method, url, hdrs, body, Some(&auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        return Err(wrap_http_error(
            reply.status,
            &reply.headers,
            &reply.body,
            ctx.now_ms(),
            retryable_5xx,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
    }
    if reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, true));
    }
    serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))
}

fn require_domain<'a>(conn: &'a crate::runtime_services::ResolvedConnectorCreds) -> Result<&'a str, ConnectorError> {
    let domain = cred_str(conn, "domain");
    if !is_valid_domain(domain) {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Invalid Confluence domain \"{domain}\". Must match *.atlassian.net format."),
        ));
    }
    Ok(domain)
}

fn web_url_from(val: &Value, domain: &str) -> String {
    match prop(val, "_links").and_then(|l| prop(l, "webui")).and_then(Value::as_str) {
        Some(webui) => format!("https://{domain}/wiki{webui}"),
        None => String::new(),
    }
}

fn next_cursor_from_links(val: &Value) -> Option<String> {
    let next = prop(val, "_links")?.get("next")?.as_str()?;
    let qs = next.split_once('?')?.1;
    for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
        if k == "cursor" {
            return Some(v.into_owned());
        }
    }
    None
}

fn new_cursor(next: Option<String>, sent: Option<&str>) -> Option<String> {
    let n = next?;
    if n.is_empty() || sent.is_some_and(|s| s == n) {
        return None;
    }
    Some(n)
}

fn map_page(val: &Value, domain: &str) -> Value {
    let body = prop(val, "body");
    let storage = body.and_then(|b| prop(b, "storage"));
    let body_text = storage
        .and_then(|s| prop(s, "value"))
        .or_else(|| body.and_then(|b| prop(b, "value")))
        .map(|v| g3_str(Some(v)))
        .unwrap_or_default();
    let version = prop(val, "version")
        .and_then(|v| prop(v, "number"))
        .map(|n| match n {
            Value::Number(num) => Value::Number(num.clone()),
            Value::String(s) => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|f| {
                    if f.fract() == 0.0 && f.abs() < (i64::MAX as f64) {
                        json!(f as i64)
                    } else {
                        json!(f)
                    }
                })
                .unwrap_or_else(|| json!(1)),
            _ => json!(num_or(Some(n), 1)),
        })
        .unwrap_or_else(|| json!(1));
    json!({
        "pageId": g3_str(prop(val, "id")),
        "title": g3_str(prop(val, "title")),
        "spaceId": g3_str(prop(val, "spaceId")),
        "status": g3_str(prop(val, "status")),
        "body": body_text,
        "version": version,
        "createdAt": g3_str(prop(val, "createdAt")),
        "webUrl": web_url_from(val, domain),
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let domain = require_domain(conn)?;
        let email = cred_str(conn, "email");
        let token = cred_str(conn, "apiToken");
        let raw_path = req_str_input(ctx, "path");
        crate::connectors::passthrough::validate_passthrough_path(raw_path, VENDOR, None)?;
        let selected = match ctx
            .inputs
            .get("apiHost")
            .and_then(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty())
        {
            None | Some("v2") => "/wiki/api/v2",
            Some("v1") => "/wiki/rest/api",
            Some(other) => {
                let escaped = serde_json::to_string(other).unwrap_or_else(|_| format!("\"{other}\""));
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Unknown API host {escaped}. Choose one of: v2, v1."),
                ));
            }
        };
        let base_url = format!("https://{domain}{selected}");
        let auth = basic_auth(email, token);
        crate::connectors::groups::g3::common::run_dynamic_passthrough(
            ctx,
            VENDOR,
            "Confluence API Request",
            &base_url,
            &[("Accept", "application/json")],
            &auth,
        )
        .await
    })
}

fn run_create_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let domain = require_domain(conn)?;
        let mut body = Map::new();
        body.insert("spaceId".to_string(), json!(req_str_input(ctx, "spaceId")));
        body.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        body.insert(
            "body".to_string(),
            json!({ "representation": "storage", "value": req_str_input(ctx, "body") }),
        );
        body.insert(
            "status".to_string(),
            json!(opt_nonempty_str(ctx, "status").unwrap_or("current")),
        );
        if let Some(pid) = opt_nonempty_str(ctx, "parentId") {
            body.insert("parentId".to_string(), json!(pid));
        }
        let url = format!("https://{domain}/wiki/api/v2/pages");
        let data = confluence_fetch(
            ctx,
            domain,
            cred_str(conn, "email"),
            cred_str(conn, "apiToken"),
            "POST",
            &url,
            Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap_or_default())),
            true,
            false,
        )
        .await?;
        let page = map_page(&data, domain);
        let page_id = page.get("pageId").and_then(Value::as_str).unwrap_or("");
        if page_id.is_empty() {
            return Err(missing_written_id(VENDOR, DISPLAY));
        }
        Ok(json!({
            "pageId": page_id,
            "title": page["title"],
            "webUrl": page["webUrl"],
            "version": page["version"],
        }))
    })
}

fn run_get_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let domain = require_domain(conn)?;
        let pid = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let url = format!("https://{domain}/wiki/api/v2/pages/{pid}?body-format=storage");
        let data = confluence_fetch(
            ctx,
            domain,
            cred_str(conn, "email"),
            cred_str(conn, "apiToken"),
            "GET",
            &url,
            None,
            false,
            true,
        )
        .await?;
        let page = map_page(&data, domain);
        if page.get("pageId").and_then(Value::as_str).unwrap_or("").is_empty() {
            return Err(missing_found_id(VENDOR, DISPLAY));
        }
        Ok(page)
    })
}

fn run_list_spaces<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let domain = require_domain(conn)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let cursor = opt_nonempty_str(ctx, "cursor");
        let mut pairs = vec![("limit", limit.to_string())];
        if let Some(c) = cursor {
            pairs.push(("cursor", c.to_string()));
        }
        if let Some(t) = opt_nonempty_str(ctx, "type") {
            pairs.push(("type", t.to_string()));
        }
        let url = format!("https://{domain}/wiki/api/v2/spaces?{}", build_query(&pairs));
        let data = confluence_fetch(
            ctx,
            domain,
            cred_str(conn, "email"),
            cred_str(conn, "apiToken"),
            "GET",
            &url,
            None,
            false,
            true,
        )
        .await?;
        let raw_list = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "results"))?;
        let spaces: Vec<Value> = raw_list
            .iter()
            .map(|item| {
                json!({
                    "spaceId": g3_str(prop(item, "id")),
                    "key": g3_str(prop(item, "key")),
                    "name": g3_str(prop(item, "name")),
                    "type": g3_str(prop(item, "type")),
                    "status": g3_str(prop(item, "status")),
                    "webUrl": web_url_from(item, domain),
                })
            })
            .collect();
        let mut out = Map::new();
        out.insert("spaces".to_string(), Value::Array(spaces));
        if let Some(nc) = new_cursor(next_cursor_from_links(&data), cursor) {
            out.insert("nextCursor".to_string(), Value::String(nc));
        }
        Ok(Value::Object(out))
    })
}

fn run_search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = resolve_g3_conn(ctx, VENDOR, EXPECTED_AUTH)?;
        let domain = require_domain(conn)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let cursor = opt_nonempty_str(ctx, "cursor");
        let mut pairs = vec![
            ("cql", req_str_input(ctx, "cql").to_string()),
            ("limit", limit.to_string()),
        ];
        if let Some(c) = cursor {
            pairs.push(("cursor", c.to_string()));
        }
        pairs.push(("expand", "content.space".to_string()));
        let url = format!("https://{domain}/wiki/rest/api/search?{}", build_query(&pairs));
        let data = confluence_fetch(
            ctx,
            domain,
            cred_str(conn, "email"),
            cred_str(conn, "apiToken"),
            "GET",
            &url,
            None,
            false,
            true,
        )
        .await?;
        let raw_list = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "results"))?;
        let results: Vec<Value> = raw_list
            .iter()
            .filter(|v| prop(v, "content").is_some_and(|c| !c.is_null()))
            .map(|item| {
                let content = prop(item, "content").unwrap_or(&Value::Null);
                let space_id = prop(content, "space")
                    .and_then(|s| prop(s, "id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                json!({
                    "pageId": g3_str(prop(content, "id")),
                    "title": g3_str(prop(content, "title")),
                    "spaceId": space_id,
                    "excerpt": strip_hl(&g3_str(prop(item, "excerpt"))),
                    "webUrl": web_url_from(content, domain),
                })
            })
            .collect();
        let mut out = Map::new();
        out.insert("results".to_string(), Value::Array(results));
        if let Some(nc) = new_cursor(next_cursor_from_links(&data), cursor) {
            out.insert("nextCursor".to_string(), Value::String(nc));
        }
        Ok(Value::Object(out))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        dynamic_entry("confluence.confluence_api_request", 2, pt_repeat_safety, run_api_request),
        action_entry("confluence.confluence_create_page", 1, RepeatSafety::Unsafe, run_create_page),
        action_entry("confluence.confluence_get_page", 1, RepeatSafety::ReadOnly, run_get_page),
        action_entry("confluence.confluence_list_spaces", 2, RepeatSafety::ReadOnly, run_list_spaces),
        action_entry("confluence.confluence_search", 2, RepeatSafety::ReadOnly, run_search),
    ]
}
