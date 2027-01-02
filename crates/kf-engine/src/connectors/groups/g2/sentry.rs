//! Sentry G2 actions (4 steps).

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, found_id,
    opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_record, prop};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "sentry";
const BASE_URL: &str = "https://sentry.io/api/0";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "authToken")))],
        Vec::new(),
    ))
}

static SENTRY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Sentry API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)Bearer\s+[^\s,;"']+"#).unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn next_cursor_of(link: Option<&str>) -> Result<String, ConnectorError> {
    static LINK_RE: OnceLock<Regex> = OnceLock::new();
    static REL_RE: OnceLock<Regex> = OnceLock::new();
    static RES_RE: OnceLock<Regex> = OnceLock::new();
    static CUR_RE: OnceLock<Regex> = OnceLock::new();
    let link_re = LINK_RE.get_or_init(|| Regex::new(r"<[^<>]*>([^<]*)").unwrap());
    let rel_re = REL_RE.get_or_init(|| Regex::new(r#";\s*rel="next""#).unwrap());
    let res_re = RES_RE.get_or_init(|| Regex::new(r#";\s*results="true""#).unwrap());
    let cur_re = CUR_RE.get_or_init(|| Regex::new(r#";\s*cursor="([^"]+)""#).unwrap());

    for caps in link_re.captures_iter(link.unwrap_or("")) {
        let params = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if !rel_re.is_match(params) || !res_re.is_match(params) {
            continue;
        }
        if let Some(c) = cur_re.captures(params).and_then(|cc| cc.get(1)).map(|m| m.as_str()) {
            if !c.is_empty() {
                return Ok(c.to_string());
            }
        }
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "Sentry has another page, but gave no cursor for it.",
        ));
    }
    Ok(String::new())
}

async fn sentry_fetch(
    ctx: &ConnectorContext<'_>,
    auth_token: &str,
    path: &str,
) -> Result<(Value, Option<String>), ConnectorError> {
    let auth = [ConnectorAuth::Bearer(auth_token.to_string())];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE_URL,
        "GET",
        path,
        &auth,
        &[],
        None,
        TIMEOUT_MS,
        false,
        false,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "detail"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Sentry API error: HTTP {}", reply.status));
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
        return Err(unreadable_answer(VENDOR, "Sentry", false, false));
    }
    let data = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, "Sentry", false, reply.raw_body.is_empty()))?;
    Ok((data, reply.headers.get("link").cloned()))
}

fn val_or_null(v: &Value, key: &str) -> Value {
    match prop(v, key) {
        Some(x) if !x.is_null() => x.clone(),
        _ => Value::Null,
    }
}

fn run_get_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let id = path_seg(VENDOR, "issueId", req_str_input(ctx, "issueId"))?;
        let (issue, _) = sentry_fetch(ctx, cred_str(conn, "authToken"), &format!("/issues/{id}/")).await?;
        found_id(VENDOR, "Sentry", prop(&issue, "id"))?;
        let metadata = match prop(&issue, "metadata") {
            Some(x) if !x.is_null() => x.clone(),
            _ => Value::Object(as_record(&json!({})).clone()),
        };
        Ok(json!({
            "id": val_or_null(&issue, "id"),
            "title": val_or_null(&issue, "title"),
            "culprit": val_or_null(&issue, "culprit"),
            "level": val_or_null(&issue, "level"),
            "status": val_or_null(&issue, "status"),
            "count": val_or_null(&issue, "count"),
            "firstSeen": val_or_null(&issue, "firstSeen"),
            "lastSeen": val_or_null(&issue, "lastSeen"),
            "metadata": metadata,
        }))
    })
}

fn val_or_default(v: &Value, key: &str, default: Value) -> Value {
    match prop(v, key) {
        Some(x) if !x.is_null() => x.clone(),
        _ => default,
    }
}

fn run_list_issues<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let org = path_seg(VENDOR, "organization", cred_str(conn, "organization"))?;
        let project = path_seg(VENDOR, "project", req_str_input(ctx, "project"))?;
        let mut pairs = Vec::new();
        if let Some(q) = opt_str_input(ctx, "query").filter(|s| !s.is_empty()) {
            pairs.push(("query", q.to_string()));
        }
        if let Some(c) = opt_str_input(ctx, "cursor").filter(|s| !s.is_empty()) {
            pairs.push(("cursor", c.to_string()));
        }
        let path = if pairs.is_empty() {
            format!("/projects/{org}/{project}/issues/")
        } else {
            format!("/projects/{org}/{project}/issues/?{}", build_query(&pairs))
        };
        let (data, link) = sentry_fetch(ctx, cred_str(conn, "authToken"), &path).await?;
        let next_cursor = next_cursor_of(link.as_deref())?;
        let items = data
            .as_array()
            .ok_or_else(|| unreadable_answer(VENDOR, "Sentry", false, false))?;
        let mut issues = Vec::with_capacity(items.len());
        for issue in items {
            if issue.is_null() {
                return Err(unreadable_answer(VENDOR, "Sentry", false, false));
            }
            issues.push(json!({
                "id": val_or_default(issue, "id", json!("")),
                "title": val_or_default(issue, "title", json!("")),
                "culprit": val_or_default(issue, "culprit", json!("")),
                "level": val_or_default(issue, "level", json!("")),
                "status": val_or_default(issue, "status", json!("")),
                "count": val_or_default(issue, "count", json!("0")),
                "firstSeen": val_or_default(issue, "firstSeen", json!("")),
                "lastSeen": val_or_default(issue, "lastSeen", json!("")),
            }));
        }
        let count = issues.len();
        Ok(json!({ "issues": issues, "count": count, "nextCursor": next_cursor }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let org = path_seg(VENDOR, "organization", cred_str(conn, "organization"))?;
        let path = match opt_str_input(ctx, "cursor").filter(|s| !s.is_empty()) {
            Some(c) => format!("/organizations/{org}/projects/?{}", build_query(&[("cursor", c.to_string())])),
            None => format!("/organizations/{org}/projects/"),
        };
        let (data, link) = sentry_fetch(ctx, cred_str(conn, "authToken"), &path).await?;
        let next_cursor = next_cursor_of(link.as_deref())?;
        let items = data
            .as_array()
            .ok_or_else(|| unreadable_answer(VENDOR, "Sentry", false, false))?;
        let mut projects = Vec::with_capacity(items.len());
        for p in items {
            if p.is_null() {
                return Err(unreadable_answer(VENDOR, "Sentry", false, false));
            }
            projects.push(json!({
                "id": val_or_default(p, "id", json!("")),
                "name": val_or_default(p, "name", json!("")),
                "slug": val_or_default(p, "slug", json!("")),
                "platform": val_or_null(p, "platform"),
                "status": val_or_default(p, "status", json!("")),
            }));
        }
        let count = projects.len();
        Ok(json!({ "projects": projects, "count": count, "nextCursor": next_cursor }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&SENTRY_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("sentry.sentry_api_request", 1, run_api_request),
        action_entry("sentry.sentry_get_issue", 1, RepeatSafety::ReadOnly, run_get_issue),
        action_entry("sentry.sentry_list_issues", 2, RepeatSafety::ReadOnly, run_list_issues),
        action_entry("sentry.sentry_list_projects", 2, RepeatSafety::ReadOnly, run_list_projects),
    ]
}
