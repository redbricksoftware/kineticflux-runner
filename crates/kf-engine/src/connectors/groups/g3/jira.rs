//! Group G3: Jira (7 actions, replacing `jira.js` over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, build_query, cred_str, found_id, opt_i64_input, opt_nonempty_str,
    opt_truthy_str, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g3::common::{
    basic_auth, dynamic_entry, g3_str, g3_transport_err, run_dynamic_passthrough, send_g3_http,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_repeat_safety;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "jira";
const DISPLAY: &str = "Jira";

fn is_valid_domain(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net$").unwrap()
    })
    .is_match(s)
}

fn is_valid_cloud_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^[0-9a-f-]{36}$").unwrap())
        .is_match(s)
}

fn redact_jira(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC.get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap()).replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap()).replace_all(&s1, "Bearer [REDACTED]");
    RE_AUTH.get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap()).replace_all(&s2, "${1}[REDACTED]").into_owned()
}

fn text_to_adf(text: &str) -> Value {
    json!({
        "type": "doc",
        "version": 1,
        "content": [{ "type": "paragraph", "content": [{ "type": "text", "text": text }] }],
    })
}

fn resolve_jira<'a>(
    ctx: &'a ConnectorContext<'_>,
) -> Result<(String, ConnectorAuth, Option<String>), ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    match conn.auth_type.as_str() {
        "JIRA_API_TOKEN" => {
            let domain = cred_str(conn, "domain");
            if !is_valid_domain(domain) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    VENDOR,
                    format!("Invalid Jira domain \"{domain}\". Must match *.atlassian.net format."),
                ));
            }
            let auth = basic_auth(cred_str(conn, "email"), cred_str(conn, "apiToken"));
            Ok((format!("https://{domain}"), auth, Some(domain.to_string())))
        }
        "JIRA_OAUTH2" => {
            let cid = cred_str(conn, "cloudId");
            if !is_valid_cloud_id(cid) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    VENDOR,
                    format!("Invalid Jira Cloud ID \"{cid}\". Must be a UUID (36 hex chars + dashes)."),
                ));
            }
            let auth = ConnectorAuth::Bearer(cred_str(conn, "accessToken").to_string());
            Ok((format!("https://api.atlassian.com/ex/jira/{cid}"), auth, None))
        }
        other => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Expected JIRA_API_TOKEN or JIRA_OAUTH2 auth, but connector instance resolved to {other}"),
        )),
    }
}

fn extract_jira_msg(status: u16, body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if let Some(arr) = v.get("errorMessages").and_then(Value::as_array) {
            let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            if !parts.is_empty() {
                return redact_jira(&parts.join("; "));
            }
        }
        if let Some(obj) = v.get("errors").and_then(Value::as_object) {
            let parts: Vec<String> = obj
                .iter()
                .map(|(k, val)| format!("{k}: {}", val.as_str().unwrap_or(&val.to_string())))
                .collect();
            if !parts.is_empty() {
                return redact_jira(&parts.join("; "));
            }
        }
        if let Some(m) = v.get("message").and_then(Value::as_str) {
            return redact_jira(m);
        }
    }
    format!("HTTP {status}")
}

fn wrap_jira_http(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
    retryable_5xx: bool,
) -> ConnectorError {
    let msg = extract_jira_msg(status, body);
    let mut err = match status {
        401 | 403 => ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg),
        429 => {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            e
        }
        400 | 404 => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        s if s >= 500 => {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = retryable_5xx;
            e.repeat_unsafe = !retryable_5xx;
            e
        }
        _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
    };
    err.status = Some(status);
    err
}

async fn jira_fetch(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
    retryable_5xx: bool,
    only_no_content: bool,
) -> Result<Value, ConnectorError> {
    let mut hdrs = HashMap::new();
    hdrs.insert("Accept".to_string(), "application/json".to_string());
    if body.is_some() {
        hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    }
    let reply = send_g3_http(ctx, method, url, hdrs, body, Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        return Err(wrap_jira_http(reply.status, &reply.headers, &reply.body, ctx.now_ms(), retryable_5xx));
    }
    if only_no_content && writes && reply.status != 204 {
        let mut e = ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            "The answer of Jira could not be read, so the request may have been carried out. Look in Jira before you run the step again.",
        );
        e.repeat_unsafe = true;
        e.retryable = false;
        return Err(e);
    }
    if reply.status == 204 || reply.body.is_empty() {
        if writes && only_no_content {
            return Ok(Value::Null);
        }
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, writes));
    }
    let val = serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))?;
    if !val.is_object() && !val.is_array() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, false));
    }
    Ok(val)
}

fn pt_repeat_safety(inputs: &Value) -> RepeatSafety {
    passthrough_repeat_safety(inputs)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, _) = resolve_jira(ctx).map_err(|e| {
            // Passthrough expects auth-type message from basePassthrough.
            if e.message.starts_with("Expected JIRA_API_TOKEN or JIRA_OAUTH2") {
                let got = ctx.connection.map(|c| c.auth_type.as_str()).unwrap_or("");
                ConnectorError::plain(
                    "CONNECTOR_AUTH_FAILED",
                    VENDOR,
                    format!("Expected authType JIRA_API_TOKEN, but connector instance resolved to {got}"),
                )
            } else {
                e
            }
        })?;
        let base_url = format!("{host}/rest/api/3");
        run_dynamic_passthrough(
            ctx,
            VENDOR,
            "Jira API Request",
            &base_url,
            &[("Accept", "application/json")],
            &auth,
        )
        .await
    })
}

fn jira_plain_seg<'a>(value: &'a str) -> Result<&'a str, ConnectorError> {
    crate::connectors::helpers::assert_plain_path_segment(VENDOR, "issueKey", value, false)
}

fn encode_jira_plain_seg(seg: &str) -> String {
    // Matches jira.js / axios encodeURI-style path segments (leaves ,;[]@& unencoded).
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b'!'
                    | b'~'
                    | b'*'
                    | b'\''
                    | b'('
                    | b')'
                    | b';'
                    | b','
                    | b'/'
                    | b'?'
                    | b':'
                    | b'@'
                    | b'&'
                    | b'='
                    | b'+'
                    | b'$'
                    | b'#'
                    | b'['
                    | b']'
            )
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn run_add_comment<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, _) = resolve_jira(ctx)?;
        let raw_key = jira_plain_seg(req_str_input(ctx, "issueKey"))?;
        let key = encode_jira_plain_seg(raw_key);
        let url = format!("{host}/rest/api/3/issue/{key}/comment");
        let comment_text = ctx
            .inputs
            .get("commentBody")
            .or_else(|| ctx.inputs.get("body"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let payload = json!({ "body": text_to_adf(comment_text) });
        let data = jira_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&payload).unwrap())), true, false, false).await?;
        let cid = written_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        let created_at = prop(&data, "created")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| (ctx.clock)());
        Ok(json!({
            "commentId": cid,
            "issueKey": raw_key,
            "createdAt": created_at,
        }))
    })
}

fn run_create_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, domain) = resolve_jira(ctx)?;
        let mut fields = Map::new();
        fields.insert("project".to_string(), json!({ "key": req_str_input(ctx, "projectKey") }));
        fields.insert("summary".to_string(), json!(req_str_input(ctx, "summary")));
        fields.insert("issuetype".to_string(), json!({ "name": req_str_input(ctx, "issueType") }));
        if let Some(d) = opt_truthy_str(ctx, "description") {
            fields.insert("description".to_string(), text_to_adf(d));
        }
        if let Some(p) = opt_truthy_str(ctx, "priority") {
            fields.insert("priority".to_string(), json!({ "name": p }));
        }
        if let Some(a) = opt_truthy_str(ctx, "assigneeAccountId") {
            fields.insert("assignee".to_string(), json!({ "accountId": a }));
        }
        if let Some(arr) = ctx.inputs.get("labels").and_then(Value::as_array) {
            if !arr.is_empty() {
                fields.insert("labels".to_string(), Value::Array(arr.clone()));
            }
        }
        let url = format!("{host}/rest/api/3/issue");
        let payload = json!({ "fields": Value::Object(fields) });
        let data = jira_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&payload).unwrap())), true, false, false).await?;
        let id_val = written_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        let key_val = prop(&data, "key").cloned().unwrap_or(Value::Null);
        let key_str = g3_str(Some(&key_val));
        let mut out = Map::new();
        out.insert("issueId".to_string(), id_val);
        out.insert("issueKey".to_string(), key_val);
        if let Some(dom) = domain {
            out.insert("issueUrl".to_string(), json!(format!("https://{dom}/browse/{key_str}")));
        }
        Ok(Value::Object(out))
    })
}

fn run_get_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, _) = resolve_jira(ctx)?;
        let raw_key = jira_plain_seg(req_str_input(ctx, "issueKey"))?;
        let key = encode_jira_plain_seg(raw_key);
        let url = format!("{host}/rest/api/3/issue/{key}");
        let data = jira_fetch(ctx, &auth, "GET", &url, None, false, true, false).await?;
        found_id(VENDOR, DISPLAY, prop(&data, "id"))?;
        Ok(json!({ "issue": data }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, _) = resolve_jira(ctx)?;
        let max_r = opt_i64_input(ctx, "maxResults").unwrap_or(50);
        let mut pairs = vec![("maxResults", max_r.to_string())];
        if let Some(sa) = opt_i64_input(ctx, "startAt") {
            pairs.push(("startAt", sa.to_string()));
        }
        let url = format!("{host}/rest/api/3/project/search?{}", build_query(&pairs));
        let data = jira_fetch(ctx, &auth, "GET", &url, None, false, true, false).await?;
        let projects = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "values"))?.to_vec();
        let count = projects.len();
        Ok(json!({
            "projects": projects,
            "total": data.get("total").cloned().unwrap_or_else(|| json!(count)),
        }))
    })
}

fn run_search_issues<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, _) = resolve_jira(ctx)?;
        let max_r = opt_i64_input(ctx, "maxResults").unwrap_or(50);
        let mut body = Map::new();
        let fields_val = match ctx.inputs.get("fields").and_then(Value::as_array) {
            Some(arr) if !arr.is_empty() => Value::Array(arr.clone()),
            _ => json!(["*navigable"]),
        };
        body.insert("fields".to_string(), fields_val);
        body.insert("jql".to_string(), json!(req_str_input(ctx, "jql")));
        body.insert("maxResults".to_string(), json!(max_r));
        if let Some(tok) = opt_truthy_str(ctx, "nextPageToken") {
            body.insert("nextPageToken".to_string(), json!(tok));
        }
        let url = format!("{host}/rest/api/3/search/jql");
        let data = jira_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), false, true, false).await?;
        let issues = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&data, "issues"))?.to_vec();
        let next_tok = data.get("nextPageToken").cloned().unwrap_or(Value::Null);
        Ok(json!({
            "issues": issues,
            "nextPageToken": next_tok,
        }))
    })
}

fn run_update_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (host, auth, _) = resolve_jira(ctx)?;
        let issue_key = jira_plain_seg(req_str_input(ctx, "issueKey"))?;
        let key = encode_jira_plain_seg(issue_key);
        let mut fields = Map::new();
        if let Some(v) = opt_nonempty_str(ctx, "summary") {
            fields.insert("summary".to_string(), json!(v));
        }
        if let Some(v) = opt_nonempty_str(ctx, "description") {
            fields.insert("description".to_string(), text_to_adf(v));
        }
        if let Some(v) = opt_nonempty_str(ctx, "priority") {
            fields.insert("priority".to_string(), json!({ "name": v }));
        }
        if let Some(v) = opt_nonempty_str(ctx, "assigneeAccountId") {
            fields.insert("assignee".to_string(), json!({ "accountId": v }));
        }
        if let Some(arr) = ctx.inputs.get("labels").and_then(Value::as_array) {
            fields.insert("labels".to_string(), Value::Array(arr.clone()));
        }
        let status = opt_nonempty_str(ctx, "status");
        let mut transition_id: Option<String> = None;
        if let Some(wanted) = status {
            let t_url = format!("{host}/rest/api/3/issue/{key}/transitions?includeUnavailableTransitions=true");
            let t_data = jira_fetch(ctx, &auth, "GET", &t_url, None, false, true, false).await?;
            let all = crate::connectors::groups::g2::common::list_in(VENDOR, DISPLAY, prop(&t_data, "transitions"))?;
            let found = all.iter().find(|t| {
                t.get("name").and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case(wanted))
                    || prop(t, "to").and_then(|to| to.get("name")).and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case(wanted))
            });
            let Some(t) = found else {
                let avail: Vec<&str> = all
                    .iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str))
                    .collect();
                let avail_str = if avail.is_empty() {
                    "(none)".to_string()
                } else {
                    avail.join(", ")
                };
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("No transition found for status \"{wanted}\" on issue {issue_key}. Available: {avail_str}"),
                ));
            };
            transition_id = t.get("id").and_then(Value::as_str).map(str::to_string);
        }
        if !fields.is_empty() {
            let url = format!("{host}/rest/api/3/issue/{key}");
            let payload = json!({ "fields": Value::Object(fields) });
            jira_fetch(ctx, &auth, "PUT", &url, Some(Bytes::from(serde_json::to_vec(&payload).unwrap())), true, true, true).await?;
        }
        if let Some(tid) = transition_id {
            let url = format!("{host}/rest/api/3/issue/{key}/transitions");
            let payload = json!({ "transition": { "id": tid } });
            jira_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&payload).unwrap())), true, true, true).await?;
        }
        Ok(json!({ "updated": true, "issueKey": issue_key }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        dynamic_entry("jira.jira_api_request", 1, pt_repeat_safety, run_api_request),
        action_entry("jira.jira-add-comment", 1, RepeatSafety::Unsafe, run_add_comment),
        action_entry("jira.jira-create-issue", 1, RepeatSafety::Unsafe, run_create_issue),
        action_entry("jira.jira-get-issue", 1, RepeatSafety::ReadOnly, run_get_issue),
        action_entry("jira.jira-list-projects", 1, RepeatSafety::ReadOnly, run_list_projects),
        action_entry("jira.jira-search-issues", 2, RepeatSafety::ReadOnly, run_search_issues),
        action_entry("jira.jira-update-issue", 3, RepeatSafety::Unsafe, run_update_issue),
    ]
}
