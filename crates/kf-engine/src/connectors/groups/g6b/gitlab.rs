//! GitLab native G6b actions:
//! - `gitlab.gitlab_api_request@1`
//! - `gitlab.gitlab_create_issue@2`
//! - `gitlab.gitlab_get_project@2`
//! - `gitlab.gitlab_list_merge_requests@2`
//! - `gitlab.gitlab_list_projects@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, list_in, opt_i64_input, opt_str_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, js_as_record, normalize_base_url, redact_json_field,
    require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{encode_uri_component, passthrough_entry};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "gitlab";
const TIMEOUT_MS: u64 = 30_000;

fn redact_gl(s: &str) -> String {
    static RE_HDR: OnceLock<Regex> = OnceLock::new();
    static RE_PAT: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_HDR
        .get_or_init(|| Regex::new(r"(?i)PRIVATE-TOKEN:\s*\S+").unwrap())
        .replace_all(s, "PRIVATE-TOKEN: [REDACTED]");
    let s2 = RE_PAT
        .get_or_init(|| Regex::new(r"glpat-[A-Za-z0-9_-]+").unwrap())
        .replace_all(&s1, "glpat-[REDACTED]");
    let s3 = redact_json_field(&s2, "accessToken");
    redact_json_field(&s3, "access_token")
}

fn gl_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let token = cred_str(conn, "accessToken");
    let raw_base = conn
        .creds
        .get("baseUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://gitlab.com");
    Ok((
        format!("{}/api/v4", normalize_base_url(raw_base)),
        token.to_string(),
    ))
}

fn gl_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let msg = reply
        .json
        .as_ref()
        .and_then(|j| {
            prop(j, "message")
                .or_else(|| prop(j, "error"))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("GitLab API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_gl(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

fn project_segment(project_id: &str) -> Result<String, ConnectorError> {
    static RE_ENC_SLASH: OnceLock<Regex> = OnceLock::new();
    let decoded = RE_ENC_SLASH
        .get_or_init(|| Regex::new(r"(?i)%2F").unwrap())
        .replace_all(project_id, "/");
    path_seg(VENDOR, "projectId", &decoded)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = gl_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "GitLab API Request",
            &base_url,
            vec![("PRIVATE-TOKEN".to_string(), token)],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn create_issue<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = gl_creds(ctx)?;
        let pid = project_segment(req_str_input(ctx, "projectId"))?;
        let mut body = Map::new();
        body.insert(
            "title".to_string(),
            Value::String(req_str_input(ctx, "title").to_string()),
        );
        if let Some(desc) = opt_str_input(ctx, "description") {
            body.insert("description".to_string(), Value::String(desc.to_string()));
        }
        let url = format!("{base_url}/projects/{pid}/issues");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::header("PRIVATE-TOKEN", &token)],
            &[],
            Some(&Value::Object(body)),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(gl_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "GitLab", true, true, &reply)?;
        match prop(&data, "iid") {
            None | Some(Value::Null) => return Err(unreadable_answer(VENDOR, "GitLab", true, false)),
            Some(Value::String(s)) if s.is_empty() => {
                return Err(unreadable_answer(VENDOR, "GitLab", true, false))
            }
            Some(_) => {}
        }
        Ok(json!({ "issue": data }))
    })
}

fn get_project<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = gl_creds(ctx)?;
        let pid = project_segment(req_str_input(ctx, "projectId"))?;
        let url = format!("{base_url}/projects/{pid}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::header("PRIVATE-TOKEN", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(gl_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "GitLab", false, true, &reply)?;
        if !matches!(prop(&data, "id"), Some(Value::Array(_))) {
            let _ = found_id(VENDOR, "GitLab", prop(&data, "id"))?;
        }
        Ok(json!({ "project": data }))
    })
}

fn list_merge_requests<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = gl_creds(ctx)?;
        let pid = project_segment(req_str_input(ctx, "projectId"))?;
        let mr_state = opt_str_input(ctx, "state").unwrap_or("opened");
        let url = format!(
            "{base_url}/projects/{pid}/merge_requests?state={}",
            encode_uri_component(mr_state)
        );
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::header("PRIVATE-TOKEN", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(gl_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "GitLab", false, true, &reply)?;
        let merge_requests: Vec<Value> = list_in(VENDOR, "GitLab", Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({ "mergeRequests": merge_requests }))
    })
}

fn list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = gl_creds(ctx)?;
        let limit = opt_i64_input(ctx, "perPage").unwrap_or(20);
        let url = format!("{base_url}/projects?membership=true&per_page={limit}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::header("PRIVATE-TOKEN", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(gl_status_error(&reply, ctx.now_ms()));
        }
        let data = require_json_reply(VENDOR, "GitLab", false, true, &reply)?;
        let projects: Vec<Value> = list_in(VENDOR, "GitLab", Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        Ok(json!({ "projects": projects }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("gitlab.gitlab_api_request", 1, api_request),
        action_entry(
            "gitlab.gitlab_create_issue",
            2,
            RepeatSafety::Unsafe,
            create_issue,
        ),
        action_entry(
            "gitlab.gitlab_get_project",
            2,
            RepeatSafety::ReadOnly,
            get_project,
        ),
        action_entry(
            "gitlab.gitlab_list_merge_requests",
            2,
            RepeatSafety::ReadOnly,
            list_merge_requests,
        ),
        action_entry(
            "gitlab.gitlab_list_projects",
            1,
            RepeatSafety::ReadOnly,
            list_projects,
        ),
    ]
}
