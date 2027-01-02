//! Group G9: Bitbucket (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_str_input, path_seg,
    req_str_input, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, js_str, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{
    basic_auth, basic_auth_header, cursor_of_link, standard_g9_error,
};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::{num_val, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "bitbucket";
const NAME: &str = "Bitbucket";
const BASE: &str = "https://api.bitbucket.org/2.0";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<Regex> = OnceLock::new();
    static RE_PASS: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    let s2 = RE_BEARER
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(&s1, "Bearer [REDACTED]");
    let s3 = RE_AUTH
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s2, "${1}[REDACTED]");
    RE_PASS
        .get_or_init(|| Regex::new(r#""appPassword"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s3, r#""appPassword": "[REDACTED]""#)
        .into_owned()
}

fn page_query(cursor: Option<&str>, first: &[(&str, String)]) -> String {
    if let Some(c) = cursor.filter(|s| !s.is_empty()) {
        // Matches Node `new URLSearchParams(cursor).toString()`.
        return url::form_urlencoded::parse(c.as_bytes())
            .fold(url::form_urlencoded::Serializer::new(String::new()), |mut ser, (k, v)| {
                ser.append_pair(&k, &v);
                ser
            })
            .finish();
    }
    build_query(first)
}

async fn bb_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "username"), cred_str(conn, "appPassword"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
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
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| {
                non_empty_str(prop(d, "error").and_then(|e| prop(e, "message")))
                    .or_else(|| non_empty_str(prop(d, "message")))
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("Bitbucket API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            false,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, writes, true, &reply)
}

fn map_repo(r: &Value) -> Value {
    json!({
        "slug": js_str(prop(r, "slug")),
        "name": js_str(prop(r, "name")),
        "fullName": js_str(prop(r, "full_name")),
        "description": js_str(prop(r, "description")),
        "isPrivate": prop(r, "is_private").and_then(Value::as_bool).unwrap_or(false),
        "scm": js_str(prop(r, "scm")),
        "createdOn": js_str(prop(r, "created_on")),
        "updatedOn": js_str(prop(r, "updated_on")),
        "mainBranch": js_str(prop(r, "mainbranch").and_then(|m| prop(m, "name"))),
        "language": js_str(prop(r, "language")),
        "size": crate::connectors::groups::g6a::common::f64_to_json(num_val(prop(r, "size"), 0.0)),
    })
}

fn map_pr(pr: &Value, id_val: f64) -> Value {
    let display = js_str(prop(pr, "author").and_then(|a| prop(a, "display_name")));
    let author = if !display.is_empty() {
        display
    } else {
        js_str(prop(pr, "author").and_then(|a| prop(a, "nickname")))
    };
    json!({
        "id": crate::connectors::groups::g6a::common::f64_to_json(id_val),
        "title": js_str(prop(pr, "title")),
        "description": js_str(prop(pr, "description")),
        "state": js_str(prop(pr, "state")),
        "author": author,
        "sourceBranch": js_str(prop(pr, "source").and_then(|s| prop(s, "branch")).and_then(|b| prop(b, "name"))),
        "destinationBranch": js_str(prop(pr, "destination").and_then(|s| prop(s, "branch")).and_then(|b| prop(b, "name"))),
        "createdOn": js_str(prop(pr, "created_on")),
        "updatedOn": js_str(prop(pr, "updated_on")),
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "username"), cred_str(conn, "appPassword"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), hdr)],
            Vec::new(),
        )
        .await
    })
}

fn run_list_repositories<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ws = path_seg(VENDOR, "workspace", req_str_input(ctx, "workspace"))?;
        let cursor = opt_str_input(ctx, "cursor");
        let qs = page_query(cursor, &[("pagelen", "100".to_string())]);
        let data = bb_req(ctx, "GET", &format!("/repositories/{ws}?{qs}"), None, false).await?;
        let repositories: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "values"))?
            .iter()
            .map(map_repo)
            .collect();
        let next_cursor = cursor_of_link(VENDOR, prop(&data, "next"), cursor)?;
        Ok(json!({ "repositories": repositories, "nextCursor": next_cursor }))
    })
}

fn run_get_repository<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ws = path_seg(VENDOR, "workspace", req_str_input(ctx, "workspace"))?;
        let slug = path_seg(VENDOR, "repoSlug", req_str_input(ctx, "repoSlug"))?;
        let data = bb_req(ctx, "GET", &format!("/repositories/{ws}/{slug}"), None, false).await?;
        found_id(VENDOR, NAME, prop(&data, "full_name"))?;
        Ok(json!({ "repository": map_repo(&data) }))
    })
}

fn run_list_pull_requests<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ws = path_seg(VENDOR, "workspace", req_str_input(ctx, "workspace"))?;
        let slug = path_seg(VENDOR, "repoSlug", req_str_input(ctx, "repoSlug"))?;
        let state = opt_str_input(ctx, "state").unwrap_or("OPEN");
        let cursor = opt_str_input(ctx, "cursor");
        let qs = page_query(
            cursor,
            &[("state", state.to_string()), ("pagelen", "50".to_string())],
        );
        let data = bb_req(
            ctx,
            "GET",
            &format!("/repositories/{ws}/{slug}/pullrequests?{qs}"),
            None,
            false,
        )
        .await?;
        let prs: Vec<Value> = list_in(VENDOR, NAME, prop(&data, "values"))?
            .iter()
            .map(|pr| map_pr(pr, num_val(prop(pr, "id"), 0.0)))
            .collect();
        let next_cursor = cursor_of_link(VENDOR, prop(&data, "next"), cursor)?;
        Ok(json!({ "pullRequests": prs, "nextCursor": next_cursor }))
    })
}

fn run_create_pull_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let ws = path_seg(VENDOR, "workspace", req_str_input(ctx, "workspace"))?;
        let slug = path_seg(VENDOR, "repoSlug", req_str_input(ctx, "repoSlug"))?;
        let body = json!({
            "title": req_str_input(ctx, "title"),
            "source": { "branch": { "name": req_str_input(ctx, "sourceBranch") } },
            "destination": { "branch": { "name": req_str_input(ctx, "destinationBranch") } },
        });
        let data = bb_req(
            ctx,
            "POST",
            &format!("/repositories/{ws}/{slug}/pullrequests"),
            Some(&body),
            true,
        )
        .await?;
        let id = written_id(VENDOR, NAME, prop(&data, "id"))?;
        let id_num = num_val(Some(&id), 0.0);
        Ok(json!({ "pullRequest": map_pr(&data, id_num) }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("bitbucket.bitbucket_api_request", 2, run_api_request),
        action_entry("bitbucket.bitbucket_list_repositories", 3, RepeatSafety::ReadOnly, run_list_repositories),
        action_entry("bitbucket.bitbucket_get_repository", 2, RepeatSafety::ReadOnly, run_get_repository),
        action_entry("bitbucket.bitbucket_list_pull_requests", 3, RepeatSafety::ReadOnly, run_list_pull_requests),
        action_entry("bitbucket.bitbucket_create_pull_request", 2, RepeatSafety::Unsafe, run_create_pull_request),
    ]
}
