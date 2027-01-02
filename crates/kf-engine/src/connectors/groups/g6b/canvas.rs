//! Canvas LMS native G6b actions:
//! - `canvas.canvas_api_request@1`
//! - `canvas.canvas_get_course@1`
//! - `canvas.canvas_list_assignments@2`
//! - `canvas.canvas_list_courses@2`
//! - `canvas.canvas_list_students@2`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, found_id, opt_i64_input, opt_str_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{message_text, CheckedHost, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::pagination::cursor_of_header;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "canvas";
const TIMEOUT_MS: u64 = 30_000;

fn redact_canvas(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)Bearer\s+[^\s"']+"#).unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn canvas_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let domain = cred_str(conn, "domain");
    let token = cred_str(conn, "accessToken");
    let host = CheckedHost::from_bare_hostname(VENDOR, "domain", domain)?;
    Ok((format!("{}/api/v1", host.as_str()), token.to_string()))
}

fn canvas_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
) -> ConnectorError {
    let first = reply
        .json
        .as_ref()
        .and_then(|j| prop(j, "errors"))
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let msg = first
        .and_then(|e| {
            prop(e, "message")
                .or_else(|| prop(e, "type"))
                .map(message_text)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Canvas LMS API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_canvas(&msg),
        &reply.headers,
        now_ms,
        None,
    )
}

fn canvas_page_query(cursor: Option<&str>, per_page: &str) -> String {
    if let Some(c) = cursor.filter(|s| !s.is_empty()) {
        // Mirror Node `new URLSearchParams(cursor).toString()` in `_nextLink.ts`.
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in url::form_urlencoded::parse(c.as_bytes()) {
            ser.append_pair(&k, &v);
        }
        return ser.finish();
    }
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("per_page", per_page)
        .finish()
}

async fn canvas_get_page(
    ctx: &ConnectorContext<'_>,
    base_url: &str,
    token: &str,
    path: &str,
    out_key: &str,
) -> Result<Value, ConnectorError> {
    let per_page = opt_i64_input(ctx, "perPage").unwrap_or(10).to_string();
    let cursor = opt_str_input(ctx, "cursor");
    let qs = canvas_page_query(cursor, &per_page);
    let url = format!("{base_url}{path}?{qs}");
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[ConnectorAuth::prefixed_authorization("Bearer", token)],
        &[],
        None,
        None,
        TIMEOUT_MS,
        false,
        false,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(canvas_status_error(&reply, ctx.now_ms()));
    }
    let body = require_json_reply(VENDOR, "Canvas LMS", false, false, &reply)?;
    let asked = url::Url::parse(&url).ok().and_then(|u| {
        u.query().map(|q| format!("?{q}"))
    });
    let next_cursor = cursor_of_header(
        VENDOR,
        reply.headers.get("link").map(String::as_str),
        asked.as_deref(),
    )?;
    let items = body
        .as_array()
        .ok_or_else(|| unreadable_answer(VENDOR, "Canvas LMS", false, false))?
        .to_vec();
    let count = items.len();
    let mut out = serde_json::Map::new();
    out.insert(out_key.to_string(), Value::Array(items));
    out.insert("count".to_string(), json!(count));
    out.insert("nextCursor".to_string(), Value::String(next_cursor));
    Ok(Value::Object(out))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = canvas_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Canvas LMS API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {token}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn get_course<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = canvas_creds(ctx)?;
        let course_seg = path_seg(VENDOR, "courseId", req_str_input(ctx, "courseId"))?;
        let url = format!("{base_url}/courses/{course_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &token)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            false,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(canvas_status_error(&reply, ctx.now_ms()));
        }
        let course = require_json_reply(VENDOR, "Canvas LMS", false, false, &reply)?;
        let id = found_id(VENDOR, "Canvas LMS", prop(&course, "id"))?;
        Ok(json!({
            "id": id,
            "name": prop(&course, "name").cloned().unwrap_or(Value::Null),
            "courseCode": prop(&course, "course_code").cloned().unwrap_or(Value::Null),
            "startAt": prop(&course, "start_at").cloned().unwrap_or(Value::Null),
            "endAt": prop(&course, "end_at").cloned().unwrap_or(Value::Null),
            "enrollmentTermId": prop(&course, "enrollment_term_id").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn list_assignments<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = canvas_creds(ctx)?;
        let course_seg = path_seg(VENDOR, "courseId", req_str_input(ctx, "courseId"))?;
        canvas_get_page(
            ctx,
            &base_url,
            &token,
            &format!("/courses/{course_seg}/assignments"),
            "assignments",
        )
        .await
    })
}

fn list_courses<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = canvas_creds(ctx)?;
        canvas_get_page(ctx, &base_url, &token, "/courses", "courses").await
    })
}

fn list_students<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, token) = canvas_creds(ctx)?;
        let course_seg = path_seg(VENDOR, "courseId", req_str_input(ctx, "courseId"))?;
        canvas_get_page(
            ctx,
            &base_url,
            &token,
            &format!("/courses/{course_seg}/students"),
            "students",
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("canvas.canvas_api_request", 1, api_request),
        action_entry(
            "canvas.canvas_get_course",
            1,
            RepeatSafety::ReadOnly,
            get_course,
        ),
        action_entry(
            "canvas.canvas_list_assignments",
            2,
            RepeatSafety::ReadOnly,
            list_assignments,
        ),
        action_entry(
            "canvas.canvas_list_courses",
            2,
            RepeatSafety::ReadOnly,
            list_courses,
        ),
        action_entry(
            "canvas.canvas_list_students",
            2,
            RepeatSafety::ReadOnly,
            list_students,
        ),
    ]
}
