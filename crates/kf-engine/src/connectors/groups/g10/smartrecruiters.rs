//! Group G10: SmartRecruiters (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g10::common::{
    opt_clone_or_null, path_seg_js,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, opt_i64_input, req_str_input,
    unreadable_answer, written_id,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, read_json_g8, retry_after_num_only, status_failure_code,
    DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "smartrecruiters";
const NAME: &str = "SmartRecruiters";
const BASE: &str = "https://api.smartrecruiters.com";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)X-SmartToken:\s*\S+").unwrap())
        .replace_all(s, "X-SmartToken: [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)smarttoken[=:]\s*\S+").unwrap())
        .replace_all(&s1, "smarttoken=[REDACTED]")
        .into_owned()
}

async fn sr_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header("X-SmartToken", cred_str(conn, "apiKey"))];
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
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| prop(d, "message").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("SmartRecruiters API error: HTTP {}", reply.status));
        let err = match reply.status {
            401 | 403 => make_err("CONNECTOR_AUTH_FAILED", VENDOR, redact(&msg), Some(reply.status), false, None),
            429 => make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                redact(&msg),
                Some(429),
                true,
                // SmartRecruiters typed mapper uses numeric-only Retry-After.
                retry_after_num_only(reply.headers.get("retry-after").map(String::as_str)),
            ),
            s if s >= 500 => make_err("CONNECTOR_NETWORK_ERROR", VENDOR, redact(&msg), Some(s), true, None),
            s => {
                let (code, r) = status_failure_code(s);
                make_err(code, VENDOR, redact(&msg), Some(s), r, None)
            }
        };
        return Err(err);
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("X-SmartToken".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_list_jobs<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let mut params = vec![("limit", limit.to_string())];
        if let Some(c) = ctx
            .inputs
            .get("cursor")
            .and_then(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty())
        {
            params.push(("pageId", c.to_string()));
        }
        let result = sr_req(ctx, "GET", &format!("/jobs?{}", build_query(&params)), None, false).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'content')",
            ));
        }
        let Some(jobs) = prop(&result, "content").filter(|v| v.is_array()) else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let Some(total_found) = prop(&result, "totalFound").filter(|v| v.is_number()) else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let next_cursor = prop(&result, "nextPageId")
            .and_then(Value::as_str)
            .unwrap_or("");
        Ok(json!({ "jobs": jobs, "totalFound": total_found, "nextCursor": next_cursor }))
    })
}

fn run_get_job<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let jid = path_seg_js(VENDOR, "jobId", req_str_input(ctx, "jobId"))?;
        let job = sr_req(ctx, "GET", &format!("/jobs/{jid}"), None, false).await?;
        if job.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'id')",
            ));
        }
        found_id(VENDOR, NAME, prop(&job, "id"))?;
        let location = prop(&job, "location").and_then(|loc| {
            let parts: Vec<&str> = ["city", "region", "country"]
                .into_iter()
                .filter_map(|k| prop(loc, k).and_then(Value::as_str).filter(|s| !s.is_empty()))
                .collect();
            Some(Value::String(parts.join(", ")))
        }).unwrap_or(Value::Null);
        Ok(json!({
            "id": opt_clone_or_null(prop(&job, "id")),
            "title": opt_clone_or_null(prop(&job, "title")),
            "department": opt_clone_or_null(prop(&job, "department").and_then(|d| prop(d, "label"))),
            "location": location,
            "status": opt_clone_or_null(prop(&job, "status")),
            "createdOn": opt_clone_or_null(prop(&job, "createdOn")),
        }))
    })
}

fn run_list_candidates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
        let mut params = vec![("limit", limit.to_string())];
        if let Some(c) = ctx
            .inputs
            .get("cursor")
            .and_then(Value::as_str)
            .map(crate::input_schema::js_trim)
            .filter(|s| !s.is_empty())
        {
            params.push(("pageId", c.to_string()));
        }
        let result = sr_req(ctx, "GET", &format!("/candidates?{}", build_query(&params)), None, false).await?;
        if result.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'content')",
            ));
        }
        let Some(candidates) = prop(&result, "content").filter(|v| v.is_array()) else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let Some(total_found) = prop(&result, "totalFound").filter(|v| v.is_number()) else {
            return Err(unreadable_answer(VENDOR, NAME, false, false));
        };
        let next_cursor = prop(&result, "nextPageId")
            .and_then(Value::as_str)
            .unwrap_or("");
        Ok(json!({ "candidates": candidates, "totalFound": total_found, "nextCursor": next_cursor }))
    })
}

fn run_create_candidate<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let jid = path_seg_js(VENDOR, "jobId", req_str_input(ctx, "jobId"))?;
        let body = json!({
            "firstName": req_str_input(ctx, "firstName"),
            "lastName": req_str_input(ctx, "lastName"),
            "email": req_str_input(ctx, "email"),
        });
        let candidate = sr_req(ctx, "POST", &format!("/jobs/{jid}/candidates"), Some(&body), true).await?;
        if candidate.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'id')",
            ));
        }
        let id = written_id(VENDOR, NAME, prop(&candidate, "id"))?;
        Ok(json!({
            "id": id,
            "firstName": opt_clone_or_null(prop(&candidate, "firstName")),
            "lastName": opt_clone_or_null(prop(&candidate, "lastName")),
            "email": opt_clone_or_null(prop(&candidate, "email")),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("smartrecruiters.smartrecruiters_api_request", 1, run_api_request),
        action_entry("smartrecruiters.smartrecruiters_create_candidate", 1, RepeatSafety::Unsafe, run_create_candidate),
        action_entry("smartrecruiters.smartrecruiters_get_job", 1, RepeatSafety::ReadOnly, run_get_job),
        action_entry("smartrecruiters.smartrecruiters_list_candidates", 2, RepeatSafety::ReadOnly, run_list_candidates),
        action_entry("smartrecruiters.smartrecruiters_list_jobs", 2, RepeatSafety::ReadOnly, run_list_jobs),
    ]
}
