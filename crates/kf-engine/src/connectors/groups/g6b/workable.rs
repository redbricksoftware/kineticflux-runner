//! Workable native G6b actions:
//! - `workable.workable_api_request@1`
//! - `workable.workable_create_candidate@1`
//! - `workable.workable_get_job@2`
//! - `workable.workable_list_candidates@2`
//! - `workable.workable_list_jobs@2`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::{
    fetch_url, http_status_error, redact_basic_bearer, require_json_reply, run_dynamic_passthrough,
};
use crate::connectors::helpers::{CheckedHost, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::input_schema::js_trim;
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "workable";
const TIMEOUT_MS: u64 = 30_000;

fn redact_wk(s: &str) -> String {
    static RE_KEY: OnceLock<Regex> = OnceLock::new();
    let s1 = redact_basic_bearer(s);
    RE_KEY
        .get_or_init(|| Regex::new(r"(?i)apiKey=[^&\s]+").unwrap())
        .replace_all(&s1, "apiKey=[REDACTED]")
        .into_owned()
}

fn wk_creds(ctx: &ConnectorContext<'_>) -> Result<(String, String), ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let subdomain = cred_str(conn, "subdomain");
    let api_key = cred_str(conn, "apiKey");
    let host = CheckedHost::from_subdomain(VENDOR, subdomain, ".workable.com")?;
    Ok((format!("{}/spi/v3", host.as_str()), api_key.to_string()))
}

fn wk_status_error(
    reply: &crate::connectors::groups::g2::common::HttpReply,
    now_ms: i64,
    retryable_override: Option<bool>,
) -> ConnectorError {
    let msg = reply
        .json
        .as_ref()
        .and_then(|j| prop(j, "error"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Workable API error: HTTP {}", reply.status));
    http_status_error(
        VENDOR,
        reply.status,
        redact_wk(&msg),
        &reply.headers,
        now_ms,
        retryable_override,
    )
}

fn next_cursor_of(data: &Value) -> (bool, Value) {
    let next = prop(data, "paging")
        .and_then(|p| prop(p, "next"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let Some(next_str) = next else {
        return (false, Value::Null);
    };
    let cursor = url::Url::parse("https://workable.invalid")
        .ok()
        .and_then(|base| base.join(next_str).ok())
        .and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "since_id")
                .map(|(_, v)| v.into_owned())
        })
        .map(Value::String)
        .unwrap_or(Value::Null);
    (true, cursor)
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wk_creds(ctx)?;
        run_dynamic_passthrough(
            VENDOR,
            "Workable API Request",
            &base_url,
            vec![("Authorization".to_string(), format!("Bearer {api_key}"))],
            &[("Accept", "application/json")],
            ctx,
        )
        .await
    })
}

fn get_job<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wk_creds(ctx)?;
        let sc_seg = path_seg(VENDOR, "shortcode", req_str_input(ctx, "shortcode"))?;
        let url = format!("{base_url}/jobs/{sc_seg}");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "GET",
            &[ConnectorAuth::prefixed_authorization("Bearer", &api_key)],
            &[],
            None,
            None,
            TIMEOUT_MS,
            false,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(wk_status_error(&reply, ctx.now_ms(), None));
        }
        let job = require_json_reply(VENDOR, "Workable", false, true, &reply)?;
        let id = found_id(VENDOR, "Workable", prop(&job, "id"))?;
        let location = prop(&job, "location")
            .and_then(|l| prop(l, "location_str").or_else(|| prop(l, "city")))
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({
            "id": id,
            "shortcode": prop(&job, "shortcode").cloned().unwrap_or(Value::Null),
            "title": prop(&job, "title").cloned().unwrap_or(Value::Null),
            "department": prop(&job, "department").cloned().unwrap_or(Value::Null),
            "location": location,
            "state": prop(&job, "state").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn create_candidate<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let (base_url, api_key) = wk_creds(ctx)?;
        let shortcode = req_str_input(ctx, "shortcode");
        let seg = path_seg(VENDOR, "shortcode", shortcode)?;
        let first_name = req_str_input(ctx, "firstName");
        let last_name = req_str_input(ctx, "lastName");
        let email = req_str_input(ctx, "email");
        let mut candidate_obj = Map::new();
        candidate_obj.insert(
            "name".to_string(),
            Value::String(format!("{first_name} {last_name}")),
        );
        candidate_obj.insert("firstname".to_string(), Value::String(first_name.to_string()));
        candidate_obj.insert("lastname".to_string(), Value::String(last_name.to_string()));
        candidate_obj.insert("email".to_string(), Value::String(email.to_string()));
        if let Some(hl) = opt_str_input(ctx, "headline").filter(|s| !s.is_empty()) {
            candidate_obj.insert("headline".to_string(), Value::String(hl.to_string()));
        }
        let body = json!({
            "sourced": true,
            "candidate": Value::Object(candidate_obj),
        });
        let url = format!("{base_url}/jobs/{seg}/candidates");
        let reply = fetch_url(
            VENDOR,
            ctx,
            &url,
            "POST",
            &[ConnectorAuth::prefixed_authorization("Bearer", &api_key)],
            &[],
            Some(&body),
            None,
            TIMEOUT_MS,
            true,
            true,
        )
        .await?;
        if !(200..300).contains(&reply.status) {
            return Err(wk_status_error(&reply, ctx.now_ms(), Some(false)));
        }
        let data = require_json_reply(VENDOR, "Workable", true, true, &reply)?;
        let candidate = prop(&data, "candidate");
        let id = written_id(VENDOR, "Workable", candidate.and_then(|c| prop(c, "id")))?;
        Ok(json!({
            "id": id,
            "name": candidate.and_then(|c| prop(c, "name")).cloned().unwrap_or(Value::Null),
            "email": candidate.and_then(|c| prop(c, "email")).cloned().unwrap_or(Value::Null),
        }))
    })
}

async fn fetch_list(
    ctx: &ConnectorContext<'_>,
    resource: &str,
) -> Result<Value, ConnectorError> {
    let (base_url, api_key) = wk_creds(ctx)?;
    let limit = opt_i64_input(ctx, "limit").unwrap_or(50);
    let mut pairs = vec![("limit", limit.to_string())];
    if let Some(cur) = opt_str_input(ctx, "cursor")
        .map(js_trim)
        .filter(|s| !s.is_empty())
    {
        pairs.push(("since_id", cur.to_string()));
    }
    let qs = build_query(&pairs);
    let url = format!("{base_url}/{resource}?{qs}");
    let reply = fetch_url(
        VENDOR,
        ctx,
        &url,
        "GET",
        &[ConnectorAuth::prefixed_authorization("Bearer", &api_key)],
        &[],
        None,
        None,
        TIMEOUT_MS,
        false,
        true,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        return Err(wk_status_error(&reply, ctx.now_ms(), None));
    }
    let data = require_json_reply(VENDOR, "Workable", false, true, &reply)?;
    let items = list_in(VENDOR, "Workable", prop(&data, resource))?.to_vec();
    let (has_next, next_cursor) = next_cursor_of(&data);
    let mut out = Map::new();
    out.insert(resource.to_string(), Value::Array(items));
    out.insert("hasNext".to_string(), Value::Bool(has_next));
    out.insert("nextCursor".to_string(), next_cursor);
    Ok(Value::Object(out))
}

fn list_candidates<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { fetch_list(ctx, "candidates").await })
}

fn list_jobs<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { fetch_list(ctx, "jobs").await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("workable.workable_api_request", 1, api_request),
        action_entry(
            "workable.workable_create_candidate",
            1,
            RepeatSafety::Unsafe,
            create_candidate,
        ),
        action_entry(
            "workable.workable_get_job",
            2,
            RepeatSafety::ReadOnly,
            get_job,
        ),
        action_entry(
            "workable.workable_list_candidates",
            2,
            RepeatSafety::ReadOnly,
            list_candidates,
        ),
        action_entry(
            "workable.workable_list_jobs",
            2,
            RepeatSafety::ReadOnly,
            list_jobs,
        ),
    ]
}
