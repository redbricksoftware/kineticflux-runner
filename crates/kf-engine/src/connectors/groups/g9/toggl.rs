//! Group G9: Toggl (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_i64_input, opt_nonempty_str,
    opt_truthy_str, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g6a::common::js_as_record;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, make_err, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{basic_auth, basic_auth_header, standard_g9_error};
use crate::connectors::helpers::ConnectorError;
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "toggl";
const NAME: &str = "Toggl";
const BASE: &str = "https://api.track.toggl.com/api/v9";

fn redact(s: &str) -> String {
    static RE_BASIC: OnceLock<Regex> = OnceLock::new();
    static RE_TOK: OnceLock<Regex> = OnceLock::new();
    let s1 = RE_BASIC
        .get_or_init(|| Regex::new(r"Basic\s+\S+").unwrap())
        .replace_all(s, "Basic [REDACTED]");
    RE_TOK
        .get_or_init(|| Regex::new(r"(?i)api_token=[^&\s]+").unwrap())
        .replace_all(&s1, "api_token=[REDACTED]")
        .into_owned()
}

fn id_number(field: &str, value: &str) -> Result<i64, ConnectorError> {
    let trimmed = crate::input_schema::js_trim(value);
    if !trimmed.is_empty()
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = trimmed.parse::<i64>()
        && n > 0
        && (n as f64) <= 9_007_199_254_740_991.0
    {
        return Ok(n);
    }
    Err(ConnectorError::plain(
        "CONNECTOR_API_ERROR",
        VENDOR,
        format!(r#"{field} must be the number of it in Toggl, not "{value}"."#),
    ))
}

async fn toggl_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [basic_auth(cred_str(conn, "apiKey"), "api_token")];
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
        if reply.status == 402
            && reply.headers.get("x-toggl-quota-remaining").map(String::as_str) == Some("0")
        {
            let secs = reply
                .headers
                .get("x-toggl-quota-resets-in")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|&n| n > 0.0 && n.is_finite())
                .unwrap_or(3_600.0);
            let ms = (secs * 1_000.0) as u64;
            let mins = (ms as f64 / 60_000.0).ceil() as u64;
            return Err(make_err(
                "CONNECTOR_RATE_LIMITED",
                VENDOR,
                format!("The hourly quota of Toggl is used up. It starts again in {mins} minutes."),
                Some(402),
                true,
                Some(ms),
            ));
        }
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Toggl API error: HTTP {}", reply.status));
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
    if reply.status == 204 || reply.status == 205 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let hdr = basic_auth_header(cred_str(conn, "apiKey"), "api_token");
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

fn run_list_workspaces<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let data = toggl_req(ctx, "GET", "/workspaces", None, false).await?;
        let workspaces: Vec<Value> = list_in(VENDOR, NAME, Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        let count = workspaces.len();
        Ok(json!({ "workspaces": workspaces, "count": count }))
    })
}

const MAX_PROJECTS: usize = 10_000;
const PAGE_SIZE: usize = 200;

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let wid = path_seg(VENDOR, "workspaceId", req_str_input(ctx, "workspaceId"))?;
        let wid = &wid;
        let (projects, truncated) = crate::connectors::pagination::collect_pages(MAX_PROJECTS, |page: Option<usize>| async move {
            let page = page.unwrap_or(1);
            let data = toggl_req(ctx, "GET", &format!("/workspaces/{wid}/projects?page={page}&per_page={PAGE_SIZE}"), None, false).await?;
            let items: Vec<Value> = list_in(VENDOR, NAME, Some(&data))?.iter().map(js_as_record).collect();
            let next = (items.len() == PAGE_SIZE).then_some(page + 1);
            Ok(crate::connectors::pagination::Page { items, next })
        })
        .await?;
        let count = projects.len();
        Ok(json!({ "projects": projects, "count": count, "truncated": truncated }))
    })
}

fn run_list_time_entries<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = Vec::new();
        if let Some(s) = opt_truthy_str(ctx, "startDate") {
            pairs.push(("start_date", s.to_string()));
        }
        if let Some(e) = opt_truthy_str(ctx, "endDate") {
            pairs.push(("end_date", e.to_string()));
        }
        let path = if pairs.is_empty() {
            "/me/time_entries".to_string()
        } else {
            format!("/me/time_entries?{}", build_query(&pairs))
        };
        let data = toggl_req(ctx, "GET", &path, None, false).await?;
        let entries: Vec<Value> = list_in(VENDOR, NAME, Some(&data))?
            .iter()
            .map(js_as_record)
            .collect();
        let count = entries.len();
        Ok(json!({ "timeEntries": entries, "count": count }))
    })
}

fn run_create_time_entry<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw_wid = req_str_input(ctx, "workspaceId");
        let wid = path_seg(VENDOR, "workspaceId", raw_wid)?;
        let wid_num = id_number("Workspace ID", raw_wid)?;
        let mut body = Map::new();
        body.insert("description".to_string(), json!(req_str_input(ctx, "description")));
        body.insert("start".to_string(), json!(req_str_input(ctx, "startTime")));
        body.insert("duration".to_string(), json!(opt_i64_input(ctx, "duration").unwrap_or(0)));
        body.insert("created_with".to_string(), json!("kineticflux"));
        body.insert("workspace_id".to_string(), json!(wid_num));
        if let Some(pid) = opt_nonempty_str(ctx, "projectId") {
            body.insert("project_id".to_string(), json!(id_number("Project ID", pid)?));
        }
        let entry = toggl_req(
            ctx,
            "POST",
            &format!("/workspaces/{wid}/time_entries"),
            Some(&Value::Object(body)),
            true,
        )
        .await?;
        let id = written_id(VENDOR, NAME, prop(&entry, "id"))?;
        Ok(json!({
            "id": id,
            "description": prop(&entry, "description").cloned().unwrap_or(Value::Null),
            "start": prop(&entry, "start").cloned().unwrap_or(Value::Null),
            "duration": prop(&entry, "duration").cloned().unwrap_or(Value::Null),
            "projectId": prop(&entry, "project_id").cloned().unwrap_or(Value::Null),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("toggl.toggl_api_request", 1, run_api_request),
        action_entry("toggl.toggl_list_workspaces", 1, RepeatSafety::ReadOnly, run_list_workspaces),
        action_entry("toggl.toggl_list_projects", 2, RepeatSafety::ReadOnly, run_list_projects),
        action_entry("toggl.toggl_list_time_entries", 1, RepeatSafety::ReadOnly, run_list_time_entries),
        action_entry("toggl.toggl_create_time_entry", 2, RepeatSafety::Unsafe, run_create_time_entry),
    ]
}
