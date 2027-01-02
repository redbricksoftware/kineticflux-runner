//! Todoist G2 actions (5 steps, all version 2 against API v1).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw_ct, opt_i64_input, opt_str_input,
    path_seg, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_record, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "todoist";
const BASE_URL: &str = "https://api.todoist.com/api/v1";
const MAX_PAGE_SIZE: usize = 200;
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static TODOIST_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Todoist API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Bearer\s+[A-Za-z0-9_-]+").unwrap())
        .replace_all(s, "Bearer [REDACTED]")
        .into_owned()
}

fn task_url(task_id: &str) -> Result<String, ConnectorError> {
    let seg = path_seg(VENDOR, "taskId", task_id)?;
    Ok(format!("https://app.todoist.com/app/task/{seg}"))
}

async fn todoist_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes_unsafe: bool,
    retryable_override: Option<bool>,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::Bearer(cred_str(conn, "apiKey").to_string())];
    let reply = fetch_raw_ct(
        VENDOR,
        ctx,
        BASE_URL,
        method,
        path,
        &auth,
        &[],
        body,
        TIMEOUT_MS,
        writes_unsafe,
        false,
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let reason = reply
            .json
            .as_ref()
            .map(|j| str_val(prop(j, "error"), ""))
            .unwrap_or_default();
        let msg = if reason.is_empty() {
            format!("Todoist API error: HTTP {}", reply.status)
        } else {
            format!("Todoist API error: HTTP {} — {reason}", reply.status)
        };
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            retryable_override,
            Some(redact),
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Todoist", method != "GET", reply.raw_body.is_empty())
    })
}

async fn todoist_fetch_all(
    ctx: &ConnectorContext<'_>,
    path: &str,
    base_params: &[(&str, String)],
) -> Result<Vec<Value>, ConnectorError> {
    let mut order: Vec<String> = Vec::new();
    let mut by_id: HashMap<String, Value> = HashMap::new();
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut pairs = base_params.to_vec();
        pairs.push(("limit", MAX_PAGE_SIZE.to_string()));
        if let Some(ref c) = cursor {
            pairs.push(("cursor", c.clone()));
        }
        let qs = build_query(&pairs);
        let page = todoist_fetch(ctx, "GET", &format!("{path}?{qs}"), None, false, None).await?;
        let page_rec = as_record(&page);
        let results = page_rec.get("results").and_then(Value::as_array).ok_or_else(|| {
            ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                format!("Todoist returned an unexpected response for {path}: no results array"),
            )
        })?;
        for item in results {
            let id = str_val(prop(item, "id"), "");
            if !by_id.contains_key(&id) {
                order.push(id.clone());
            }
            by_id.insert(id, item.clone());
        }
        let next = str_val(page_rec.get("next_cursor"), "");
        cursor = if next.is_empty() { None } else { Some(next) };
        if let Some(ref c) = cursor {
            if !seen_cursors.insert(c.clone()) {
                return Err(ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Todoist returned the same page cursor twice for {path}"),
                ));
            }
        } else {
            break;
        }
    }
    Ok(order.into_iter().filter_map(|id| by_id.remove(&id)).collect())
}

fn run_create_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("content".to_string(), json!(req_str_input(ctx, "content")));
        if let Some(v) = opt_str_input(ctx, "description") {
            body.insert("description".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "projectId") {
            body.insert("project_id".to_string(), json!(v));
        }
        if let Some(v) = opt_i64_input(ctx, "priority") {
            body.insert("priority".to_string(), json!(v));
        }
        if let Some(v) = opt_str_input(ctx, "dueString") {
            body.insert("due_string".to_string(), json!(v));
        }
        let body_val = Value::Object(body);
        let task = todoist_fetch(ctx, "POST", "/tasks", Some(&body_val), true, Some(false)).await?;
        let id = written_id(VENDOR, "Todoist", prop(&task, "id"))?;
        let id_str = id.as_str().unwrap_or("");
        let url = task_url(id_str)?;
        let content = prop(&task, "content").cloned().unwrap_or(Value::Null);
        let description = prop(&task, "description")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(""));
        let project_id = prop(&task, "project_id")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(""));
        let priority = prop(&task, "priority")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!(1));
        Ok(json!({
            "id": id,
            "content": content,
            "description": description,
            "projectId": project_id,
            "priority": priority,
            "url": url,
        }))
    })
}

fn run_get_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let seg = path_seg(VENDOR, "taskId", req_str_input(ctx, "taskId"))?;
        let task = todoist_fetch(ctx, "GET", &format!("/tasks/{seg}"), None, false, None).await?;
        let id_str = str_val(prop(&task, "id"), "");
        let url = task_url(&id_str)?;
        Ok(json!({
            "id": prop(&task, "id").cloned().unwrap_or(Value::Null),
            "content": prop(&task, "content").cloned().unwrap_or(Value::Null),
            "description": prop(&task, "description").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("")),
            "priority": prop(&task, "priority").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(1)),
            "due": prop(&task, "due").filter(|v| !v.is_null()).cloned().unwrap_or(Value::Null),
            "projectId": prop(&task, "project_id").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("")),
            "isCompleted": prop(&task, "checked").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(false)),
            "url": url,
        }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let raw = todoist_fetch_all(ctx, "/projects", &[]).await?;
        let projects: Vec<Value> = raw
            .iter()
            .map(|p| {
                json!({
                    "id": prop(p, "id").cloned().unwrap_or(Value::Null),
                    "name": prop(p, "name").cloned().unwrap_or(Value::Null),
                    "color": prop(p, "color").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("")),
                    "isFavorite": prop(p, "is_favorite").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(false)),
                    "isInboxProject": prop(p, "inbox_project").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(false)),
                })
            })
            .collect();
        let count = projects.len();
        Ok(json!({ "projects": projects, "count": count }))
    })
}

fn run_list_tasks<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut params = Vec::new();
        if let Some(pid) = opt_str_input(ctx, "projectId").filter(|s| !s.is_empty()) {
            params.push(("project_id", pid.to_string()));
        }
        let raw = todoist_fetch_all(ctx, "/tasks", &params).await?;
        let tasks: Vec<Value> = raw
            .iter()
            .map(|t| {
                json!({
                    "id": prop(t, "id").cloned().unwrap_or(Value::Null),
                    "content": prop(t, "content").cloned().unwrap_or(Value::Null),
                    "description": prop(t, "description").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("")),
                    "priority": prop(t, "priority").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!(1)),
                    "due": prop(t, "due").filter(|v| !v.is_null()).cloned().unwrap_or(Value::Null),
                    "projectId": prop(t, "project_id").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!("")),
                })
            })
            .collect();
        let count = tasks.len();
        Ok(json!({ "tasks": tasks, "count": count }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&TODOIST_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("todoist.todoist_api_request", 2, run_api_request),
        action_entry("todoist.todoist_create_task", 2, RepeatSafety::Unsafe, run_create_task),
        action_entry("todoist.todoist_get_task", 2, RepeatSafety::ReadOnly, run_get_task),
        action_entry("todoist.todoist_list_projects", 2, RepeatSafety::ReadOnly, run_list_projects),
        action_entry("todoist.todoist_list_tasks", 2, RepeatSafety::ReadOnly, run_list_tasks),
    ]
}
