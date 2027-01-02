//! ClickUp G2 actions (5 steps).

use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, found_id, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{bool_val, num_val, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "clickup";
const BASE_URL: &str = "https://api.clickup.com/api/v2";

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    // ClickUp v2 uses the raw token in Authorization — no "Bearer" prefix.
    Ok((
        vec![("Authorization".to_string(), cred_str(conn, "apiKey").to_string())],
        Vec::new(),
    ))
}

static CLICKUP_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "ClickUp API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

async fn clickup_fetch(
    ctx: &ConnectorContext<'_>,
    api_key: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_override: Option<bool>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::raw_authorization(api_key)];
    let reply = fetch_raw(VENDOR, ctx, BASE_URL, method, path, &auth, &[], body, 30_000, method != "GET").await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "err"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("ClickUp API error: HTTP {}", reply.status));
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            retryable_override,
            None,
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    reply
        .json
        .ok_or_else(|| {
            unreadable_answer(
                VENDOR,
                "ClickUp",
                method != "GET",
                reply.status != 204 && reply.text.trim().is_empty(),
            )
        })
}

fn map_status(raw: Option<&Value>) -> Value {
    match raw {
        None | Some(Value::Null) => json!({ "status": "" }),
        Some(s) => {
            let mut m = Map::new();
            m.insert("status".to_string(), json!(str_val(prop(s, "status"), "")));
            if let Some(c) = prop(s, "color") {
                m.insert("color".to_string(), json!(str_val(Some(c), "")));
            }
            if let Some(t) = prop(s, "type") {
                m.insert("type".to_string(), json!(str_val(Some(t), "")));
            }
            Value::Object(m)
        }
    }
}

fn parse_assignees(v: Option<&Value>) -> Vec<i64> {
    match v {
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_i64).collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter_map(|p| p.parse::<i64>().ok())
            .collect(),
        _ => Vec::new(),
    }
}

fn run_create_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let list_id = path_seg(VENDOR, "listId", req_str_input(ctx, "listId"))?;
        let mut body = Map::new();
        body.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        if let Some(d) = opt_str_input(ctx, "description") {
            body.insert("description".to_string(), json!(d));
        }
        if let Some(p) = opt_i64_input(ctx, "priority") {
            body.insert("priority".to_string(), json!(p));
        }
        if let Some(s) = opt_str_input(ctx, "status") {
            body.insert("status".to_string(), json!(s));
        }
        let assignees = parse_assignees(ctx.inputs.get("assignees"));
        if !assignees.is_empty() {
            body.insert("assignees".to_string(), json!(assignees));
        }
        if let Some(dd) = opt_i64_input(ctx, "dueDate") {
            body.insert("due_date".to_string(), json!(dd));
        }
        let body_val = Value::Object(body);
        let data = clickup_fetch(ctx, &api_key, "POST", &format!("/list/{list_id}/task"), Some(&body_val), Some(false)).await?;
        let id = str_val(Some(&written_id(VENDOR, "ClickUp", prop(&data, "id"))?), "");
        Ok(json!({
            "id": id,
            "name": str_val(prop(&data, "name"), ""),
            "status": str_val(prop(&data, "status").and_then(|s| prop(s, "status")), ""),
            "url": str_val(prop(&data, "url"), ""),
        }))
    })
}

fn run_get_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let task_id = path_seg(VENDOR, "taskId", req_str_input(ctx, "taskId"))?;
        let data = clickup_fetch(ctx, &api_key, "GET", &format!("/task/{task_id}"), None, None).await?;
        let id = str_val(Some(&found_id(VENDOR, "ClickUp", prop(&data, "id"))?), "");
        let desc = str_val(prop(&data, "description").or_else(|| prop(&data, "text_content")), "");
        let prio_num = num_val(prop(&data, "priority").and_then(|p| prop(p, "id")), 0.0);
        let priority = if prio_num != 0.0 { json!(prio_num as i64) } else { Value::Null };
        Ok(json!({
            "id": id,
            "name": str_val(prop(&data, "name"), ""),
            "description": desc,
            "status": str_val(prop(&data, "status").and_then(|s| prop(s, "status")), ""),
            "priority": priority,
            "url": str_val(prop(&data, "url"), ""),
            "dateCreated": str_val(prop(&data, "date_created"), ""),
        }))
    })
}

fn run_list_tasks<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let list_id = path_seg(VENDOR, "listId", req_str_input(ctx, "listId"))?;
        let page = opt_i64_input(ctx, "page").unwrap_or(0);
        let qs = build_query(&[("page", page.to_string())]);
        let data = clickup_fetch(ctx, &api_key, "GET", &format!("/list/{list_id}/task?{qs}"), None, None).await?;
        let tasks: Vec<Value> = list_in(VENDOR, "ClickUp", prop(&data, "tasks"))?
            .iter()
            .map(|t| {
                json!({
                    "id": str_val(prop(t, "id"), ""),
                    "name": str_val(prop(t, "name"), ""),
                    "status": map_status(prop(t, "status")),
                    "url": str_val(prop(t, "url"), ""),
                })
            })
            .collect();
        let count = tasks.len();
        Ok(json!({ "tasks": tasks, "count": count }))
    })
}

fn run_list_spaces<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let api_key = cred_str(conn, "apiKey").to_string();
        let team_id = path_seg(VENDOR, "teamId", req_str_input(ctx, "teamId"))?;
        let data = clickup_fetch(ctx, &api_key, "GET", &format!("/team/{team_id}/space?archived=false"), None, None).await?;
        let spaces: Vec<Value> = list_in(VENDOR, "ClickUp", prop(&data, "spaces"))?
            .iter()
            .map(|s| {
                json!({
                    "id": str_val(prop(s, "id"), ""),
                    "name": str_val(prop(s, "name"), ""),
                    "private": bool_val(prop(s, "private")),
                    "archived": bool_val(prop(s, "archived")),
                })
            })
            .collect();
        let count = spaces.len();
        Ok(json!({ "spaces": spaces, "count": count }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&CLICKUP_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("clickup.clickup_api_request", 1, run_api_request),
        action_entry("clickup.clickup_create_task", 1, RepeatSafety::Unsafe, run_create_task),
        action_entry("clickup.clickup_get_task", 2, RepeatSafety::ReadOnly, run_get_task),
        action_entry("clickup.clickup_list_spaces", 1, RepeatSafety::ReadOnly, run_list_spaces),
        action_entry("clickup.clickup_list_tasks", 1, RepeatSafety::ReadOnly, run_list_tasks),
    ]
}
