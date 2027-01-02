//! Asana G2 actions (5 steps).

use serde_json::{json, Map, Value};

use crate::connectors::blank_text::blank_to_undefined;
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, found_id, list_in, opt_bool_input,
    opt_i64_input, path_seg, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{bool_val, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "asana";
const BASE_URL: &str = "https://app.asana.com/api/1.0";

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "apiKey")))],
        Vec::new(),
    ))
}

static ASANA_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Asana API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

async fn asana_fetch(
    ctx: &ConnectorContext<'_>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_override: Option<bool>,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::Bearer(token.to_string())];
    let reply = fetch_raw(VENDOR, ctx, BASE_URL, method, path, &auth, &[], body, 30_000, method != "GET").await?;
    if reply.status < 200 || reply.status >= 300 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|j| prop(j, "errors"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|e| prop(e, "message"))
            .and_then(Value::as_str)
            .or_else(|| reply.json.as_ref().and_then(|j| prop(j, "message")).and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Asana API error: HTTP {}", reply.status));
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
    reply
        .json
        .ok_or_else(|| {
            unreadable_answer(
                VENDOR,
                "Asana",
                method != "GET",
                reply.status != 204 && reply.text.trim().is_empty(),
            )
        })
}

fn run_create_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let cleaned = blank_to_undefined(ctx.inputs, &["notes", "assignee", "dueOn"]);
        let mut req_data = Map::new();
        req_data.insert("projects".to_string(), json!([req_str_input(ctx, "projectId")]));
        req_data.insert("name".to_string(), json!(req_str_input(ctx, "name")));
        for (in_k, out_k) in [("notes", "notes"), ("assignee", "assignee"), ("dueOn", "due_on")] {
            if let Some(v) = cleaned.get(in_k) {
                req_data.insert(out_k.to_string(), v.clone());
            }
        }
        let body = json!({ "data": Value::Object(req_data) });
        let resp = asana_fetch(ctx, &token, "POST", "/tasks", Some(&body), Some(false)).await?;
        let d = prop(&resp, "data").unwrap_or(&resp);
        let gid = str_val(Some(&written_id(VENDOR, "Asana", prop(d, "gid"))?), "");
        Ok(json!({
            "gid": gid,
            "name": str_val(prop(d, "name"), ""),
            "permalink": str_val(prop(d, "permalink_url"), ""),
            "createdAt": str_val(prop(d, "created_at"), ""),
        }))
    })
}

fn run_get_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let task_id = path_seg(VENDOR, "taskId", req_str_input(ctx, "taskId"))?;
        let resp = asana_fetch(
            ctx,
            &token,
            "GET",
            &format!("/tasks/{task_id}?opt_fields=gid,name,notes,assignee.name,due_on,completed,permalink_url"),
            None,
            None,
        )
        .await?;
        let d = prop(&resp, "data").unwrap_or(&resp);
        let gid = str_val(Some(&found_id(VENDOR, "Asana", prop(d, "gid"))?), "");
        let assignee = prop(d, "assignee")
            .filter(|v| match v {
                Value::Null => false,
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
                Value::String(s) => !s.is_empty(),
                Value::Array(_) | Value::Object(_) => true,
            })
            .map(|a| json!({ "gid": str_val(prop(a, "gid"), ""), "name": str_val(prop(a, "name"), "") }))
            .unwrap_or(Value::Null);
        let due_on = prop(d, "due_on")
            .filter(|v| !v.is_null() && v.as_str() != Some(""))
            .map(|v| Value::String(str_val(Some(v), "")))
            .unwrap_or(Value::Null);
        Ok(json!({
            "gid": gid,
            "name": str_val(prop(d, "name"), ""),
            "notes": str_val(prop(d, "notes"), ""),
            "assignee": assignee,
            "dueOn": due_on,
            "completed": bool_val(prop(d, "completed")),
            "permalink": str_val(prop(d, "permalink_url"), ""),
        }))
    })
}

fn run_update_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let task_id = path_seg(VENDOR, "taskId", req_str_input(ctx, "taskId"))?;
        let cleaned = blank_to_undefined(ctx.inputs, &["name", "notes", "assignee", "dueOn"]);
        let mut req_data = Map::new();
        for (in_k, out_k) in [
            ("name", "name"),
            ("notes", "notes"),
            ("assignee", "assignee"),
            ("dueOn", "due_on"),
        ] {
            if let Some(v) = cleaned.get(in_k) {
                req_data.insert(out_k.to_string(), v.clone());
            }
        }
        if let Some(completed) = opt_bool_input(ctx, "completed") {
            req_data.insert("completed".to_string(), Value::Bool(completed));
        }
        let body = json!({ "data": Value::Object(req_data) });
        let resp = asana_fetch(ctx, &token, "PUT", &format!("/tasks/{task_id}"), Some(&body), None).await?;
        let d = prop(&resp, "data").unwrap_or(&resp);
        let gid = str_val(Some(&written_id(VENDOR, "Asana", prop(d, "gid"))?), "");
        Ok(json!({
            "gid": gid,
            "name": str_val(prop(d, "name"), ""),
            "completed": bool_val(prop(d, "completed")),
            "permalink": str_val(prop(d, "permalink_url"), ""),
        }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let token = cred_str(conn, "apiKey").to_string();
        let workspace = req_str_input(ctx, "workspace").to_string();
        let limit = opt_i64_input(ctx, "limit").unwrap_or(20);
        let qs = build_query(&[
            ("workspace", workspace),
            ("limit", limit.to_string()),
            ("opt_fields", "name,color,archived".to_string()),
        ]);
        let resp = asana_fetch(ctx, &token, "GET", &format!("/projects?{qs}"), None, None).await?;
        let items: Vec<Value> = list_in(VENDOR, "Asana", prop(&resp, "data"))?
            .iter()
            .map(|p| {
                let color = prop(p, "color")
                    .filter(|v| !v.is_null() && v.as_str() != Some(""))
                    .map(|v| Value::String(str_val(Some(v), "")))
                    .unwrap_or(Value::Null);
                json!({
                    "gid": str_val(prop(p, "gid"), ""),
                    "name": str_val(prop(p, "name"), ""),
                    "color": color,
                    "archived": bool_val(prop(p, "archived")),
                })
            })
            .collect();
        let count = items.len();
        Ok(json!({ "projects": items, "count": count }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&ASANA_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("asana.asana_api_request", 1, run_api_request),
        action_entry("asana.asana_create_task", 2, RepeatSafety::Unsafe, run_create_task),
        action_entry("asana.asana_get_task", 1, RepeatSafety::ReadOnly, run_get_task),
        action_entry("asana.asana_list_projects", 1, RepeatSafety::ReadOnly, run_list_projects),
        action_entry("asana.asana_update_task", 2, RepeatSafety::Idempotent, run_update_task),
    ]
}
