//! Group G11: Harvest (5 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{list_in_owned, opt_clone_or_null};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input, written_id,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::standard_g9_error;
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "harvest";
const NAME: &str = "Harvest";
const BASE: &str = "https://api.harvestapp.com/v2";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap())
        .replace_all(s, "Bearer [REDACTED]");
    let s2 = RE2
        .get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s1, "${1}[REDACTED]");
    RE3.get_or_init(|| Regex::new(r#""accessToken"\s*:\s*"[^"]*""#).unwrap())
        .replace_all(&s2, r#""accessToken": "[REDACTED]""#)
        .into_owned()
}

async fn harvest_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [
        ConnectorAuth::Bearer(cred_str(conn, "accessToken").to_string()),
        ConnectorAuth::header("Harvest-Account-Id", cred_str(conn, "accountId")),
    ];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        method,
        &auth,
        &[("User-Agent", "KineticFlux/1.0")],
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
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Harvest API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            false,
            true,
            None,
        ));
    }
    if reply.status == 204 {
        return Ok(json!({}));
    }
    read_json_g8(VENDOR, NAME, writes, false, &reply)
}

fn map_ref(v: Option<&Value>) -> Value {
    match v.filter(|x| !x.is_null()) {
        None => Value::Null,
        Some(r) => json!({
            "id": f64_to_json(num_val(prop(r, "id"), 0.0)),
            "name": str_val(prop(r, "name"), ""),
        }),
    }
}

fn map_time_entry(v: &Value) -> Value {
    let notes = match prop(v, "notes").filter(|x| !x.is_null()) {
        Some(n) => json!(str_val(Some(n), "")),
        None => Value::Null,
    };
    json!({
        "id": f64_to_json(num_val(prop(v, "id"), 0.0)),
        "spent_date": str_val(prop(v, "spent_date"), ""),
        "hours": f64_to_json(num_val(prop(v, "hours"), 0.0)),
        "notes": notes,
        "created_at": str_val(prop(v, "created_at"), ""),
        "updated_at": str_val(prop(v, "updated_at"), ""),
        "project": map_ref(prop(v, "project")),
        "task": map_ref(prop(v, "task")),
        "user": map_ref(prop(v, "user")),
    })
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
            vec![
                ("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "accessToken"))),
                ("Harvest-Account-Id".to_string(), cred_str(conn, "accountId").to_string()),
            ],
            Vec::new(),
        )
        .await
    })
}

fn run_create_time_entry<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut body = Map::new();
        body.insert("project_id".to_string(), json!(opt_i64_input(ctx, "projectId").unwrap_or(0)));
        body.insert("task_id".to_string(), json!(opt_i64_input(ctx, "taskId").unwrap_or(0)));
        body.insert("spent_date".to_string(), json!(req_str_input(ctx, "spentDate")));
        if let Some(h) = ctx.inputs.get("hours").filter(|v| !v.is_null()) {
            let n = match h {
                Value::Number(num) => num.as_f64().unwrap_or(0.0),
                Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
                _ => 0.0,
            };
            body.insert("hours".to_string(), f64_to_json(n));
        }
        if let Some(notes) = ctx.inputs.get("notes").and_then(Value::as_str) {
            body.insert("notes".to_string(), json!(notes));
        }
        let data = harvest_req(ctx, "POST", "/time_entries", Some(&Value::Object(body)), true).await?;
        written_id(VENDOR, NAME, prop(&data, "id"))?;
        let entry = map_time_entry(&data);
        Ok(json!({
            "id": entry["id"].clone(),
            "spentDate": entry["spent_date"].clone(),
            "hours": entry["hours"].clone(),
            "notes": opt_clone_or_null(entry.get("notes")),
            "createdAt": entry["created_at"].clone(),
            "updatedAt": entry["updated_at"].clone(),
            "timeEntry": entry,
        }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(100);
        let data = harvest_req(ctx, "GET", &format!("/projects?page={page}&per_page={per_page}"), None, false).await?;
        let projects: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "projects"))?
            .into_iter()
            .map(|p| {
                let code = match prop(&p, "code").filter(|x| !x.is_null()) {
                    Some(c) => json!(str_val(Some(c), "")),
                    None => Value::Null,
                };
                json!({
                    "id": f64_to_json(num_val(prop(&p, "id"), 0.0)),
                    "name": str_val(prop(&p, "name"), ""),
                    "code": code,
                    "is_active": crate::connectors::groups::g10::common::js_truthy(prop(&p, "is_active")),
                    "created_at": str_val(prop(&p, "created_at"), ""),
                    "updated_at": str_val(prop(&p, "updated_at"), ""),
                })
            })
            .collect();
        let total = f64_to_json(num_val(prop(&data, "total_entries"), 0.0));
        Ok(json!({ "projects": projects, "totalEntries": total }))
    })
}

fn run_list_tasks<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(100);
        let data = harvest_req(ctx, "GET", &format!("/tasks?page={page}&per_page={per_page}"), None, false).await?;
        let tasks: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "tasks"))?
            .into_iter()
            .map(|t| {
                json!({
                    "id": f64_to_json(num_val(prop(&t, "id"), 0.0)),
                    "name": str_val(prop(&t, "name"), ""),
                    "billable_by_default": crate::connectors::groups::g10::common::js_truthy(prop(&t, "billable_by_default")),
                    "is_active": crate::connectors::groups::g10::common::js_truthy(prop(&t, "is_active")),
                    "created_at": str_val(prop(&t, "created_at"), ""),
                    "updated_at": str_val(prop(&t, "updated_at"), ""),
                })
            })
            .collect();
        let total = f64_to_json(num_val(prop(&data, "total_entries"), 0.0));
        Ok(json!({ "tasks": tasks, "totalEntries": total }))
    })
}

fn run_list_time_entries<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let page = opt_i64_input(ctx, "page").unwrap_or(1);
        let per_page = opt_i64_input(ctx, "perPage").unwrap_or(100);
        let data = harvest_req(ctx, "GET", &format!("/time_entries?page={page}&per_page={per_page}"), None, false).await?;
        let time_entries: Vec<Value> = list_in_owned(VENDOR, NAME, prop(&data, "time_entries"))?
            .into_iter()
            .map(|e| map_time_entry(&e))
            .collect();
        let total_entries = f64_to_json(num_val(prop(&data, "total_entries"), 0.0));
        let total_pages = f64_to_json(num_val(prop(&data, "total_pages"), 1.0));
        Ok(json!({
            "timeEntries": time_entries,
            "totalEntries": total_entries,
            "totalPages": total_pages,
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("harvest.harvest_api_request", 1, run_api_request),
        action_entry("harvest.harvest_create_time_entry", 2, RepeatSafety::Unsafe, run_create_time_entry),
        action_entry("harvest.harvest_list_projects", 1, RepeatSafety::ReadOnly, run_list_projects),
        action_entry("harvest.harvest_list_tasks", 1, RepeatSafety::ReadOnly, run_list_tasks),
        action_entry("harvest.harvest_list_time_entries", 1, RepeatSafety::ReadOnly, run_list_time_entries),
    ]
}
