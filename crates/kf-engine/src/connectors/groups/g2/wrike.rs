//! Wrike G2 actions (5 steps).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, fetch_raw, list_in, opt_i64_input,
    opt_str_input, path_seg, req_str_input, standard_http_error, unreadable_answer, written_id,
};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, as_record, prop, str_val};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "wrike";
const BASE_URL: &str = "https://www.wrike.com/api/v4";
const TIMEOUT_MS: u64 = 300_000;

fn apply_pt_auth(
    conn: &ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    Ok((
        vec![("Authorization".to_string(), format!("Bearer {}", cred_str(conn, "accessToken")))],
        Vec::new(),
    ))
}

static WRIKE_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Wrike API Request",
    base_url: BASE_URL,
    auth_types: &["API_KEY"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"(?i)Bearer\s+[A-Za-z0-9_\-./]{20,}").unwrap())
        .replace_all(s, "Bearer [REDACTED]");
    RE2.get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(&s1, "${1}[REDACTED]")
        .into_owned()
}

async fn wrike_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes_unsafe: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::Bearer(cred_str(conn, "accessToken").to_string())];
    let reply = fetch_raw(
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
    )
    .await?;
    if reply.status < 200 || reply.status >= 300 {
        let base_msg = reply
            .json
            .as_ref()
            .and_then(|j| {
                prop(j, "errorDescription")
                    .or_else(|| prop(j, "error"))
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Wrike API error: HTTP {}", reply.status));
        let msg = if reply.status == 404 {
            format!("Wrike resource not found: {base_msg}")
        } else {
            base_msg
        };
        return Err(standard_http_error(
            VENDOR,
            reply.status,
            msg,
            &reply.headers,
            ctx.now_ms(),
            None,
            Some(redact),
        ));
    }
    if reply.status == 204 {
        return Err(unreadable_answer(VENDOR, "Wrike", method != "GET", false));
    }
    reply.json.ok_or_else(|| {
        unreadable_answer(VENDOR, "Wrike", method != "GET", reply.raw_body.is_empty())
    })
}

fn to_string_array(v: Option<&Value>) -> Vec<Value> {
    v.map(as_array).unwrap_or(&[]).iter().map(|x| json!(str_val(Some(x), ""))).collect()
}

fn spread_obj(v: &Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m.clone(),
        Value::Array(arr) => {
            let mut m = Map::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                m.insert(i.to_string(), item.clone());
            }
            m
        }
        _ => Map::new(),
    }
}

fn map_task(v: &Value) -> Value {
    let mut m = spread_obj(v);
    m.insert("id".to_string(), json!(str_val(m.get("id"), "")));
    m.insert("title".to_string(), json!(str_val(m.get("title"), "")));
    m.insert("description".to_string(), json!(str_val(m.get("description"), "")));
    m.insert("status".to_string(), json!(str_val(m.get("status"), "")));
    m.insert("importance".to_string(), json!(str_val(m.get("importance"), "")));
    m.insert("createdDate".to_string(), json!(str_val(m.get("createdDate"), "")));
    m.insert("updatedDate".to_string(), json!(str_val(m.get("updatedDate"), "")));
    let dates = Value::Object(m.get("dates").map(as_record).cloned().unwrap_or_default());
    m.insert("dates".to_string(), dates);
    let resp_ids = Value::Array(to_string_array(m.get("responsibleIds")));
    m.insert("responsibleIds".to_string(), resp_ids);
    Value::Object(m)
}

fn map_folder(v: &Value) -> Value {
    let mut m = as_record(v).clone();
    m.insert("id".to_string(), json!(str_val(m.get("id"), "")));
    m.insert("title".to_string(), json!(str_val(m.get("title"), "")));
    m.insert("createdDate".to_string(), json!(str_val(m.get("createdDate"), "")));
    m.insert("updatedDate".to_string(), json!(str_val(m.get("updatedDate"), "")));
    let child_ids = Value::Array(to_string_array(m.get("childIds")));
    m.insert("childIds".to_string(), child_ids);
    let project = Value::Object(m.get("project").map(as_record).cloned().unwrap_or_default());
    m.insert("project".to_string(), project);
    Value::Object(m)
}

fn run_create_task<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let folder_id = path_seg(VENDOR, "folderId", req_str_input(ctx, "folderId"))?;
        let mut body = Map::new();
        body.insert("title".to_string(), json!(req_str_input(ctx, "title")));
        if let Some(d) = opt_str_input(ctx, "description") {
            body.insert("description".to_string(), json!(d));
        }
        if let Some(i) = opt_str_input(ctx, "importance") {
            body.insert("importance".to_string(), json!(i));
        }
        let start = opt_str_input(ctx, "startDate");
        let due = opt_str_input(ctx, "dueDate");
        if start.is_some() || due.is_some() {
            let mut dates = Map::new();
            if let Some(s) = start {
                dates.insert("start".to_string(), json!(s));
            }
            if let Some(d) = due {
                dates.insert("due".to_string(), json!(d));
            }
            body.insert("dates".to_string(), Value::Object(dates));
        }
        if let Some(arr) = ctx
            .inputs
            .get("responsibles")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            body.insert("responsibles".to_string(), Value::Array(arr.clone()));
        }
        let body_val = Value::Object(body);
        let resp = wrike_req(ctx, "POST", &format!("/folders/{folder_id}/tasks"), Some(&body_val), true).await?;
        let first = prop(&resp, "data").map(as_array).and_then(|a| a.first());
        let task = map_task(first.unwrap_or(&Value::Null));
        written_id(VENDOR, "Wrike", prop(&task, "id"))?;
        Ok(json!({
            "taskId": prop(&task, "id").cloned().unwrap_or(json!("")),
            "title": prop(&task, "title").cloned().unwrap_or(json!("")),
            "status": prop(&task, "status").cloned().unwrap_or(json!("")),
            "importance": prop(&task, "importance").cloned().unwrap_or(json!("")),
            "createdDate": prop(&task, "createdDate").cloned().unwrap_or(json!("")),
            "updatedDate": prop(&task, "updatedDate").cloned().unwrap_or(json!("")),
        }))
    })
}

fn run_list_folders<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let resp = wrike_req(ctx, "GET", "/folders", None, false).await?;
        let items = list_in(VENDOR, "Wrike", prop(&resp, "data"))?;
        let folders: Vec<Value> = items.iter().map(map_folder).collect();
        let count = folders.len();
        Ok(json!({ "folders": folders, "count": count }))
    })
}

fn run_list_projects<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let resp = wrike_req(ctx, "GET", "/folders?project=true", None, false).await?;
        let items = list_in(VENDOR, "Wrike", prop(&resp, "data"))?;
        let projects: Vec<Value> = items.iter().map(map_folder).collect();
        let count = projects.len();
        Ok(json!({ "projects": projects, "count": count }))
    })
}

fn run_list_tasks<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = vec![("fields", r#"["description","responsibleIds"]"#.to_string())];
        if let Some(ps) = opt_i64_input(ctx, "pageSize") {
            pairs.push(("pageSize", ps.to_string()));
        }
        if let Some(tok) = opt_str_input(ctx, "nextPageToken").filter(|s| !s.is_empty()) {
            pairs.push(("nextPageToken", tok.to_string()));
        }
        let qs = build_query(&pairs);
        let resp = wrike_req(ctx, "GET", &format!("/tasks?{qs}"), None, false).await?;
        let resp_rec = as_record(&resp);
        let items = list_in(VENDOR, "Wrike", resp_rec.get("data"))?;
        let tasks: Vec<Value> = items.iter().map(map_task).collect();
        let count = tasks.len();
        let next_page_token = resp_rec
            .get("nextPageToken")
            .and_then(Value::as_str)
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null);
        Ok(json!({
            "tasks": tasks,
            "count": count,
            "nextPageToken": next_page_token,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&WRIKE_PT, ctx).await })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("wrike.wrike_api_request", 1, run_api_request),
        action_entry("wrike.wrike_create_task", 1, RepeatSafety::Unsafe, run_create_task),
        action_entry("wrike.wrike_list_folders", 1, RepeatSafety::ReadOnly, run_list_folders),
        action_entry("wrike.wrike_list_projects", 1, RepeatSafety::ReadOnly, run_list_projects),
        action_entry("wrike.wrike_list_tasks", 2, RepeatSafety::ReadOnly, run_list_tasks),
    ]
}
