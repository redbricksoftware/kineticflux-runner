//! Group G9: CircleCI (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, list_in, opt_str_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, read_json_g8, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{new_cursor, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "circleci";
const NAME: &str = "CircleCI";
const BASE: &str = "https://circleci.com/api/v2";

fn redact(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)Circle-Token:\s*[^\s,]+").unwrap())
        .replace_all(s, "Circle-Token: [REDACTED]")
        .into_owned()
}

async fn ci_get(ctx: &ConnectorContext<'_>, path: &str) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let auth = [ConnectorAuth::header("Circle-Token", cred_str(conn, "apiToken"))];
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &format!("{BASE}{path}"),
        "GET",
        &auth,
        &[],
        Some("application/json"),
        None,
        None,
        false,
        DEFAULT_TIMEOUT_MS,
        None,
        false,
    )
    .await?;
    if reply.status >= 400 {
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| non_empty_str(prop(d, "message")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("CircleCI API error: HTTP {}", reply.status));
        return Err(standard_g9_error(
            VENDOR,
            reply.status,
            redact(&msg),
            reply.headers.get("retry-after").map(String::as_str),
            ctx.now_ms(),
            true,
            true,
            None,
        ));
    }
    read_json_g8(VENDOR, NAME, false, false, &reply)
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
            vec![("Circle-Token".to_string(), cred_str(conn, "apiToken").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_list_pipelines<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let slug = path_seg(VENDOR, "projectSlug", req_str_input(ctx, "projectSlug"))?;
        let asked = opt_str_input(ctx, "cursor");
        let path = match asked.filter(|s| !s.is_empty()) {
            Some(c) => format!("/project/{slug}/pipeline?{}", build_query(&[("page-token", c.to_string())])),
            None => format!("/project/{slug}/pipeline"),
        };
        let data = ci_get(ctx, &path).await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'items')",
            ));
        }
        let raw_items = list_in(VENDOR, NAME, prop(&data, "items"))?;
        let mut pipelines = Vec::with_capacity(raw_items.len());
        for p in raw_items {
            if p.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            let mut m = serde_json::Map::new();
            for (out_k, in_k) in [
                ("id", "id"),
                ("number", "number"),
                ("state", "state"),
                ("trigger", "trigger"),
                ("createdAt", "created_at"),
                ("updatedAt", "updated_at"),
            ] {
                if let Some(v) = prop(p, in_k) {
                    m.insert(out_k.to_string(), v.clone());
                }
            }
            pipelines.push(Value::Object(m));
        }
        let next = prop(&data, "next_page_token").and_then(Value::as_str);
        let next_cursor = new_cursor(VENDOR, next, asked)?.unwrap_or_default();
        let count = pipelines.len();
        Ok(json!({ "pipelines": pipelines, "count": count, "nextCursor": next_cursor }))
    })
}

fn run_get_pipeline<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pid = path_seg(VENDOR, "pipelineId", req_str_input(ctx, "pipelineId"))?;
        let p = ci_get(ctx, &format!("/pipeline/{pid}")).await?;
        if p.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'id')",
            ));
        }
        Ok(json!({
            "id": prop(&p, "id").cloned().unwrap_or(Value::Null),
            "number": prop(&p, "number").cloned().unwrap_or(Value::Null),
            "state": prop(&p, "state").cloned().unwrap_or(Value::Null),
            "trigger": prop(&p, "trigger").cloned().unwrap_or(Value::Null),
            "createdAt": prop(&p, "created_at").cloned().unwrap_or(Value::Null),
            "updatedAt": prop(&p, "updated_at").cloned().unwrap_or(Value::Null),
            "vcs": prop(&p, "vcs").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_list_workflows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let pid = path_seg(VENDOR, "pipelineId", req_str_input(ctx, "pipelineId"))?;
        let asked = opt_str_input(ctx, "cursor");
        let path = match asked.filter(|s| !s.is_empty()) {
            Some(c) => format!("/pipeline/{pid}/workflow?{}", build_query(&[("page-token", c.to_string())])),
            None => format!("/pipeline/{pid}/workflow"),
        };
        let data = ci_get(ctx, &path).await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'items')",
            ));
        }
        let raw_items = list_in(VENDOR, NAME, prop(&data, "items"))?;
        let mut workflows = Vec::with_capacity(raw_items.len());
        for w in raw_items {
            if w.is_null() {
                return Err(unreadable_answer(VENDOR, NAME, false, false));
            }
            let mut m = serde_json::Map::new();
            for (out_k, in_k) in [
                ("id", "id"),
                ("name", "name"),
                ("status", "status"),
                ("createdAt", "created_at"),
                ("stoppedAt", "stopped_at"),
                ("pipelineNumber", "pipeline_number"),
            ] {
                if let Some(v) = prop(w, in_k) {
                    m.insert(out_k.to_string(), v.clone());
                }
            }
            workflows.push(Value::Object(m));
        }
        let next = prop(&data, "next_page_token").and_then(Value::as_str);
        let next_cursor = new_cursor(VENDOR, next, asked)?.unwrap_or_default();
        let count = workflows.len();
        Ok(json!({ "workflows": workflows, "count": count, "nextCursor": next_cursor }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("circleci.circleci_api_request", 1, run_api_request),
        action_entry("circleci.circleci_list_pipelines", 2, RepeatSafety::ReadOnly, run_list_pipelines),
        action_entry("circleci.circleci_get_pipeline", 1, RepeatSafety::ReadOnly, run_get_pipeline),
        action_entry("circleci.circleci_list_workflows", 3, RepeatSafety::ReadOnly, run_list_workflows),
    ]
}
