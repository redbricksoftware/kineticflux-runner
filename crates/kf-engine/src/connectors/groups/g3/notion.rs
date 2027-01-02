//! Group G3: Notion (7 actions, replacing `@notionhq/client` over guarded HTTP).

use std::collections::HashMap;
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, cred_str, found_id, opt_bool_input, opt_i64_input, opt_nonempty_str,
    opt_present_str, opt_truthy_str, path_seg, req_str_input, unreadable_answer, written_id,
};
use crate::connectors::groups::g3::common::{g3_arr, g3_transport_err, send_g3_http};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::prop;
use crate::connectors::passthrough::{
    passthrough_entry, run_passthrough, PassthroughDescriptor,
};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "notion";
const DISPLAY: &str = "Notion";
const BASE: &str = "https://api.notion.com";
const NOTION_VERSION: &str = "2025-09-03";

fn apply_notion_auth(
    conn: &crate::runtime_services::ResolvedConnectorCreds,
    _vendor: &str,
) -> Result<(Vec<(String, String)>, Vec<(String, String)>), ConnectorError> {
    let tok = if conn.auth_type == "NOTION_INTERNAL" {
        cred_str(conn, "token")
    } else {
        cred_str(conn, "accessToken")
    };
    Ok((vec![("Authorization".to_string(), format!("Bearer {tok}"))], Vec::new()))
}

const NOTION_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Notion API Request",
    base_url: "https://api.notion.com/v1",
    auth_types: &["NOTION_INTERNAL", "NOTION_OAUTH2"],
    default_headers: &[("Accept", "application/json"), ("Notion-Version", NOTION_VERSION)],
    path_allow_pattern: None,
    apply_auth: apply_notion_auth,
};

fn redact_notion(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    static RE3: OnceLock<Regex> = OnceLock::new();
    static RE4: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1.get_or_init(|| Regex::new(r"\bsecret_[A-Za-z0-9_-]+").unwrap()).replace_all(s, "secret_[REDACTED]");
    let s2 = RE2.get_or_init(|| Regex::new(r"\bntn_[A-Za-z0-9_-]+").unwrap()).replace_all(&s1, "ntn_[REDACTED]");
    let s3 = RE3.get_or_init(|| Regex::new(r"Bearer\s+\S+").unwrap()).replace_all(&s2, "Bearer [REDACTED]");
    RE4.get_or_init(|| Regex::new(r"Basic\s+[A-Za-z0-9+/=]+").unwrap()).replace_all(&s3, "Basic [REDACTED]").into_owned()
}

fn require_notion_token<'a>(
    ctx: &'a ConnectorContext<'_>,
    component_class: &str,
) -> Result<ConnectorAuth, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "ENGINE_VERTEX_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    match conn.auth_type.as_str() {
        "NOTION_INTERNAL" => Ok(ConnectorAuth::Bearer(cred_str(conn, "token").to_string())),
        "NOTION_OAUTH2" => Ok(ConnectorAuth::Bearer(cred_str(conn, "accessToken").to_string())),
        other => {
            let msg = if component_class == "NotionQueryDatabaseComponent" {
                format!("Expected NOTION_INTERNAL or NOTION_OAUTH2 auth, but connector instance resolved to {other}")
            } else {
                format!("{component_class}: expected NOTION_INTERNAL or NOTION_OAUTH2, got {other}")
            };
            Err(ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg))
        }
    }
}

const NOTION_API_ERROR_CODES: &[&str] = &[
    "unauthorized",
    "restricted_resource",
    "object_not_found",
    "validation_error",
    "conflict_error",
    "rate_limited",
    "invalid_json",
    "invalid_request_url",
    "invalid_request",
    "internal_server_error",
    "service_unavailable",
    "database_connection_unavailable",
    "gateway_timeout",
];

fn wrap_notion_http(
    status: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
    now_ms: i64,
) -> ConnectorError {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let code_str = parsed.as_ref().and_then(|v| v.get("code")).and_then(Value::as_str).unwrap_or("");
    let is_api_error = NOTION_API_ERROR_CODES.contains(&code_str);
    let mut err = if is_api_error {
        let raw_msg = parsed
            .as_ref()
            .and_then(|v| v.get("message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Request to Notion API failed with status: {status}"));
        let msg = redact_notion(&raw_msg);
        match (status, code_str) {
            (401, _) | (_, "unauthorized") | (403, _) | (_, "restricted_resource") => {
                ConnectorError::plain("CONNECTOR_AUTH_FAILED", VENDOR, msg)
            }
            (429, _) | (_, "rate_limited") => {
                let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
                e.retryable = true;
                e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
                e
            }
            (s, _) if s >= 500 => {
                let mut e = ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg);
                e.retryable = true;
                e
            }
            _ => ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg),
        }
    } else {
        let msg = format!("Request to Notion API failed with status: {status}");
        if status == 429 {
            let mut e = ConnectorError::plain("CONNECTOR_RATE_LIMITED", VENDOR, msg);
            e.retryable = true;
            e.retry_after_ms = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
            e
        } else if status >= 500 {
            let mut e = ConnectorError::plain("CONNECTOR_NETWORK_ERROR", VENDOR, msg);
            e.retryable = true;
            e
        } else {
            ConnectorError::plain("CONNECTOR_API_ERROR", VENDOR, msg)
        }
    };
    err.status = Some(status);
    err
}

/// Sent again only after a rate limit (`tryOrWrap` in `runner/src/connectors/notion/_shared.ts`).
async fn notion_fetch(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    crate::connectors::rate_limit_wait::wait_out_rate_limits_inner(
        || notion_fetch_once(ctx, auth, method, url, body.clone(), writes),
        1000,
        false,
        ctx.cancel_rx.clone(),
        ctx.instant_rate_limit_sleep,
    )
    .await
}

async fn notion_fetch_once(
    ctx: &ConnectorContext<'_>,
    auth: &ConnectorAuth,
    method: &str,
    url: &str,
    body: Option<Bytes>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let mut hdrs = HashMap::new();
    hdrs.insert("Notion-Version".to_string(), NOTION_VERSION.to_string());
    if body.is_some() {
        hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    }
    let reply = send_g3_http(ctx, method, url, hdrs, body.clone(), Some(auth))
        .await
        .map_err(|e| g3_transport_err(VENDOR, e, writes))?;
    if reply.status >= 400 {
        return Err(wrap_notion_http(reply.status, &reply.headers, &reply.body, ctx.now_ms()));
    }
    if reply.body.is_empty() {
        return Err(unreadable_answer(VENDOR, DISPLAY, writes, writes));
    }
    serde_json::from_slice::<Value>(&reply.body)
        .map_err(|_| unreadable_answer(VENDOR, DISPLAY, writes, false))
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&NOTION_PT, ctx).await })
}

fn run_create_database<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_notion_token(ctx, "NotionCreateDatabaseComponent")?;
        let props = match ctx.inputs.get("properties").and_then(Value::as_object) {
            Some(m) if !m.is_empty() => {
                let has_title = m.values().any(|v| v.get("title").is_some());
                if has_title {
                    Value::Object(m.clone())
                } else {
                    let mut out = Map::new();
                    out.insert("Name".to_string(), json!({ "title": {} }));
                    for (k, v) in m {
                        out.insert(k.clone(), v.clone());
                    }
                    Value::Object(out)
                }
            }
            _ => json!({ "Name": { "title": {} } }),
        };
        let payload = json!({
            "parent": { "type": "page_id", "page_id": req_str_input(ctx, "parentPageId") },
            "title": [{ "type": "text", "text": { "content": req_str_input(ctx, "title") } }],
            "initial_data_source": { "properties": props },
        });
        let db = notion_fetch(ctx, &auth, "POST", &format!("{BASE}/v1/databases"), Some(Bytes::from(serde_json::to_vec(&payload).unwrap())), true).await?;
        written_id(VENDOR, DISPLAY, db.get("id"))?;
        Ok(json!({ "database": db }))
    })
}

fn run_create_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_notion_token(ctx, "NotionCreatePageComponent")?;
        let parent_type = opt_nonempty_str(ctx, "parentType").unwrap_or("page_id");
        let parent_id = req_str_input(ctx, "parentId");
        let parent = match parent_type {
            "database" | "database_id" => json!({ "type": "database_id", "database_id": parent_id }),
            "data_source" | "data_source_id" => json!({ "type": "data_source_id", "data_source_id": parent_id }),
            _ => json!({ "type": "page_id", "page_id": parent_id }),
        };
        let mut props = ctx
            .inputs
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(title) = crate::connectors::groups::g2::common::opt_truthy_str(ctx, "title") {
            if !props.contains_key("title") {
                props.insert("title".to_string(), json!([{ "type": "text", "text": { "content": title } }]));
            }
        }
        let mut body = Map::new();
        body.insert("parent".to_string(), parent);
        body.insert("properties".to_string(), Value::Object(props));
        if let Some(ch) = ctx.inputs.get("children").and_then(Value::as_array) {
            if !ch.is_empty() {
                body.insert("children".to_string(), Value::Array(ch.clone()));
            }
        }
        let page = notion_fetch(ctx, &auth, "POST", &format!("{BASE}/v1/pages"), Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), true).await?;
        written_id(VENDOR, DISPLAY, page.get("id"))?;
        Ok(json!({ "page": page }))
    })
}

fn run_get_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_notion_token(ctx, "NotionGetPageComponent")?;
        let pid = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let page = notion_fetch(ctx, &auth, "GET", &format!("{BASE}/v1/pages/{pid}"), None, false).await?;
        found_id(VENDOR, DISPLAY, page.get("id"))?;
        Ok(json!({ "page": page }))
    })
}

fn run_query_database<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_notion_token(ctx, "NotionQueryDatabaseComponent")?;
        let db_id = path_seg(VENDOR, "databaseId", req_str_input(ctx, "databaseId"))?;
        let db = notion_fetch(ctx, &auth, "GET", &format!("{BASE}/v1/databases/{db_id}"), None, false).await?;
        let ds_id = prop(&db, "data_sources")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!(
                        "NotionQueryDatabaseComponent: database {} has no data sources to query",
                        req_str_input(ctx, "databaseId")
                    ),
                )
            })?;
        let ds_seg = path_seg(VENDOR, "dataSourceId", ds_id)?;
        let mut body = Map::new();
        if let Some(s) = ctx.inputs.get("sorts").filter(|v| !v.is_null()) {
            body.insert("sorts".to_string(), s.clone());
        }
        if let Some(f) = ctx.inputs.get("filter").filter(|v| !v.is_null()) {
            body.insert("filter".to_string(), f.clone());
        }
        if let Some(sc) = opt_present_str(ctx, "startCursor") {
            body.insert("start_cursor".to_string(), json!(sc));
        }
        let ps = opt_i64_input(ctx, "pageSize").unwrap_or(100);
        body.insert("page_size".to_string(), json!(ps));
        let url = format!("{BASE}/v1/data_sources/{ds_seg}/query");
        let data = notion_fetch(ctx, &auth, "POST", &url, Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), false).await?;
        let results = g3_arr(prop(&data, "results"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?
            .clone();
        Ok(json!({
            "results": results,
            "nextCursor": data.get("next_cursor").cloned().unwrap_or(Value::Null),
            "hasMore": data.get("has_more").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_search<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_notion_token(ctx, "NotionSearchComponent")?;
        let mut body = Map::new();
        if let Some(sort) = ctx.inputs.get("sort").filter(|v| !v.is_null()) {
            body.insert("sort".to_string(), sort.clone());
        }
        if let Some(q) = opt_truthy_str(ctx, "query") {
            body.insert("query".to_string(), json!(q));
        }
        if let Some(sc) = opt_present_str(ctx, "startCursor") {
            body.insert("start_cursor".to_string(), json!(sc));
        }
        body.insert("page_size".to_string(), json!(opt_i64_input(ctx, "pageSize").unwrap_or(100)));
        if let Some(f) = ctx.inputs.get("filter").filter(|v| !v.is_null()) {
            body.insert("filter".to_string(), f.clone());
        }
        let data = notion_fetch(ctx, &auth, "POST", &format!("{BASE}/v1/search"), Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), false).await?;
        let results = g3_arr(prop(&data, "results"))
            .ok_or_else(|| unreadable_answer(VENDOR, DISPLAY, false, false))?
            .clone();
        Ok(json!({
            "results": results,
            "nextCursor": data.get("next_cursor").cloned().unwrap_or(Value::Null),
            "hasMore": data.get("has_more").cloned().unwrap_or(Value::Null),
        }))
    })
}

fn run_update_page<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = require_notion_token(ctx, "NotionUpdatePageComponent")?;
        let pid = path_seg(VENDOR, "pageId", req_str_input(ctx, "pageId"))?;
        let mut body = Map::new();
        if let Some(p) = ctx.inputs.get("properties").filter(|v| !v.is_null()) {
            body.insert("properties".to_string(), p.clone());
        }
        if let Some(a) = opt_bool_input(ctx, "archived") {
            body.insert("archived".to_string(), json!(a));
        }
        let page = notion_fetch(ctx, &auth, "PATCH", &format!("{BASE}/v1/pages/{pid}"), Some(Bytes::from(serde_json::to_vec(&Value::Object(body)).unwrap())), true).await?;
        crate::connectors::groups::g2::common::written_id(VENDOR, DISPLAY, page.get("id"))?;
        Ok(json!({ "page": page }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("notion.notion_api_request", 1, run_api_request),
        action_entry("notion.notion-create-database", 2, RepeatSafety::Unsafe, run_create_database),
        action_entry("notion.notion-create-page", 2, RepeatSafety::Unsafe, run_create_page),
        action_entry("notion.notion-get-page", 1, RepeatSafety::ReadOnly, run_get_page),
        action_entry("notion.notion-query-database", 1, RepeatSafety::ReadOnly, run_query_database),
        action_entry("notion.notion-search", 2, RepeatSafety::ReadOnly, run_search),
        action_entry("notion.notion-update-page", 2, RepeatSafety::Idempotent, run_update_page),
    ]
}
