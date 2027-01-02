//! Group G8: Smartsheet (5 actions).
//! - `smartsheet.smartsheet_list_sheets@1`
//! - `smartsheet.smartsheet_get_sheet@1`
//! - `smartsheet.smartsheet_add_rows@1`
//! - `smartsheet.smartsheet_list_columns@1`
//! - `smartsheet.smartsheet_api_request@1`

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, build_query, cred_str, found_id, list_in, opt_i64_input, path_seg,
    req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::js_num_val;
use crate::connectors::groups::g8::common::{
    assert_done, fetch_g8, g8_passthrough, is_node_network_msg, js_str, make_err,
    status_failure_code, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "smartsheet";
const NAME: &str = "Smartsheet";
const BASE: &str = "https://api.smartsheet.com/2.0";

fn redact_smartsheet(s: &str) -> String {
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

fn max_response_bytes() -> usize {
    std::env::var("SMARTSHEET_MAX_RESPONSE_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(25 * 1024 * 1024)
}

fn wrap_smartsheet_http(
    status: u16,
    data: Option<&Value>,
    headers: &std::collections::HashMap<String, String>,
    now_ms: i64,
    retryable_ov: Option<bool>,
) -> ConnectorError {
    let raw_msg = data
        .and_then(|d| prop(d, "message").or_else(|| prop(d, "error")))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"));
    let message = redact_smartsheet(&raw_msg);
    if status == 401 || status == 403 {
        return make_err(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            message,
            Some(status),
            false,
            None,
        );
    }
    if status == 429 {
        let ra = parse_retry_after_ms_at(headers.get("retry-after").map(String::as_str), now_ms);
        return make_err(
            "CONNECTOR_RATE_LIMITED",
            VENDOR,
            message,
            Some(status),
            true,
            ra,
        );
    }
    if status == 404 {
        return make_err(
            "CONNECTOR_API_ERROR",
            VENDOR,
            message,
            Some(status),
            false,
            None,
        );
    }
    if status >= 500 || is_node_network_msg(&message) {
        return make_err(
            "CONNECTOR_NETWORK_ERROR",
            VENDOR,
            message,
            Some(status),
            retryable_ov.unwrap_or(true),
            None,
        );
    }
    let (code, def_r) = status_failure_code(status);
    make_err(
        code,
        VENDOR,
        message,
        Some(status),
        retryable_ov.unwrap_or(def_r),
        None,
    )
}

fn token(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    Ok(cred_str(conn, "accessToken").to_string())
}

async fn smartsheet_fetch(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    retryable_ov: Option<bool>,
) -> Result<Value, ConnectorError> {
    let tok = token(ctx)?;
    let url = format!("{BASE}{path}");
    let auth = [ConnectorAuth::Bearer(tok)];
    let writes = method != "GET";
    let cap = max_response_bytes();
    let reply = fetch_g8(
        VENDOR,
        ctx,
        &url,
        method,
        &auth,
        &[],
        Some("application/json"),
        body,
        None,
        true,
        DEFAULT_TIMEOUT_MS,
        Some(cap),
        writes,
    )
    .await
    .map_err(|mut e| {
        if let Some(ov) = retryable_ov {
            e.retryable = ov;
        }
        e
    })?;
    if reply.status >= 400 {
        return Err(wrap_smartsheet_http(
            reply.status,
            reply.json.as_ref(),
            &reply.headers,
            ctx.now_ms(),
            retryable_ov,
        ));
    }
    if reply.status == 204 || reply.status == 205 {
        return Ok(json!({}));
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json else {
        return Err(unreadable_answer(VENDOR, NAME, writes, empty));
    };
    if val.is_null() && writes {
        return Err(unreadable_answer(VENDOR, NAME, true, empty));
    }
    Ok(val)
}

fn map_column(c: &Value) -> Value {
    json!({
        "id": js_str(prop(c, "id")),
        "title": js_str(prop(c, "title")),
        "type": js_str(prop(c, "type")),
        "index": js_num_val(prop(c, "index")),
    })
}

fn map_row(r: &Value) -> Value {
    let cells: Vec<Value> = as_array(prop(r, "cells").unwrap_or(&Value::Null))
        .iter()
        .map(|cell| {
            let mut m = Map::new();
            m.insert("columnId".to_string(), json!(js_str(prop(cell, "columnId"))));
            if let Some(v) = prop(cell, "value") {
                m.insert("value".to_string(), v.clone());
            }
            Value::Object(m)
        })
        .collect();
    json!({
        "id": js_str(prop(r, "id")),
        "cells": cells,
    })
}

fn run_list_sheets<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let mut pairs = Vec::new();
        if let Some(ps) = opt_i64_input(ctx, "pageSize") {
            pairs.push(("pageSize", ps.to_string()));
        }
        if let Some(p) = opt_i64_input(ctx, "page") {
            pairs.push(("page", p.to_string()));
        }
        let path = if pairs.is_empty() {
            "/sheets".to_string()
        } else {
            format!("/sheets?{}", build_query(&pairs))
        };
        let data = smartsheet_fetch(ctx, "GET", &path, None, None).await?;
        let raw_items = list_in(VENDOR, NAME, prop(&data, "data"))?;
        let sheets: Vec<Value> = raw_items
            .iter()
            .map(|s| {
                json!({
                    "id": js_str(prop(s, "id")),
                    "name": js_str(prop(s, "name")),
                    "createdAt": js_str(prop(s, "createdAt")),
                    "modifiedAt": js_str(prop(s, "modifiedAt")),
                })
            })
            .collect();
        let total = prop(&data, "totalCount")
            .map(|v| crate::connectors::groups::g6a::common::f64_to_json(crate::connectors::object_access::num_val(Some(v), sheets.len() as f64)))
            .unwrap_or_else(|| json!(sheets.len()));
        Ok(json!({
            "sheets": sheets,
            "totalCount": total,
        }))
    })
}

fn run_get_sheet<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sheet_id = path_seg(VENDOR, "sheetId", req_str_input(ctx, "sheetId"))?;
        let data = smartsheet_fetch(ctx, "GET", &format!("/sheets/{sheet_id}"), None, None).await?;
        let id_str = js_str(prop(&data, "id"));
        found_id(VENDOR, NAME, Some(&Value::String(id_str.clone())))?;
        let columns: Vec<Value> = as_array(prop(&data, "columns").unwrap_or(&Value::Null))
            .iter()
            .map(map_column)
            .collect();
        let rows: Vec<Value> = as_array(prop(&data, "rows").unwrap_or(&Value::Null))
            .iter()
            .map(map_row)
            .collect();
        let total_rows = prop(&data, "totalRowCount")
            .map(|v| crate::connectors::groups::g6a::common::f64_to_json(crate::connectors::object_access::num_val(Some(v), rows.len() as f64)))
            .unwrap_or_else(|| json!(rows.len()));
        Ok(json!({
            "id": id_str,
            "name": js_str(prop(&data, "name")),
            "columns": columns,
            "rows": rows,
            "totalRowCount": total_rows,
        }))
    })
}

fn run_add_rows<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sheet_id = path_seg(VENDOR, "sheetId", req_str_input(ctx, "sheetId"))?;
        let raw_rows = ctx
            .inputs
            .get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let body_rows: Vec<Value> = raw_rows
            .iter()
            .map(|r| {
                let mut m = Map::new();
                let cells: Vec<Value> = as_array(prop(r, "cells").unwrap_or(&Value::Null))
                    .iter()
                    .map(|c| {
                        let mut cm = Map::new();
                        cm.insert("columnId".to_string(), json!(js_str(prop(c, "columnId"))));
                        if let Some(v) = prop(c, "value") {
                            cm.insert("value".to_string(), v.clone());
                        }
                        Value::Object(cm)
                    })
                    .collect();
                m.insert("cells".to_string(), Value::Array(cells));
                if let Some(tt) = prop(r, "toTop") {
                    m.insert("toTop".to_string(), tt.clone());
                }
                if let Some(tb) = prop(r, "toBottom") {
                    m.insert("toBottom".to_string(), tb.clone());
                }
                Value::Object(m)
            })
            .collect();
        let data = smartsheet_fetch(
            ctx,
            "POST",
            &format!("/sheets/{sheet_id}/rows"),
            Some(&Value::Array(body_rows)),
            Some(false),
        )
        .await?;
        let result_rows = match prop(&data, "result") {
            Some(Value::Array(arr)) => arr.as_slice(),
            _ => as_array(&data),
        };
        let rows: Vec<Value> = result_rows.iter().map(map_row).collect();
        assert_done(VENDOR, NAME, !rows.is_empty())?;
        Ok(json!({ "rows": rows }))
    })
}

fn run_list_columns<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let sheet_id = path_seg(VENDOR, "sheetId", req_str_input(ctx, "sheetId"))?;
        let data = smartsheet_fetch(
            ctx,
            "GET",
            &format!("/sheets/{sheet_id}/columns?includeAll=true"),
            None,
            None,
        )
        .await?;
        let items = match prop(&data, "data") {
            Some(Value::Array(arr)) => arr.as_slice(),
            _ => list_in(VENDOR, NAME, Some(&data))?,
        };
        let columns: Vec<Value> = items.iter().map(map_column).collect();
        let total = prop(&data, "totalCount")
            .map(|v| crate::connectors::groups::g6a::common::f64_to_json(crate::connectors::object_access::num_val(Some(v), columns.len() as f64)))
            .unwrap_or_else(|| json!(columns.len()));
        Ok(json!({
            "columns": columns,
            "totalCount": total,
        }))
    })
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let tok = token(ctx)?;
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            BASE,
            &[("Accept", "application/json")],
            None,
            vec![("Authorization".to_string(), format!("Bearer {tok}"))],
            Vec::new(),
        )
        .await
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        action_entry(
            "smartsheet.smartsheet_list_sheets",
            1,
            RepeatSafety::ReadOnly,
            run_list_sheets,
        ),
        action_entry(
            "smartsheet.smartsheet_get_sheet",
            1,
            RepeatSafety::ReadOnly,
            run_get_sheet,
        ),
        action_entry(
            "smartsheet.smartsheet_add_rows",
            1,
            RepeatSafety::Unsafe,
            run_add_rows,
        ),
        action_entry(
            "smartsheet.smartsheet_list_columns",
            1,
            RepeatSafety::ReadOnly,
            run_list_columns,
        ),
        passthrough_entry("smartsheet.smartsheet_api_request", 1, run_api_request),
    ]
}
