//! Monday.com connector (G13, 5 steps).
//! Port of `runner/src/connectors/monday/*`.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::connectors::groups::g12::common::{written_id_any, PtAuthResult};
use crate::connectors::groups::g2::common::{
    action_entry, cred_str, list_in, opt_i64_input, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::fetch_url;
use crate::connectors::helpers::{parse_retry_after_ms_at, ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{as_array, prop};
use crate::connectors::passthrough::{passthrough_entry, run_passthrough, PassthroughDescriptor};
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;
use crate::runtime_services::ResolvedConnectorCreds;

const VENDOR: &str = "monday";
const NAME: &str = "Monday.com";
const BASE: &str = "https://api.monday.com";
const GRAPHQL_URL: &str = "https://api.monday.com/v2";
const TIMEOUT_MS: u64 = 30_000;

const REFUSALS: &[&str] = &[
    "API_TEMPORARILY_BLOCKED",
    "COMPLEXITY_BUDGET_EXHAUSTED",
    "IP_RATE_LIMIT_EXCEEDED",
    "maxConcurrencyExceeded",
    "InvalidBoardIdException",
    "ItemNameTooLongException",
    "ItemsLimitationException",
    "missingRequiredPermissions",
    "UserUnauthorizedException",
    "USER_ACCESS_DENIED",
];

fn apply_pt_auth(conn: &ResolvedConnectorCreds, _vendor: &str) -> PtAuthResult {
    let hdr = if conn.auth_type == "MONDAY_OAUTH2" {
        format!("Bearer {}", cred_str(conn, "accessToken"))
    } else {
        cred_str(conn, "apiToken").to_string()
    };
    Ok((vec![("Authorization".to_string(), hdr)], vec![]))
}

const MONDAY_PT: PassthroughDescriptor = PassthroughDescriptor {
    vendor: VENDOR,
    display_name: "Monday.com API Request",
    base_url: BASE,
    auth_types: &["API_KEY", "MONDAY_OAUTH2"],
    default_headers: &[("Accept", "application/json")],
    path_allow_pattern: None,
    apply_auth: apply_pt_auth,
};

fn redact_monday_key(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(Authorization:\s*)\S+").unwrap())
        .replace_all(s, "${1}[REDACTED]")
        .into_owned()
}

fn resolve_monday_auth(ctx: &ConnectorContext<'_>) -> Result<String, ConnectorError> {
    let conn_id = req_str_input(ctx, "connectorInstanceId");
    let Some(conn) = ctx.connection else {
        return Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!("Connector instance not found: {conn_id}"),
        ));
    };
    match conn.auth_type.as_str() {
        "API_KEY" => Ok(cred_str(conn, "apiToken").to_string()),
        "MONDAY_OAUTH2" => Ok(format!("Bearer {}", cred_str(conn, "accessToken"))),
        other => Err(ConnectorError::plain(
            "CONNECTOR_AUTH_FAILED",
            VENDOR,
            format!(
                "Expected authType to be one of [API_KEY, MONDAY_OAUTH2], but connector instance resolved to {other}"
            ),
        )),
    }
}

fn is_refused(data: Option<&Value>, errors: &[Value]) -> bool {
    if let Some(obj) = data.and_then(Value::as_object)
        && obj.values().any(|v| !v.is_null())
    {
        return false;
    }
    errors.iter().all(|e| {
        prop(e, "extensions")
            .and_then(|x| prop(x, "code"))
            .and_then(Value::as_str)
            .is_some_and(|c| REFUSALS.contains(&c))
    })
}

fn wrap_monday_error(
    status: u16,
    ext_code: Option<&str>,
    raw_msg: &str,
    retry_after: Option<&str>,
    now_ms: i64,
    vendor_error: Option<String>,
    repeat_unsafe: bool,
) -> ConnectorError {
    let message = redact_monday_key(raw_msg);
    let lower = message.to_ascii_lowercase();
    let (code, retryable, ra) = if status == 401
        || status == 403
        || ext_code == Some("Unauthenticated")
        || lower.contains("unauthorized")
        || lower.contains("unauthenticated")
    {
        ("CONNECTOR_AUTH_FAILED", false, None)
    } else if status == 429 {
        (
            "CONNECTOR_RATE_LIMITED",
            true,
            parse_retry_after_ms_at(retry_after, now_ms),
        )
    } else if ext_code == Some("ComplexityException")
        || lower.contains("complexity budget exhausted")
    {
        static RE_RESET: OnceLock<Regex> = OnceLock::new();
        let ra = parse_retry_after_ms_at(retry_after, now_ms).or_else(|| {
            RE_RESET
                .get_or_init(|| Regex::new(r"(?i)reset in (\d+)\s*seconds?").unwrap())
                .captures(&message)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<u64>().ok())
                .map(|s| s * 1000)
        });
        ("CONNECTOR_RATE_LIMITED", true, ra)
    } else if status >= 500 {
        ("CONNECTOR_NETWORK_ERROR", true, None)
    } else {
        ("CONNECTOR_API_ERROR", false, None)
    };
    let mut err = ConnectorError::plain(code, VENDOR, message);
    err.retryable = retryable;
    err.status = Some(status);
    err.retry_after_ms = ra;
    err.vendor_error = vendor_error;
    err.repeat_unsafe = repeat_unsafe;
    err
}

async fn monday_graphql(
    ctx: &ConnectorContext<'_>,
    authorization: &str,
    query: &str,
    variables: Value,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let auth = [ConnectorAuth::raw_authorization(authorization)];
    let body = json!({ "query": query, "variables": variables });
    let reply = fetch_url(
        VENDOR,
        ctx,
        GRAPHQL_URL,
        "POST",
        &auth,
        &[],
        Some(&body),
        None,
        TIMEOUT_MS,
        writes,
        true,
    )
    .await?;
    let retry_after = reply.headers.get("retry-after").map(String::as_str);
    if !(200..300).contains(&reply.status) {
        let fb = format!("Monday.com API error: HTTP {}", reply.status);
        let ve = reply
            .json
            .as_ref()
            .and_then(|v| serde_json::to_string(v).ok())
            .or_else(|| (!reply.text.is_empty()).then(|| reply.text.clone()));
        let ext = reply
            .json
            .as_ref()
            .and_then(|b| prop(b, "errors"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|e| prop(e, "extensions"))
            .and_then(|x| prop(x, "code"))
            .and_then(Value::as_str);
        return Err(wrap_monday_error(
            reply.status,
            ext,
            &fb,
            retry_after,
            ctx.now_ms(),
            ve,
            false,
        ));
    }
    if reply.status == 204 {
        return Err(unreadable_answer(VENDOR, NAME, writes, false));
    }
    if reply.raw_body.is_empty() || reply.text.trim().is_empty() {
        return Err(unreadable_answer(VENDOR, NAME, writes, true));
    }
    let parsed = reply
        .json
        .ok_or_else(|| unreadable_answer(VENDOR, NAME, writes, false))?;
    if let Some(errs) = prop(&parsed, "errors").and_then(Value::as_array)
        && !errs.is_empty()
    {
        let first = &errs[0];
        let msg = prop(first, "message")
            .and_then(Value::as_str)
            .unwrap_or("Monday.com GraphQL error");
        let ext = prop(first, "extensions")
            .and_then(|x| prop(x, "code"))
            .and_then(Value::as_str);
        let ve = serde_json::to_string(&json!({ "errors": errs })).ok();
        let refused = is_refused(prop(&parsed, "data"), errs);
        return Err(wrap_monday_error(
            200,
            ext,
            msg,
            retry_after,
            ctx.now_ms(),
            ve,
            !refused,
        ));
    }
    Ok(prop(&parsed, "data").cloned().unwrap_or(Value::Null))
}

fn api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move { run_passthrough(&MONDAY_PT, ctx).await })
}

fn create_item<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_monday_auth(ctx)?;
        let board_id = req_str_input(ctx, "boardId");
        let item_name = req_str_input(ctx, "itemName");
        let col_vals = ctx.inputs.get("columnValues").and_then(Value::as_str);
        let mutation = "\n      mutation CreateItem($boardId: ID!, $itemName: String!, $columnValues: JSON) {\n        create_item(board_id: $boardId, item_name: $itemName, column_values: $columnValues) {\n          id\n          name\n        }\n      }\n    ";
        let mut vars = serde_json::Map::new();
        vars.insert("boardId".into(), json!(board_id));
        vars.insert("itemName".into(), json!(item_name));
        if let Some(cv) = col_vals.filter(|s| !s.is_empty()) {
            vars.insert("columnValues".into(), json!(cv));
        }
        let data = monday_graphql(ctx, &auth, mutation, Value::Object(vars), true).await?;
        let item = prop(&data, "create_item");
        let id = written_id_any(VENDOR, NAME, item.and_then(|i| prop(i, "id")))?;
        let name = item
            .and_then(|i| prop(i, "name"))
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({ "id": id, "name": name }))
    })
}

fn get_board<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_monday_auth(ctx)?;
        let board_id = req_str_input(ctx, "boardId");
        let query = "\n      query GetBoard($boardId: [ID!]) {\n        boards(ids: $boardId) {\n          id\n          name\n          description\n          state\n          board_kind\n          columns {\n            id\n            title\n            type\n          }\n        }\n      }\n    ";
        let data = monday_graphql(ctx, &auth, query, json!({ "boardId": [board_id] }), false).await?;
        let board = prop(&data, "boards")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .filter(|b| {
                !matches!(b, Value::Null | Value::Bool(false))
                    && b.as_str() != Some("")
                    && b.as_f64() != Some(0.0)
            })
            .ok_or_else(|| {
                ConnectorError::plain(
                    "CONNECTOR_API_ERROR",
                    VENDOR,
                    format!("Board not found: {board_id}"),
                )
            })?;
        Ok(json!({
            "id": prop(board, "id").cloned().unwrap_or(Value::Null),
            "name": prop(board, "name").cloned().unwrap_or(Value::Null),
            "description": prop(board, "description").cloned().unwrap_or(Value::Null),
            "state": prop(board, "state").cloned().unwrap_or(Value::Null),
            "columns": prop(board, "columns").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| json!([])),
        }))
    })
}

fn list_boards<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_monday_auth(ctx)?;
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let query = "\n      query ListBoards($limit: Int) {\n        boards(limit: $limit) {\n          id\n          name\n          state\n          board_kind\n        }\n      }\n    ";
        let data = monday_graphql(ctx, &auth, query, json!({ "limit": limit }), false).await?;
        let boards = list_in(VENDOR, NAME, prop(&data, "boards"))?;
        let count = boards.len();
        Ok(json!({ "boards": boards, "count": count }))
    })
}

fn list_items<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let auth = resolve_monday_auth(ctx)?;
        let board_id = req_str_input(ctx, "boardId");
        let limit = opt_i64_input(ctx, "limit").unwrap_or(25);
        let query = "\n      query ListItems($boardId: [ID!], $limit: Int) {\n        boards(ids: $boardId) {\n          items_page(limit: $limit) {\n            items {\n              id\n              name\n              state\n              column_values {\n                id\n                text\n                value\n              }\n            }\n          }\n        }\n      }\n    ";
        let data = monday_graphql(
            ctx,
            &auth,
            query,
            json!({ "boardId": [board_id], "limit": limit }),
            false,
        )
        .await?;
        if data.is_null() {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "Cannot read properties of undefined (reading 'boards')",
            ));
        }
        let items: Vec<Value> = prop(&data, "boards")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|b| prop(b, "items_page"))
            .and_then(|p| prop(p, "items"))
            .map(|v| as_array(v).to_vec())
            .unwrap_or_default();
        let count = items.len();
        Ok(json!({ "items": items, "count": count }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("monday.monday_api_request", 1, api_request),
        action_entry("monday.monday_create_item", 1, RepeatSafety::Unsafe, create_item),
        action_entry("monday.monday_get_board", 1, RepeatSafety::ReadOnly, get_board),
        action_entry("monday.monday_list_boards", 1, RepeatSafety::ReadOnly, list_boards),
        action_entry("monday.monday_list_items", 1, RepeatSafety::ReadOnly, list_items),
    ]
}
