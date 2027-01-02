//! Group G10: Qdrant (4 actions).

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::connectors::groups::g10::common::{
    assert_public_https_url, list_in_owned, path_seg_js, strip_trailing_slashes,
};
use crate::connectors::groups::g2::common::{
    action_entry, auth_conn, cred_str, opt_i64_input, req_str_input, unreadable_answer,
};
use crate::connectors::groups::g6a::common::f64_to_json;
use crate::connectors::groups::g8::common::{
    fetch_g8, g8_passthrough, non_empty_str, DEFAULT_TIMEOUT_MS,
};
use crate::connectors::groups::g9::common::{as_obj_or_empty, standard_g9_error};
use crate::connectors::helpers::{ConnectorAuth, ConnectorError};
use crate::connectors::object_access::{num_val, prop, str_val};
use crate::connectors::passthrough::passthrough_entry;
use crate::connectors::registry::{BoxConnectorFuture, ConnectorContext, ConnectorStepEntry};
use crate::repeat_safety::RepeatSafety;

const VENDOR: &str = "qdrant";
const NAME: &str = "Qdrant";

fn redact(s: &str) -> String {
    static RE1: OnceLock<Regex> = OnceLock::new();
    static RE2: OnceLock<Regex> = OnceLock::new();
    let s1 = RE1
        .get_or_init(|| Regex::new(r"[A-Za-z0-9_-]{32,}").unwrap())
        .replace_all(s, "[redacted-qdrant-key]");
    RE2.get_or_init(|| Regex::new(r"(?i)api-key:\s*[^\s,]+").unwrap())
        .replace_all(&s1, "api-key: [redacted]")
        .into_owned()
}

async fn qd_req(
    ctx: &ConnectorContext<'_>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    writes: bool,
) -> Result<Value, ConnectorError> {
    let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
    let base_raw = cred_str(conn, "baseUrl");
    assert_public_https_url(ctx, base_raw, "baseUrl", VENDOR)?;
    let url = format!("{}{path}", strip_trailing_slashes(base_raw));
    let auth = [ConnectorAuth::header("api-key", cred_str(conn, "apiKey"))];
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
        None,
        writes,
    )
    .await?;
    if reply.status >= 400 {
        // Qdrant error mapper extracts `data.status.error ?? e.message` (ignores `data.message`).
        let msg = reply
            .json
            .as_ref()
            .and_then(|d| prop(d, "status"))
            .and_then(|s| non_empty_str(prop(s, "error")))
            .map(str::to_string)
            .unwrap_or_else(|| format!("Qdrant API error: HTTP {}", reply.status));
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
    if reply.status == 204 || reply.status == 205 {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Qdrant answered HTTP {} without a result.", reply.status),
        ));
    }
    let empty = crate::input_schema::js_trim(&reply.text).is_empty();
    let Some(val) = reply.json else {
        return Err(unreadable_answer(VENDOR, NAME, writes, empty));
    };
    if val.is_null() {
        return Err(unreadable_answer(VENDOR, NAME, writes, empty));
    }
    if prop(&val, "result").is_none() {
        return Err(ConnectorError::plain(
            "CONNECTOR_API_ERROR",
            VENDOR,
            format!("Qdrant answered HTTP {} without a result.", reply.status),
        ));
    }
    Ok(val)
}

fn run_api_request<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let conn = auth_conn(VENDOR, ctx, &["API_KEY"])?;
        let base = strip_trailing_slashes(cred_str(conn, "baseUrl"));
        g8_passthrough(
            ctx,
            VENDOR,
            NAME,
            base,
            &[("Accept", "application/json")],
            None,
            vec![("api-key".to_string(), cred_str(conn, "apiKey").to_string())],
            Vec::new(),
        )
        .await
    })
}

fn run_delete_vectors<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let col = path_seg_js(VENDOR, "collectionName", req_str_input(ctx, "collectionName"))?;
        let body = if let Some(ids) = ctx.inputs.get("ids").and_then(Value::as_array).filter(|a| !a.is_empty()) {
            json!({ "points": ids })
        } else if let Some(filter) = ctx.inputs.get("filter").filter(|v| crate::input_schema::qdrant_selects_points(v)) {
            json!({ "filter": filter })
        } else {
            return Err(ConnectorError::plain(
                "CONNECTOR_API_ERROR",
                VENDOR,
                "QdrantClient.deleteVectors: either ids or filter must be provided",
            ));
        };
        let data = qd_req(ctx, "POST", &format!("/collections/{col}/points/delete?wait=true"), Some(&body), true).await?;
        let result = prop(&data, "result").unwrap_or(&Value::Null);
        Ok(json!({
            "operationId": f64_to_json(num_val(prop(result, "operation_id"), 0.0)),
            "status": str_val(prop(result, "status"), ""),
        }))
    })
}

fn run_query_vectors<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let col = path_seg_js(VENDOR, "collectionName", req_str_input(ctx, "collectionName"))?;
        let mut body = Map::new();
        body.insert("query".to_string(), ctx.inputs.get("vector").cloned().unwrap_or(json!([])));
        body.insert("limit".to_string(), json!(opt_i64_input(ctx, "limit").unwrap_or(10)));
        body.insert(
            "with_payload".to_string(),
            json!(ctx.inputs.get("withPayload").and_then(Value::as_bool).unwrap_or(true)),
        );
        if let Some(f) = ctx.inputs.get("filter").and_then(Value::as_object) {
            if !f.is_empty() {
                body.insert("filter".to_string(), Value::Object(f.clone()));
            }
        }
        let data = qd_req(ctx, "POST", &format!("/collections/{col}/points/query"), Some(&Value::Object(body)), false).await?;
        let points = list_in_owned(VENDOR, NAME, prop(&data, "result").and_then(|r| prop(r, "points")))?;
        let matches: Vec<Value> = points
            .into_iter()
            .map(|m| {
                let mut out = Map::new();
                let id_val = match prop(&m, "id") {
                    Some(Value::Number(n)) => Value::Number(n.clone()),
                    other => Value::String(str_val(other, "")),
                };
                out.insert("id".to_string(), id_val);
                out.insert("score".to_string(), f64_to_json(num_val(prop(&m, "score"), 0.0)));
                if let Some(p) = prop(&m, "payload").filter(|v| !v.is_null()) {
                    out.insert("payload".to_string(), as_obj_or_empty(Some(p)));
                }
                Value::Object(out)
            })
            .collect();
        let count = matches.len();
        Ok(json!({ "matches": matches, "count": count }))
    })
}

fn run_upsert_vectors<'a>(ctx: &'a ConnectorContext<'a>) -> BoxConnectorFuture<'a> {
    Box::pin(async move {
        let col = path_seg_js(VENDOR, "collectionName", req_str_input(ctx, "collectionName"))?;
        let points: Vec<Value> = ctx
            .inputs
            .get("points")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|p| {
                        let mut out = Map::new();
                        if let Some(id) = p.get("id") {
                            out.insert("id".to_string(), id.clone());
                        }
                        if let Some(vec) = p.get("vector") {
                            out.insert("vector".to_string(), vec.clone());
                        }
                        if let Some(payload) = p.get("payload").filter(|v| !v.is_null()) {
                            out.insert("payload".to_string(), payload.clone());
                        }
                        Value::Object(out)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let body = json!({ "points": points });
        let data = qd_req(ctx, "PUT", &format!("/collections/{col}/points?wait=true"), Some(&body), true).await?;
        let result = prop(&data, "result").unwrap_or(&Value::Null);
        Ok(json!({
            "operationId": f64_to_json(num_val(prop(result, "operation_id"), 0.0)),
            "status": str_val(prop(result, "status"), ""),
        }))
    })
}

pub fn entries() -> Vec<ConnectorStepEntry> {
    vec![
        passthrough_entry("qdrant.qdrant_api_request", 1, run_api_request),
        action_entry("qdrant.qdrant_delete_vectors", 4, RepeatSafety::Idempotent, run_delete_vectors),
        action_entry("qdrant.qdrant_query_vectors", 1, RepeatSafety::ReadOnly, run_query_vectors),
        action_entry("qdrant.qdrant_upsert_vectors", 2, RepeatSafety::Idempotent, run_upsert_vectors),
    ]
}
